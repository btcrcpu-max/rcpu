#!/usr/bin/env python3
# Copyright (c) 2026 The RCPU developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Read-only chain scan used as evidence for the CT sunset decision (M-1).

The CT sunset (Consensus::Params::nCTSunsetHeight) permanently freezes spending of
legacy confidential commitments. Treating that height as safe requires showing,
on the live chain, that nothing is left behind that the freeze would strand:

  1. CT inputs carrying a non-null value field (CTxIn::nValue). Inventory, not a
     bug: it is the set of confidential inputs a sunset can strand.
  2. v1/v2 outputs with an empty scriptPubKey. Hard finding: an output with no
     script is unspendable regardless of CT.
  3. Legacy 0x02 confidential nonces. Hard finding at/after nBanPathAHeight and
     nCTStrictRulesHeight, because those rules are supposed to have made them
     unreachable.
  4. Legacy 0x08/0x09 commitment outputs. Inventory used to show that everything
     unspendable sits below nCTSunsetHeight.

The script only calls getblock; it never writes to the node. Blocks are parsed
from their raw serialization with a byte-exact reimplementation of
primitives/transaction.h, then cross-checked against `getblock <hash> 2`
(transaction count and every output scriptPubKey). A mis-aligned parser would
produce false negatives in an audit, so a mismatch is a hard error and the scan
aborts rather than reporting a clean result.

Usage (cookie auth is read from <datadir>/.cookie by default):
    ./scan-ct-sunset.py --end-height 45000 \
        --ban-path-a-height 30000 --strict-rules-height 32000 \
        --ct-sunset-height 40000 --output ct-scan.json

Exit codes: 0 = all gates pass, 1 = a gate failed, 2 = the scan could not finish.
"""

import argparse
import base64
import json
import os
import sys
import urllib.error
import urllib.request

# ---------------------------------------------------------------------------
# Serialization constants (must match primitives/transaction.h and block.h)
# ---------------------------------------------------------------------------

CT_VERSION = 3
PQCT_VERSION = 4
PQCT_V5_VERSION = 5

# CBlockHeader is 112 bytes on RandomX chains: nVersion, hashPrevBlock,
# hashMerkleRoot, nTime, nBits, nNonce, hashRandomX. SERIALIZE_METHODS makes the
# hashRandomX field conditional on HasRandomXHeaderField(), so a non-RandomX
# chain serializes the plain 80-byte header. The header size is therefore
# auto-detected from the first block instead of assumed.
BLOCK_HEADER_SIZE_RANDOMX = 4 + 32 + 32 + 4 + 4 + 4 + 32
BLOCK_HEADER_SIZE_PLAIN = 4 + 32 + 32 + 4 + 4 + 4

# CConfidentialValue: template<9, 8, 9, 0x0A>
VAL_NULL = 0x00
VAL_EXPLICIT = 0x01
VAL_LEGACY_A = 0x08
VAL_LEGACY_B = 0x09
VAL_PQCT = 0x0A

# CConfidentialNonce: template<33, 2, 3, 4>. Explicit and committed forms are
# both 32 payload bytes.
NONCE_NULL = 0x00
NONCE_EXPLICIT = 0x01
NONCE_LEGACY_02 = 0x02
NONCE_LEGACY_03 = 0x03
NONCE_LEGACY_04 = 0x04

# Cap on the number of examples kept per finding, so a CT-heavy chain cannot make
# the report itself the out-of-memory problem.
MAX_SAMPLES = 100


class ParseError(Exception):
    pass


class Reader:
    """Little-endian reader over a bytes object with bounds checks."""

    def __init__(self, data, offset=0):
        self.data = data
        self.pos = offset

    def remaining(self):
        return len(self.data) - self.pos

    def read(self, n):
        if n < 0 or self.pos + n > len(self.data):
            raise ParseError(
                "truncated read of %d bytes at offset %d (size %d)"
                % (n, self.pos, len(self.data))
            )
        out = self.data[self.pos:self.pos + n]
        self.pos += n
        return out

    def read_u8(self):
        return self.read(1)[0]

    def read_i32(self):
        return int.from_bytes(self.read(4), "little", signed=True)

    def read_compact_size(self):
        first = self.read_u8()
        if first < 0xFD:
            return first
        if first == 0xFD:
            return int.from_bytes(self.read(2), "little")
        if first == 0xFE:
            return int.from_bytes(self.read(4), "little")
        return int.from_bytes(self.read(8), "little")

    def read_var_bytes(self):
        return self.read(self.read_compact_size())


def read_confidential_value(r):
    """CConfidentialValue -> (prefix, payload hex)."""
    prefix = r.read_u8()
    if prefix == VAL_NULL:
        return prefix, ""
    if prefix == VAL_EXPLICIT:
        return prefix, r.read(8).hex()
    if prefix in (VAL_LEGACY_A, VAL_LEGACY_B, VAL_PQCT):
        return prefix, r.read(32).hex()
    raise ParseError("unrecognized confidential value prefix 0x%02x" % prefix)


def read_confidential_nonce(r):
    """CConfidentialNonce -> prefix byte."""
    prefix = r.read_u8()
    if prefix == NONCE_NULL:
        return prefix
    if prefix in (NONCE_EXPLICIT, NONCE_LEGACY_02, NONCE_LEGACY_03, NONCE_LEGACY_04):
        r.read(32)
        return prefix
    raise ParseError("unrecognized confidential nonce prefix 0x%02x" % prefix)


def parse_tx(r):
    """Parse one transaction. Mirrors UnserializeTransaction() exactly."""
    tx = {"version": None, "vin_prevouts": [], "vin_value_prefixes": [], "vout": []}
    tx["version"] = r.read_i32()
    version = tx["version"]
    # Single decision point, copied from UnserializeTransaction(): the version
    # selects the CT wire encoding for every input and output.
    f_ct = version == CT_VERSION or version in (PQCT_VERSION, PQCT_V5_VERSION)

    # Wire order is: vin count, all inputs, vout count, all outputs. The vout
    # count must be read AFTER the inputs; reading it first silently mis-aligns
    # every transaction that has at least one input.
    flags = 0
    have_vectors = True
    nin = r.read_compact_size()
    if nin == 0:
        # Witness serialization writes a dummy empty vin, then a flags byte.
        flags = r.read_u8()
        if flags != 0:
            nin = r.read_compact_size()
        else:
            have_vectors = False

    for _ in range(nin):
        prev_hash = r.read(32)[::-1].hex()
        prev_n = int.from_bytes(r.read(4), "little")
        tx["vin_prevouts"].append((prev_hash, prev_n))
        r.read_var_bytes()  # scriptSig
        r.read(4)           # nSequence
        if f_ct:
            value_prefix, _ = read_confidential_value(r)
        else:
            value_prefix = None
        tx["vin_value_prefixes"].append(value_prefix)

    nout = r.read_compact_size() if have_vectors else 0

    for _ in range(nout):
        out = {"value_prefix": None, "value_payload_hex": "", "nonce_prefix": None, "script_pubkey_hex": ""}
        if f_ct:
            out["value_prefix"], out["value_payload_hex"] = read_confidential_value(r)
            out["nonce_prefix"] = read_confidential_nonce(r)
            r.read_var_bytes()  # vchRangeproof
        else:
            out["value_payload_hex"] = r.read(8).hex()  # CAmount
        out["script_pubkey_hex"] = r.read_var_bytes().hex()
        tx["vout"].append(out)

    if flags & 1:
        for _ in range(nin):
            for _ in range(r.read_compact_size()):
                r.read_var_bytes()
        flags ^= 1
    if flags:
        raise ParseError("unknown transaction serialization flags 0x%02x" % flags)

    if version in (PQCT_VERSION, PQCT_V5_VERSION):
        r.read_var_bytes()  # vchPqctProof
        r.read(8)           # nPqctFee

    r.read(4)  # nLockTime
    return tx


def parse_block(raw, header_size):
    """Parse a serialized block -> [tx, ...]."""
    r = Reader(raw)
    r.read(header_size)
    tx_count = r.read_compact_size()
    txs = [parse_tx(r) for _ in range(tx_count)]
    if r.remaining() != 0:
        # Any trailing byte means the parse drifted. Fatal: reporting a partial
        # scan would look like a clean chain.
        raise ParseError("%d trailing bytes after %d transactions" % (r.remaining(), tx_count))
    return txs


# ---------------------------------------------------------------------------
# RPC
# ---------------------------------------------------------------------------

class Rpc:
    def __init__(self, url, user, password, timeout=180):
        self.url = url
        self.user = user
        self.password = password
        self.timeout = timeout
        self._id = 0
        self._auth = "Basic " + base64.b64encode(
            ("%s:%s" % (user, password)).encode()
        ).decode()

    def call(self, method, *params):
        self._id += 1
        payload = json.dumps({
            "jsonrpc": "1.0",
            "id": self._id,
            "method": method,
            "params": list(params),
        }).encode()
        request = urllib.request.Request(
            self.url, payload, {"Content-Type": "application/json"}
        )
        request.add_header("Authorization", self._auth)
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                body = json.loads(response.read().decode())
        except urllib.error.HTTPError as exc:
            raise SystemExit("RPC %s failed: HTTP %s %s" % (method, exc.code, exc.reason))
        except urllib.error.URLError as exc:
            raise SystemExit("RPC %s failed: %s (is rcpud running with -server=1?)"
                             % (method, exc.reason))
        if body.get("error"):
            raise SystemExit("RPC %s error: %s" % (method, body["error"]))
        return body["result"]


def resolve_credentials(args):
    if args.rpc_user is not None:
        return args.rpc_url, args.rpc_user, args.rpc_password or ""
    cookie = args.cookie_file
    if cookie is None:
        cookie = os.path.join(args.datadir or os.path.expanduser("~/.rcpu"), ".cookie")
    if not os.path.exists(cookie):
        raise SystemExit(
            "no RPC credentials: pass --rpc-user/--rpc-password or point --cookie-file at "
            "the node's .cookie (tried %s)" % cookie
        )
    with open(cookie, "r", encoding="utf-8") as handle:
        content = handle.read().strip()
    if ":" not in content:
        raise SystemExit("malformed cookie file %s" % cookie)
    user, password = content.split(":", 1)
    return args.rpc_url, user, password


# ---------------------------------------------------------------------------
# Scan
# ---------------------------------------------------------------------------

def new_bucket():
    return {"count": 0, "max_height": None, "samples": []}


def record(bucket, entry, height):
    bucket["count"] += 1
    if bucket["max_height"] is None or height > bucket["max_height"]:
        bucket["max_height"] = height
    if len(bucket["samples"]) < MAX_SAMPLES:
        bucket["samples"].append(entry)


def scan(args, rpc):
    result = {
        "ct_input_with_value": new_bucket(),
        "empty_scriptpubkey": new_bucket(),
        "legacy_nonce_02": new_bucket(),
        "legacy_commitment_outputs": new_bucket(),
        "legacy_commitment_utxos": new_bucket() if getattr(args, "utxo_replay", False) else None,
        "pqct_commitment_outputs": 0,
        "tx_version_counts": {},
        "blocks_scanned": 0,
        "heights_with_findings": 0,
        "cross_checked_blocks": 0,
        "header_size": None,
    }

    header_size = None
    spent_prevouts = set()
    legacy_utxos = {}

    for height in range(args.start_height, args.end_height + 1):
        block_hash = rpc.call("getblockhash", height)
        raw = bytes.fromhex(rpc.call("getblock", block_hash, 0))

        verbose = None
        if args.cross_check:
            verbose = rpc.call("getblock", block_hash, 2)
            result["cross_checked_blocks"] += 1

        txids = None
        if getattr(args, "utxo_replay", False):
            verbose1 = rpc.call("getblock", block_hash, 1)
            txids = verbose1["tx"]

        if header_size is None:
            # Detect the header size once; the whole chain uses the same one.
            last_error = None
            for candidate in (BLOCK_HEADER_SIZE_RANDOMX, BLOCK_HEADER_SIZE_PLAIN):
                try:
                    txs = parse_block(raw, candidate)
                except ParseError as exc:
                    last_error = exc
                    continue
                header_size = candidate
                print("detected %d-byte block header" % candidate, file=sys.stderr)
                break
            if header_size is None:
                raise last_error
        else:
            txs = parse_block(raw, header_size)

        if txids is not None and len(txids) != len(txs):
            raise SystemExit(
                "parser drift at height %d: %d txs parsed, verbosity-1 reports %d"
                % (height, len(txs), len(txids))
            )

        if verbose is not None:
            if len(verbose["tx"]) != len(txs):
                raise SystemExit(
                    "parser drift at height %d: %d txs parsed, node reports %d"
                    % (height, len(txs), len(verbose["tx"]))
                )
            for index, (parsed, node_tx) in enumerate(zip(txs, verbose["tx"])):
                node_spk = [out.get("scriptPubKey", {}).get("hex", "") for out in node_tx["vout"]]
                parsed_spk = [out["script_pubkey_hex"] for out in parsed["vout"]]
                if node_spk != parsed_spk:
                    raise SystemExit(
                        "parser drift at height %d tx %d: output scriptPubKey mismatch"
                        % (height, index)
                    )

        result["blocks_scanned"] += 1
        flagged = False

        for tx_index, tx in enumerate(txs):
            version = tx["version"]
            key = str(version)
            result["tx_version_counts"][key] = result["tx_version_counts"].get(key, 0) + 1
            f_ct = version == CT_VERSION or version in (PQCT_VERSION, PQCT_V5_VERSION)
            txid = txids[tx_index] if txids is not None else None
            if getattr(args, "utxo_replay", False):
                for prevout in tx["vin_prevouts"]:
                    spent_prevouts.add(prevout)

            # Check 1: confidential inputs that state a value.
            if f_ct:
                for vin_index, prefix in enumerate(tx["vin_value_prefixes"]):
                    if prefix is not None and prefix != VAL_NULL:
                        record(result["ct_input_with_value"],
                               {"height": height, "tx": tx_index,
                                "vin": vin_index, "prefix": "0x%02x" % prefix},
                               height)
                        # Inventory, not a violation: CT inputs legitimately carry
                        # a value. Only the hard checks below raise `flagged`.

            for vout_index, out in enumerate(tx["vout"]):
                # Check 2: unspendable output (no script at all) outside CT mode.
                if not f_ct and out["script_pubkey_hex"] == "":
                    record(result["empty_scriptpubkey"],
                           {"height": height, "tx": tx_index, "vout": vout_index},
                           height)
                    flagged = True

                # Check 3: legacy 0x02 nonce.
                if out["nonce_prefix"] == NONCE_LEGACY_02:
                    record(result["legacy_nonce_02"],
                           {"height": height, "tx": tx_index, "vout": vout_index},
                           height)
                    flagged = True

                # Check 4: inventory of commitment outputs.
                if out["value_prefix"] in (VAL_LEGACY_A, VAL_LEGACY_B):
                    record(result["legacy_commitment_outputs"],
                           {"height": height, "tx": tx_index, "vout": vout_index},
                           height)
                    if getattr(args, "utxo_replay", False):
                        if txid is None:
                            raise SystemExit("missing txid for UTXO replay")
                        legacy_utxos[(txid, vout_index)] = {
                            "height": height,
                            "value_prefix": "0x%02x" % out["value_prefix"],
                            "commitment": out["value_payload_hex"],
                        }
                elif out["value_prefix"] == VAL_PQCT:
                    result["pqct_commitment_outputs"] += 1

        if flagged:
            result["heights_with_findings"] += 1

        if args.progress_every and result["blocks_scanned"] % args.progress_every == 0:
            print(
                "scanned %d blocks (height %d): %d CT valued inputs, %d empty spk, %d legacy 0x02"
                % (result["blocks_scanned"], height,
                   result["ct_input_with_value"]["count"],
                   result["empty_scriptpubkey"]["count"],
                   result["legacy_nonce_02"]["count"]),
                file=sys.stderr,
            )

    if getattr(args, "utxo_replay", False):
        for (txid, vout_index), item in legacy_utxos.items():
            if (txid, vout_index) not in spent_prevouts:
                record(result["legacy_commitment_utxos"],
                       {"height": item["height"], "txid": txid,
                        "vout": vout_index, "prefix": item["value_prefix"],
                        "commitment": item["commitment"]},
                       item["height"])
        result["utxo_spent_count"] = len(spent_prevouts)
        result["utxo_legacy_output_count"] = len(legacy_utxos)

    return result, header_size


def evaluate(result, args):
    """Turn the raw inventory into the specific statements the sunset needs."""
    verdicts = []

    def gate(name, ok, detail, skipped=False):
        verdicts.append({"name": name, "ok": None if skipped else ok, "detail": detail})

    if result["blocks_scanned"] == 0:
        gate("scan_not_empty", False, "no blocks were scanned")
    else:
        gate("scan_not_empty", True, "%d blocks scanned" % result["blocks_scanned"])

    empty_spk = result["empty_scriptpubkey"]
    gate("no_empty_scriptpubkey", empty_spk["count"] == 0,
         "%d v1/v2 outputs have an empty scriptPubKey (max height %s)"
         % (empty_spk["count"], empty_spk["max_height"]))

    def nonce_gate(name, rule_height, rule_name):
        if rule_height is None:
            gate(name, None, "skipped: pass --%s to evaluate" % rule_name, skipped=True)
            return
        hits = [s for s in result["legacy_nonce_02"]["samples"] if s["height"] >= rule_height]
        # The sample list is capped, so also use the recorded maximum height.
        max_height = result["legacy_nonce_02"]["max_height"]
        ok = max_height is None or max_height < rule_height
        gate(name, ok,
             "%s=%d; %d legacy 0x02 nonces total, max height %s (%d in the kept sample at/after the rule)"
             % (rule_name, rule_height, result["legacy_nonce_02"]["count"], max_height, len(hits)))

    nonce_gate("no_legacy_nonce_after_ban_path_a", args.ban_path_a_height, "ban-path-a-height")
    nonce_gate("no_legacy_nonce_after_strict_rules", args.strict_rules_height, "strict-rules-height")

    sunset = args.ct_sunset_height
    legacy = result["legacy_commitment_outputs"]
    if sunset is None:
        gate("nothing_unspendable_above_sunset", None,
             "skipped: pass --ct-sunset-height to evaluate", skipped=True)
    else:
        ok = legacy["max_height"] is None or legacy["max_height"] < sunset
        gate("nothing_unspendable_above_sunset", ok,
             "nCTSunsetHeight=%d; %d legacy 0x08/0x09 commitment outputs, max height %s"
             % (sunset, legacy["count"], legacy["max_height"]))

    if getattr(args, "utxo_replay", False):
        utxos = result["legacy_commitment_utxos"]
        gate("no_unspent_legacy_commitments", utxos["count"] == 0,
             "%d legacy 0x08/0x09 commitment UTXOs remain unspent"
             % utxos["count"])
    else:
        gate("no_unspent_legacy_commitments", None,
             "skipped: pass --utxo-replay to evaluate", skipped=True)

    return verdicts


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--rpc-url", default="http://127.0.0.1:8332")
    parser.add_argument("--rpc-user")
    parser.add_argument("--rpc-password")
    parser.add_argument("--datadir", help="node datadir, used to locate .cookie")
    parser.add_argument("--cookie-file")
    parser.add_argument("--start-height", type=int, default=0)
    parser.add_argument("--end-height", type=int, required=True)
    parser.add_argument("--ban-path-a-height", type=int)
    parser.add_argument("--strict-rules-height", type=int)
    parser.add_argument("--ct-sunset-height", type=int)
    parser.add_argument("--output", help="write the JSON report here (default: stdout)")
    parser.add_argument("--no-cross-check", dest="cross_check", action="store_false",
                        help="skip the verbosity-2 parser cross-check (faster, less safe)")
    parser.add_argument("--utxo-replay", action="store_true",
                        help="track spent outpoints and report unspent legacy commitment UTXOs (requires --start-height 0)")
    parser.add_argument("--progress-every", type=int, default=1000)
    args = parser.parse_args()

    if args.start_height < 0 or args.end_height < args.start_height:
        raise SystemExit("invalid height range")
    if args.utxo_replay and args.start_height != 0:
        raise SystemExit("--utxo-replay requires --start-height 0")

    url, user, password = resolve_credentials(args)
    rpc = Rpc(url, user, password)
    chain_height = rpc.call("getblockcount")
    if args.end_height > chain_height:
        print("clamping --end-height %d to the node tip %d"
              % (args.end_height, chain_height), file=sys.stderr)
        args.end_height = chain_height

    print("scanning heights %d..%d over %s"
          % (args.start_height, args.end_height, url), file=sys.stderr)
    try:
        result, header_size = scan(args, rpc)
    except ParseError as exc:
        print("FATAL: block parse failed: %s" % exc, file=sys.stderr)
        print("FATAL: this is a scanner bug or an unannounced serialization change, "
              "not a chain finding.", file=sys.stderr)
        return 2

    verdicts = evaluate(result, args)
    report = {
        "rpc_url": url,
        "range": {"start": args.start_height, "end": args.end_height},
        "chain_height": chain_height,
        "header_size": header_size,
        "cross_checked_blocks": result["cross_checked_blocks"],
        "verdicts": verdicts,
        "totals": {
            "blocks_scanned": result["blocks_scanned"],
            "ct_input_with_value": result["ct_input_with_value"]["count"],
            "ct_input_with_value_max_height": result["ct_input_with_value"]["max_height"],
            "empty_scriptpubkey": result["empty_scriptpubkey"]["count"],
            "legacy_nonce_02": result["legacy_nonce_02"]["count"],
            "legacy_nonce_02_max_height": result["legacy_nonce_02"]["max_height"],
            "legacy_commitment_outputs": result["legacy_commitment_outputs"]["count"],
            "legacy_commitment_max_height": result["legacy_commitment_outputs"]["max_height"],
            "legacy_commitment_utxos": (result["legacy_commitment_utxos"]["count"]
                                        if result["legacy_commitment_utxos"] is not None else None),
            "legacy_commitment_utxos_max_height": (result["legacy_commitment_utxos"]["max_height"]
                                                   if result["legacy_commitment_utxos"] is not None else None),
            "utxo_spent_count": result.get("utxo_spent_count"),
            "utxo_legacy_output_count": result.get("utxo_legacy_output_count"),
            "pqct_commitment_outputs": result["pqct_commitment_outputs"],
            "tx_version_counts": result["tx_version_counts"],
            "heights_with_findings": result["heights_with_findings"],
        },
        "samples": {
            "ct_input_with_value": result["ct_input_with_value"]["samples"],
            "empty_scriptpubkey": result["empty_scriptpubkey"]["samples"],
            "legacy_nonce_02": result["legacy_nonce_02"]["samples"],
            "legacy_commitment_outputs": result["legacy_commitment_outputs"]["samples"],
            "legacy_commitment_utxos": (result["legacy_commitment_utxos"]["samples"]
                                        if result["legacy_commitment_utxos"] is not None else []),
        },
    }

    text = json.dumps(report, indent=2, sort_keys=True)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as handle:
            handle.write(text + "\n")
        print("report written to %s" % args.output, file=sys.stderr)
    else:
        print(text)

    label = {True: "PASS", False: "FAIL", None: "SKIP"}
    for verdict in verdicts:
        print("[%s] %s: %s" % (label[verdict["ok"]], verdict["name"], verdict["detail"]),
              file=sys.stderr)

    return 1 if any(v["ok"] is False for v in verdicts) else 0


if __name__ == "__main__":
    sys.exit(main())
