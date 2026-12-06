#!/usr/bin/env python3
# Copyright (c) 2026 The RCPU Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test confidential (rcpux1) receive addresses and descriptor backfill.

Exercises the Path-C receive flow end to end (the wallet default send path
for rcpux1 destinations since the Path C switch; existing Path B outputs
remain spendable):
 1. A fresh descriptor wallet generates a confidential address
    (rrcpux1... on regtest) whose validateaddress reports confidential=true.
 2. A payment sent to that address credits the correct amount after unlock
    (not a zeroed balance), and the received v2 output can be spent. The
    sender's default send path is Path C (nonce 0x04 || X), so this exercises
    UnblindValueWithKeyV2 scanning and confidential-input valuation.
 3. A wallet that only holds bech32 (84h) descriptors cannot issue
    confidential addresses before it is reloaded.
 4. After reloading, the missing confidential SPK managers are backfilled
    automatically and the same wallet can generate rcpux1 addresses.
 5. A private-keys-disabled wallet keeps failing (nothing to backfill).
 6. H-1 send policy: a bare bech32 (rcpu1) output is explicit, never Path A.
 7. rcpux1 sends stay confidential (Path C).
 7b/7c/7d. H-1 balance invariants: mixed explicit+confidential change
    succeeds, all-explicit outputs funded from a confidential input fail
    closed, and an explicit-only wallet pays a bare address fine.
 7e. Exact spend (no planned change) from a confidential UTXO to a bare
    address auto-adds a dust-sized confidential balancing change output
    instead of failing with "Confidential transaction blinding failed".
 7g. A mixed wallet (explicit + confidential UTXOs) folds a sub-dust explicit
    change into the fee instead of building a dust output.
 7h. A blinded input paying a bare rcpu1 address keeps a small confidential
    change (below the explicit dust threshold) and relays.
 7i. A legacy wallet holding a blinded UTXO reports the missing confidential
    descriptor / migration path instead of a bare "Insufficient funds".
 8. -ctlegacy=1 stays usable below nBanPathAHeight (probed at runtime).
"""

from decimal import Decimal

from test_framework.authproxy import JSONRPCException
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
)


class WalletConfidentialTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        self.chain = 'rcpuregtest'
        self.setup_clean_chain = True
        self.num_nodes = 1

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        self.log.info("Setting up wallets")
        node = self.nodes[0]
        node.createwallet(wallet_name="payer", descriptors=True)
        payer = node.get_wallet_rpc("payer")
        node.createwallet(wallet_name="receiver", descriptors=True)
        receiver = node.get_wallet_rpc("receiver")

        self.log.info("Mining coins for the payer")
        self.generatetoaddress(node, 101, payer.getnewaddress("", "bech32"))
        # Track whether a section was runtime-skipped so the final summary is honest.
        skipped_sections = []

        # ---- 1. Fresh descriptor wallet: confidential receive address ----
        # Generate a confidential address while the wallet is still unlocked,
        # then encrypt.  Encrypted wallets may need unlock for key derivation.
        self.log.info("Generating a confidential address, then encrypting the wallet")
        addr = receiver.getnewaddress("", "confidential")
        assert addr.startswith("rrcpux1"), addr
        info = receiver.validateaddress(addr)
        assert_equal(info["isvalid"], True)
        assert_equal(info["confidential"], True)
        assert_equal(info["confidential_version"], 2)
        assert_equal(info["view_key_bound"], True)
        # Non-regression: plain bech32 receive addresses still work.
        bech32_addr = receiver.getnewaddress("", "bech32")
        assert receiver.validateaddress(bech32_addr)["isvalid"]

        # ---- 2. Pay to the confidential address; balance must be exact ----
        self.log.info("Paying 0.8 to the confidential address")
        payer.sendtoaddress(addr, Decimal("0.8"))
        self.generatetoaddress(node, 1, payer.getnewaddress("", "bech32"))
        # Verify the confidential output is credited correctly before encryption
        assert_equal(receiver.getbalance(), Decimal("0.8"))

        receiver.encryptwallet("pass")
        # After encryption the wallet is locked; unlock to verify Path-C
        # unblinding still works with the encrypted wallet.
        receiver.walletpassphrase("pass", 100)
        assert_equal(receiver.getbalance(), Decimal("0.8"))

        # Spend the only received output. Besides signing, transaction creation
        # must recover its blinded value through UnblindConfidentialOutput using
        # the derived view key. Use the mempool fee for an exact balance
        # expectation without making fee-subtraction policy part of this test.
        payer_conf = payer.getnewaddress("", "confidential")
        spend_txid = receiver.sendtoaddress(payer_conf, Decimal("0.1"))
        spend_fee = node.getmempoolentry(spend_txid)["fees"]["base"]
        assert spend_fee > 0
        self.generatetoaddress(node, 1, payer.getnewaddress("", "bech32"))
        assert_equal(receiver.getbalance(), Decimal("0.7") - spend_fee)
        receiver.walletlock()
        # Note: cached balance is retained after locking; the wallet does not
        # actively re-unblind, so getbalance() may retain the pre-lock balance.

        # ---- 3. Only-bech32 wallet cannot issue confidential addresses ----
        self.log.info("Building a wallet with only bech32 (84h) descriptors")
        node.createwallet(wallet_name="oldw", disable_private_keys=False, blank=True, descriptors=True)
        oldw = node.get_wallet_rpc("oldw")
        descs = payer.listdescriptors(True)["descriptors"]
        bech32_descs = [d for d in descs if "/84h/" in d["desc"]]
        assert_equal(len(bech32_descs), 2)
        import_reqs = []
        for d in bech32_descs:
            import_reqs.append({
                "desc": d["desc"],
                "timestamp": "now",
                "active": True,
                "internal": d["internal"],
            })
        res = oldw.importdescriptors(import_reqs)
        assert all(r["success"] for r in res), res
        # In-process (before a reload) the wallet has no confidential SPKM and
        # must keep failing exactly like a pre-1.1.3 wallet.
        assert_raises_rpc_error(
            -12,
            "No confidential addresses available",
            oldw.getnewaddress, "", "confidential",
        )

        # ---- 4. Reload backfills the confidential SPK managers ----
        self.log.info("Reloading the wallet: confidential SPK managers must be backfilled")
        self.restart_node(0)
        node.loadwallet("oldw")
        oldw = node.get_wallet_rpc("oldw")
        addr2 = oldw.getnewaddress("", "confidential")
        assert addr2.startswith("rrcpux1"), addr2
        addr2_info = oldw.validateaddress(addr2)
        assert_equal(addr2_info["confidential"], True)
        assert_equal(addr2_info["confidential_version"], 2)
        assert_equal(addr2_info["view_key_bound"], True)

        # ---- 5. Disabled-private-keys wallet still fails ----
        self.log.info("A private-keys-disabled wallet keeps failing")
        node.createwallet(wallet_name="watchw", disable_private_keys=True, blank=True, descriptors=True)
        watchw = node.get_wallet_rpc("watchw")
        # No keys at all: the generic CanGetAddresses() check (-4) fires before the confidential-SPKM lookup.
        assert_raises_rpc_error(
            -4,
            "no available keys",
            watchw.getnewaddress, "", "confidential",
        )

        # ---- 6. H-1 send policy: bare rcpu1 output is EXPLICIT, never Path A ----
        # The wallet no longer falls back to Path A (0x02 rewind-nonce
        # commitment) for a recipient whose public key cannot be resolved.
        # Sending to a bare bech32 address must emit an explicit plaintext
        # output (numeric value in the RPC, not the string "confidential").
        self.log.info("Bare bech32 send must produce an explicit plaintext output")
        # The node was restarted in step 4; reload the payer/receiver wallets.
        node.loadwallet("payer")
        node.loadwallet("receiver")
        payer = node.get_wallet_rpc("payer")
        receiver = node.get_wallet_rpc("receiver")
        receiver.walletpassphrase("pass", 100)
        txid = payer.sendtoaddress(bech32_addr, Decimal("0.05"))
        decoded = node.getrawtransaction(txid, True)
        target = None
        for o in decoded["vout"]:
            spk = o["scriptPubKey"]
            if bech32_addr == spk.get("address") or bech32_addr in spk.get("addresses", []):
                target = o
                break
        assert target is not None, f"no vout pays {bech32_addr}: {decoded['vout']}"
        assert not isinstance(target["value"], str), f"expected explicit value, got {target['value']}"
        # The whole transaction must be accepted by the wallet even though the
        # payer also holds confidential (Path C) change from section 2: at
        # least one confidential output balances the confidential inputs.
        confidential_vouts = [o for o in decoded["vout"] if o["value"] == "confidential"]
        assert confidential_vouts, f"expected >=1 confidential output in mixed tx: {decoded['vout']}"

        # ---- 7. rcpux1 send stays confidential (Path C) ----
        self.log.info("rcpux1 send must stay confidential (Path C)")
        # A confidential address (rrcpux1...) decodes to an ordinary
        # witness_v0_keyhash scriptPubKey; the confidentiality lives in the
        # blinded value/nonce, not in the script itself.  getrawtransaction
        # therefore reports such outputs with the bare rrcpu1... spelling of
        # the same script (it cannot know the blinding key), so the target
        # output must be matched by scriptPubKey rather than by address.
        addr_spk = receiver.validateaddress(addr)["scriptPubKey"]
        txid2 = payer.sendtoaddress(addr, Decimal("0.05"))
        decoded2 = node.getrawtransaction(txid2, True)
        target2 = None
        for o in decoded2["vout"]:
            spk = o["scriptPubKey"]
            if addr_spk == spk.get("hex"):
                target2 = o
                break
        assert target2 is not None, f"no vout pays {addr} (spk {addr_spk}): {decoded2['vout']}"
        assert_equal(target2["value"], "confidential")

        # ---- 7b. Confidential-only wallet: mixed explicit + Path-C change succeeds ----
        # Regression for the H-1 balance invariant: a wallet whose UTXO set is
        # entirely confidential (Path C) must still be able to pay a bare
        # rcpu1 address when the change output stays confidential
        # (-changetype=confidential): an explicit output plus a confidential
        # change is a valid mixed transaction.
        self.log.info("Confidential UTXO pays a bare address with confidential change")
        # Give the payer confirmed coins first: sections 6/7 spent its only
        # confirmed UTXOs, and a CT (nVersion=3 / v3-policy) child spending an
        # unconfirmed confidential change is capped at 1000 vbytes and would be
        # silently refused by the mempool (the wallet returns a txid but the tx
        # never relays). Confirm those two txs before funding the mixer so the
        # funding send below spends confirmed inputs.
        self.generatetoaddress(node, 1, payer.getnewaddress("", "bech32"))
        node.createwallet(wallet_name="mixer", descriptors=True)
        mixer = node.get_wallet_rpc("mixer")
        mixer_conf = mixer.getnewaddress("", "confidential")
        payer.sendtoaddress(mixer_conf, Decimal("0.3"))
        self.generatetoaddress(node, 1, payer.getnewaddress("", "bech32"))
        assert_equal(mixer.getbalance(), Decimal("0.3"))
        self.restart_node(0, extra_args=["-changetype=confidential"])
        node.loadwallet("mixer")
        mixer = node.get_wallet_rpc("mixer")
        txid7b = mixer.sendtoaddress(bech32_addr, Decimal("0.05"))
        decoded7b = node.getrawtransaction(txid7b, True)
        target7b = None
        for o in decoded7b["vout"]:
            spk = o["scriptPubKey"]
            if bech32_addr == spk.get("address") or bech32_addr in spk.get("addresses", []):
                target7b = o
                break
        assert target7b is not None, f"no vout pays {bech32_addr}: {decoded7b['vout']}"
        assert not isinstance(target7b["value"], str), f"bare target must be explicit, got {target7b['value']}"
        change7b = [o for o in decoded7b["vout"] if o["value"] == "confidential"]
        assert change7b, f"expected confidential Path-C change: {decoded7b['vout']}"

        # ---- 7c. Explicit-only wallet pays a bare address ----
        # A wallet holding only explicit UTXOs (plain coinbase) sending to a
        # bare address must succeed, with the target vout reported as a
        # numeric amount (explicit).
        self.log.info("Explicit-only UTXOs pay a bare address with a numeric vout")
        self.restart_node(0)
        node.createwallet(wallet_name="pure", descriptors=True)
        pure = node.get_wallet_rpc("pure")
        self.generatetoaddress(node, 101, pure.getnewaddress("", "bech32"))
        txid7c = pure.sendtoaddress(bech32_addr, Decimal("0.05"))
        decoded7c = node.getrawtransaction(txid7c, True)
        target7c = None
        for o in decoded7c["vout"]:
            spk = o["scriptPubKey"]
            if bech32_addr == spk.get("address") or bech32_addr in spk.get("addresses", []):
                target7c = o
                break
        assert target7c is not None, f"no vout pays {bech32_addr}: {decoded7c['vout']}"
        assert not isinstance(target7c["value"], str), f"expected explicit value, got {target7c['value']}"
        # Confirm the 7c send: with unconfirmed coins still in the mempool the
        # section-8 balance delta would be off by the 7c amount (the block
        # mined there confirms both txs), so pin it down here to keep the
        # per-section balance accounting exact.  Payer is not reloaded after
        # the section-7c restart, so mine to a fresh address of the only
        # loaded wallet; the coinbase accrues there and nothing downstream
        # depends on it.
        self.generatetoaddress(node, 1, pure.getnewaddress("", "bech32"))

        # ---- 7c-bis. Explicit-only exact spend must fall back to v2 ----
        # A wallet whose only UTXO is explicit and which pays its entire
        # balance to a bare address produces no change. Before P2-3 this was
        # serialized as v3 with all-explicit outputs, hit the all-explicit-v3
        # policy rule, and never relayed even though consensus accepts it.
        self.log.info("Explicit-only exact spend uses v2, not all-explicit v3")
        node.createwallet(wallet_name="exact", descriptors=True)
        exact = node.get_wallet_rpc("exact")
        exact_addr = exact.getnewaddress("", "bech32")
        pure.sendtoaddress(exact_addr, Decimal("0.1"))
        self.generatetoaddress(node, 1, pure.getnewaddress("", "bech32"))
        assert_equal(exact.getbalance(), Decimal("0.1"))
        txid_exact = exact.sendtoaddress(bech32_addr, Decimal("0.1"), "", "", True)
        decoded_exact = node.getrawtransaction(txid_exact, True)
        assert_equal(decoded_exact["version"], 2)
        self.generatetoaddress(node, 1, pure.getnewaddress("", "bech32"))
        assert_equal(exact.getbalance(), Decimal("0"))

        # ---- 7d. Confidential input into all-explicit outputs fails closed ----
        # The all-explicit output set cannot be forced via -changetype alone:
        # resolve_change_key() upgrades any wallet-owned change key to Path C
        # regardless of the address format, so an own-address change always
        # produces a confidential output. The constructible form is a coin
        # control change to a *foreign* address: the mixer wallet's only UTXOs
        # are Path C (confidential), and change_address=bech32_addr (owned by
        # payer, not mixer) makes both the target and the change plaintext.
        # With no blinded output to absorb the confidential input's blinding
        # factor, BlindTransaction must refuse the tx (fail-closed), never
        # emit an unbalanced commitment. Failure surfaces as RPC_WALLET_ERROR
        # (-4) through the send path's FundTransaction -> CreateTransaction.
        self.log.info("Confidential input into only-explicit outputs must fail closed")
        self.restart_node(0, extra_args=["-changetype=bech32"])
        node.loadwallet("mixer")
        mixer = node.get_wallet_rpc("mixer")
        assert_raises_rpc_error(
            -4,
            "Confidential transaction blinding failed",
            mixer.send, outputs=[{bech32_addr: Decimal("0.05")}],
            options={"change_address": bech32_addr},
        )

        # ---- 7e. Exact spend to a bare address must succeed with zero change ----
        # M-3 used to reject a confidential input paying an explicit recipient
        # with no change. The wallet now adds a zero-value confidential change
        # output, which balances the input blind without reducing the recipient.
        self.log.info("Exact spend from a confidential UTXO to a bare address uses zero-value confidential change")
        self.restart_node(0, extra_args=["-changetype=confidential"])
        node.loadwallet("mixer")
        mixer = node.get_wallet_rpc("mixer")
        node.createwallet(wallet_name="sweeper", descriptors=True)
        sweeper = node.get_wallet_rpc("sweeper")
        sweeper_conf = sweeper.getnewaddress("", "confidential")
        mixer.sendtoaddress(sweeper_conf, Decimal("0.2"))
        self.generatetoaddress(node, 1, mixer.getnewaddress("", "bech32"))
        assert_equal(sweeper.getbalance(), Decimal("0.2"))
        txid = sweeper.sendtoaddress(bech32_addr, Decimal("0.2"), "", "", True)
        assert_equal(sweeper.gettransaction(txid)["confirmations"], 0)
        self.sync_all()

        # ---- 7f. sendall to a bare address now uses zero-value change ----
        # Regression for the reported wallet bug: sendall counted confidential
        # (blinded) inputs as 0, so a wallet whose UTXOs were confidential
        # always failed with "Total value of UTXO pool too low". sendall now
        # resolves real values, and an exact explicit target gets a zero-value
        # confidential balancing change instead of the old M-3 rejection.
        self.log.info("sendall sweeps a confidential-only wallet to a bare address")
        node.createwallet(wallet_name="sweepall", descriptors=True)
        sweepall = node.get_wallet_rpc("sweepall")
        sweepall_conf = sweepall.getnewaddress("", "confidential")
        self.generatetoaddress(node, 101, mixer.getnewaddress("", "bech32"))
        mixer.sendtoaddress(sweepall_conf, Decimal("0.2"))
        self.generatetoaddress(node, 1, mixer.getnewaddress("", "bech32"))
        assert_equal(sweepall.getbalance(), Decimal("0.2"))
        bare_sweep_res = sweepall.sendall([mixer.getnewaddress("", "bech32")])
        assert_equal(bare_sweep_res["complete"], True)
        assert_equal(sweepall.gettransaction(bare_sweep_res["txid"])["confirmations"], 0)
        self.generatetoaddress(node, 1, mixer.getnewaddress("", "bech32"))
        assert_equal(sweepall.getbalance(), Decimal("0"))

        # Fund the same wallet again for the confidential-target sweep.
        mixer.sendtoaddress(sweepall_conf, Decimal("0.2"))
        self.generatetoaddress(node, 1, mixer.getnewaddress("", "bech32"))
        assert_equal(sweepall.getbalance(), Decimal("0.2"))
        # Sweep to a confidential address: the payee output itself is blinded,
        # so the wallet can balance without an explicit M-3 fallback.
        sweep_conf_res = sweepall.sendall([mixer.getnewaddress("", "confidential")])
        assert_equal(sweep_conf_res["complete"], True)
        sweep_conf_tx = node.getrawtransaction(sweep_conf_res["txid"], True)
        conf_payees = [o for o in sweep_conf_tx["vout"] if o["value"] == "confidential"]
        assert_equal(len(conf_payees), 1)  # blinded payee, no balancing change
        self.generatetoaddress(node, 1, mixer.getnewaddress("", "bech32"))
        assert_equal(sweepall.getbalance(), Decimal("0"))

        # ---- 7f2. Transparent-only wallet sweeping to a confidential address ----
        # Regression: all-explicit inputs + one blinded recipient + no change
        # left a single confidential output with zero input blinds. The M-2
        # guard in BlindTransaction rejects that, so every such send failed
        # with "Confidential transaction blinding failed" (e.g. a migrated,
        # explicit-only wallet doing sendall to an rcpux1... address). The
        # wallet now adds a zero-value confidential change output to give the
        # Pedersen tally a second commitment to balance against.
        self.log.info("sendall from an explicit-only wallet to a confidential address")
        node.createwallet(wallet_name="explicit_sweep", descriptors=True)
        explicit_sweep = node.get_wallet_rpc("explicit_sweep")
        explicit_dest = explicit_sweep.getnewaddress("", "bech32")
        mixer.sendtoaddress(explicit_dest, Decimal("0.2"))
        self.generatetoaddress(node, 1, mixer.getnewaddress("", "bech32"))
        assert_equal(explicit_sweep.getbalance(), Decimal("0.2"))
        explicit_sweep_res = explicit_sweep.sendall([mixer.getnewaddress("", "confidential")])
        assert_equal(explicit_sweep_res["complete"], True)
        explicit_sweep_tx = node.getrawtransaction(explicit_sweep_res["txid"], True)
        explicit_conf_outs = [o for o in explicit_sweep_tx["vout"] if o["value"] == "confidential"]
        assert_equal(len(explicit_conf_outs), 2)  # blinded payee + zero-value balancing change
        self.generatetoaddress(node, 1, mixer.getnewaddress("", "bech32"))
        assert_equal(explicit_sweep.getbalance(), Decimal("0"))

        # ---- 7g. Mixed wallet: sub-dust explicit change must be folded ----
        # R-6: min_change must follow whether *this* change will be blinded, not
        # the wallet-level change_type (promoted to CONFIDENTIAL as soon as the
        # wallet holds any blinded UTXO). For an all-explicit selection the
        # change is demoted to explicit, so a sub-dust remainder must be folded
        # into the fee; keeping it would build a dust output that the dust
        # policy rejects at broadcast time (the original M-1 symptom).
        self.log.info("Mixed wallet folds a sub-dust explicit change into the fee")
        try:
            node.loadwallet("pure")
        except JSONRPCException:
            pass  # already loaded
        # The proxy captured at 7b is stale: sections 7c/7d restarted the node,
        # which rotates the RPC cookie.
        pure = node.get_wallet_rpc("pure")
        node.createwallet(wallet_name="mixed", descriptors=True)
        mixed = node.get_wallet_rpc("mixed")
        mixer.sendtoaddress(mixed.getnewaddress("", "confidential"), Decimal("0.2"))
        self.generatetoaddress(node, 1, mixer.getnewaddress("", "bech32"))
        pure.sendtoaddress(mixed.getnewaddress("", "bech32"), Decimal("0.3"))
        self.generatetoaddress(node, 1, pure.getnewaddress("", "bech32"))
        assert_equal(mixed.getbalance(), Decimal("0.5"))

        explicit_utxos = [u for u in mixed.listunspent()
                          if isinstance(u["amount"], Decimal) and u["amount"] == Decimal("0.3")]
        assert_equal(len(explicit_utxos), 1)
        mixed_utxo = explicit_utxos[0]

        # Sweep the leftover so the fee-adjusted remainder walks across the
        # dust window; the PSBT is never broadcast, so a single UTXO suffices.
        dust_explicit = Decimal("0.00000294")  # 294 sat at the default 3 sat/vB
        folded = 0
        for leftover in range(1, 800, 5):
            amount = Decimal("0.3") - Decimal(leftover) / Decimal(100000000)
            try:
                funded = mixed.walletcreatefundedpsbt(
                    [{"txid": mixed_utxo["txid"], "vout": mixed_utxo["vout"]}],
                    [{bech32_addr: amount}],
                    0,
                    {"add_inputs": False, "lockUnspents": False, "fee_rate": 1},
                    True,
                )
            except JSONRPCException:
                continue
            vouts = node.decodepsbt(funded["psbt"])["tx"]["vout"]
            values = [o["value"] for o in vouts]
            assert all(isinstance(v, Decimal) for v in values), \
                f"R-6: unexpected blinded output in an all-explicit spend: {values}"
            assert all(v >= dust_explicit for v in values), \
                f"R-6: dust output built for leftover {leftover} sat: {values}"
            if len(vouts) == 1:
                folded += 1
        assert folded > 0, "no sweep point folded the change; the R-6 window was not exercised"
        self.generatetoaddress(node, 1, mixer.getnewaddress("", "bech32"))

        # ---- 7h. Blinded input + bare rcpu1 payee keeps a confidential change ----
        # R-6 guard rail: the sub-dust fold exercised by 7g may only apply when
        # the change is explicit. Spending a blinded input to an explicit
        # recipient needs a blinded change to absorb the input's blind factor,
        # so that change may be worth less than the explicit dust threshold and
        # must still be built and relayed.
        self.log.info("Blinded input + bare rcpu1 payee keeps a confidential change")
        node.createwallet(wallet_name="ctchange", descriptors=True)
        ctchange = node.get_wallet_rpc("ctchange")
        mixer.sendtoaddress(ctchange.getnewaddress("", "confidential"), Decimal("0.2"))
        self.generatetoaddress(node, 1, mixer.getnewaddress("", "bech32"))
        assert_equal(ctchange.getbalance(), Decimal("0.2"))
        ct_utxo = ctchange.listunspent()[0]

        # Walk the payment up until the change stays positive. The first
        # amounts leave nothing for change, and a blinded input paying an
        # explicit recipient without change must fail closed (M-3); the first
        # amount that works keeps a small blinded change.
        sent = None
        last_error = None
        for remainder in range(300, 12000, 200):
            amount = Decimal("0.2") - Decimal(remainder) / Decimal(100000000)
            try:
                res = ctchange.send(
                    outputs=[{bech32_addr: amount}],
                    options={"inputs": [{"txid": ct_utxo["txid"], "vout": ct_utxo["vout"]}],
                             "fee_rate": 1},
                )
            except JSONRPCException as exc:
                last_error = str(exc.error.get("message", ""))
                continue
            sent = (res, amount)
            break
        assert sent is not None, f"no amount produced a spendable confidential change (last error: {last_error})"
        res, amount = sent
        decoded_ct = node.getrawtransaction(res["txid"], True)
        payee = [o for o in decoded_ct["vout"]
                 if bech32_addr == o["scriptPubKey"].get("address")
                 or bech32_addr in o["scriptPubKey"].get("addresses", [])]
        assert_equal(len(payee), 1)
        assert_equal(payee[0]["value"], amount)
        conf_change = [o for o in decoded_ct["vout"] if o["value"] == "confidential"]
        assert_equal(len(conf_change), 1)
        # The transaction was accepted by the mempool, i.e. the small blinded
        # change is not a dust output.
        node.getmempoolentry(res["txid"])
        self.generatetoaddress(node, 1, mixer.getnewaddress("", "bech32"))
        assert ctchange.getbalance() < Decimal("0.0001"), \
            f"confidential change was not the small remainder: {ctchange.getbalance()}"

        # ---- 7i. Legacy wallet: confidential change refused with a reason ----
        # H-2/R-2: a BDB (legacy) wallet has no confidential descriptor, so it
        # can never derive a blinded change destination. It also cannot *hold* a
        # blinded UTXO here: Path-A outputs are banned from regtest height 0
        # (nCTStrictRulesHeight=0), and a Path-B/C output needs a recipient
        # descriptor it does not have. What stays reachable — and is what a
        # migrating user actually hits — is the refusal to build confidential
        # change: it must name the missing descriptor instead of failing later
        # inside ReserveDestination, and the wallet must keep working for plain
        # explicit payments.
        self.log.info("Legacy wallet reports the confidential-change migration path")
        # Ubuntu CI builds without BDB (libdb 5.3 is not the 4.8 ABI), so
        # createwallet(descriptors=False) fails there. Skip only the legacy
        # assertions in that case; the BECH32 fallback itself is exercised by
        # 7g/7h and by the descriptor wallets below.
        legacy_supported = True
        try:
            node.createwallet(wallet_name="legacyw", descriptors=False)
        except JSONRPCException as e:
            if "Compiled without bdb support" not in e.error["message"]:
                raise
            legacy_supported = False
            self.log.info("Node was built without BDB; skipping the legacy-wallet assertions")
        if legacy_supported:
            legacyw = node.get_wallet_rpc("legacyw")
            legacy_bech32 = legacyw.getnewaddress("", "bech32")
            mixer.sendtoaddress(legacy_bech32, Decimal("0.5"))
            self.generatetoaddress(node, 1, mixer.getnewaddress("", "bech32"))
            try:
                legacyw.send(
                    [{bech32_addr: Decimal("0.1")}],
                    options={"change_type": "confidential"},
                )
                raise AssertionError("legacy wallet unexpectedly built a confidential change")
            except JSONRPCException as e:
                assert "has no confidential descriptor" in e.error["message"], e.error
            # The same wallet still pays explicit addresses normally.
            txid_legacy = legacyw.send([{bech32_addr: Decimal("0.1")}])["txid"]
            assert txid_legacy in node.getrawmempool(), txid_legacy

        # ---- 8. -ctlegacy=1 usable below nBanPathAHeight (runtime probe) ----
        # H-1: the wallet refuses -ctlegacy=1 once the tip has reached the
        # chain's nBanPathAHeight (testnet: 0 -> banned from genesis; regtest:
        # INT_MAX -> never reached). The constant is not exposed over RPC, so
        # probe the wallet gate itself at runtime: a refusal with the
        # "banned at this height" error means Path A is disabled on this chain
        # and section 8 is a no-op here; otherwise the send below the gate must
        # succeed, the Path A output must be "confidential" in the RPC, and it
        # must remain scannable/spendable by the receiver (H-1: historical
        # Path A UTXOs stay usable). The wallet gate itself is covered by the
        # consensus unit test tx_verify_tests.cpp (nBanPathAHeight=200).
        self.log.info("-ctlegacy=1 below/at nBanPathAHeight (probed at runtime)")
        self.restart_node(0, extra_args=["-ctlegacy=1"])
        node = self.nodes[0]
        node.loadwallet("payer")
        node.loadwallet("receiver")
        payer = node.get_wallet_rpc("payer")
        receiver = node.get_wallet_rpc("receiver")
        receiver.walletpassphrase("pass", 100)
        balance_before = receiver.getbalance()
        try:
            txid3 = payer.sendtoaddress(bech32_addr, Decimal("0.05"))
        except JSONRPCException as exc:
            message = str(exc.error.get("message", ""))
            if "banned at this height" not in message:
                raise
            # Path A is banned from genesis on this chain (e.g. testnet with
            # nBanPathAHeight=0): the wallet correctly refuses -ctlegacy=1.
            # Expecting a successful Path A send here would fail by design;
            # the gate behavior itself is asserted by tx_verify_tests.cpp.
            skipped_sections.append("8: Path-A banned at this height; -ctlegacy correctly refused")
            self.log.info("nBanPathAHeight reached; -ctlegacy=1 refused by the wallet; skipping section 8")
            return
        decoded3 = node.getrawtransaction(txid3, True)
        target3 = None
        for o in decoded3["vout"]:
            spk = o["scriptPubKey"]
            if bech32_addr == spk.get("address") or bech32_addr in spk.get("addresses", []):
                target3 = o
                break
        assert target3 is not None, f"no vout pays {bech32_addr}: {decoded3['vout']}"
        assert_equal(target3["value"], "confidential")
        self.generatetoaddress(node, 1, payer.getnewaddress("", "bech32"))
        assert_equal(receiver.getbalance(), balance_before + Decimal("0.05"))
        if skipped_sections:
            self.log.info("Skipped sections: %s", "; ".join(skipped_sections))

if __name__ == "__main__":
    WalletConfidentialTest().main()



