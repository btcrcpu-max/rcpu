# RCPU Core

[![License](https://img.shields.io/badge/License-MIT-blue.svg)](COPYING)
[![Release](https://img.shields.io/github/v/release/btcrcpu-max/rcpu)](https://github.com/btcrcpu-max/rcpu/releases)

RCPU is a CPU-mineable, post-quantum cryptocurrency. It is forked from Bitcoin
Core 27.0, replaces SHA-256 PoW with **RandomX** for ASIC resistance, and adds
an **Etchash light-verification dual-algo** mode from block 21,000. ML-DSA-65
signatures activate at block 40,000; the legacy Confidential Transactions (CT)
pool is retired. Mainnet PQ CT v5 is scheduled for block 100,000 under the Route A conditional internal GO, and transparent
PQ M-of-N script activation is scheduled for block 90,000.

**Repository**: https://github.com/btcrcpu-max/rcpu  
**Current release**: **v2.5.9**

## Release hygiene

Release managers and contributors who create tags must install the repository
hook once per clone:

```bash
contrib/install-hooks.sh
```

The `pre-push` hook rejects any `v*` tag whose **tag tree** does not match the
release commit, and rejects unsigned tags. Miner `miner-v*` tags are rejected
here because this node repository has no miner version file; push those from
the miner repository with its own guard. Both Release Full and Release GUI
repeat the node check in `tag-guard`; if that node tag fails validation, the
full workflow's `tag-reject` job deletes the just-pushed tag. See
`doc/release-process.md` for the one-command flow.

Every release publishes `SHA256SUMS.txt` and its detached signature
`SHA256SUMS.txt.asc`. Release key fingerprint:
`934D5BC95DD4B3ACFEF521B9547633501FE4B8EE`. Verify the signature with the key in
`RCPU-DEV-GPG-KEY.asc`, then verify the downloaded assets with
`sha256sum -c SHA256SUMS.txt`. The Linux tarball is self-describing: it includes
an inner `SHA256SUMS` and `SHA256SUMS.asc`, this README, `COPYING`, the release
notes and the public release key.

---

## PQ activation and ECDSA sunset

| Height | Event |
|---:|---|
| **40000** | ML-DSA-65 PQ wallet addresses become available on mainnet |
| **90000** | Transparent PQ M-of-N script activation |
| **100000** | PQ CT v5 activation (Route A conditional internal GO) |
| **145120** | ECDSA spend path retires; non-PQ spends are rejected |

The node wallet can generate, store, back up, restore and spend
wallet-custodied ML-DSA-65 keys. Each wallet has a legacy index-0 PQ address
and can allocate additional external PQ receive addresses. The PQ address is a
P2WSH address:

```bash
rcpu-cli getpqaddress
rcpu-cli getnewaddress "" pq
rcpu-cli getpqinfo
```

Mainnet `getpqaddress` refuses before block 40000. Testnet opens at 35000;
regtest is available for tests. The Qt Receive dialog has **PQ address** and
**New PQ address** buttons; both prompt for unlock when the wallet is locked.

Important:

- new wallets establish the PQ recovery seed at wallet creation. Existing
  wallets establish/read it only when they already have a PQ key or a seed
  record; a pure ECDSA wallet is not given a seed or pre-expanded PQ keys.
  Writing a seed raises the wallet minimum version to `FEATURE_PQ_SEED`; that
  upgrade is one-way, and older binaries must not reopen the wallet. New PQ
  addresses and automatic transparent/PQCT change are deterministically derived
  from that seed; the legacy index-0 key and keys created before the seed are
  independent ML-DSA-65 keys and remain preserved. Automatic change rotates
  internal indexes, falling back to index 0 if the wallet is locked;
- there is no standard BIP32 chain derivation, mnemonic phrase or watch-only
  seed import. The recovery seed is a 32-byte value (64 hex characters) exported
  with `dumppqseed` (an object containing `seed`, `legacy_keys`,
  `backup_required` and `warning`) and restored with `importpqseed`. Importing
  derives the whole current PQ index space and, by default, automatically
  rescans the chain; new addresses/change reuse remaining derived indexes;
- opening a wallet that contains a seed record and PQ keys automatically derives
  missing seed-backed PQ keys. If the backup was made before the first PQ key,
  the wallet derives a small recovery window (external 0..19 and internal
  1000..1019) so the first post-backup transactions remain discoverable without
  expanding the whole 2000-key space. A seeded wallet with no observed PQ usage
  keeps only that window; once PQ usage or a non-default allocation cursor is
  present, the full index space is expanded. If expansion adds keys, the wallet
  schedules a rescan from its birth height after chain attachment. The pending
  rescan is persisted in the wallet; if the node lacks the required pruned or
  assumeutxo blocks, the wallet still loads and `getpqinfo.pq_rescan_pending`
  remains true for a later retry on a fully synced non-pruned node. New PQ
  address allocation is refused while a recovery rescan is pending, preventing
  reuse of a received-but-not-yet-scanned index. Encrypted wallets perform the
  same expansion and run the pending rescan, off the Qt UI thread, after unlock.
  `getpqinfo` lists allocated/used addresses and reports real `used` flags,
  rather than displaying every pre-derived key;
- the recovery seed and PQ secrets are encrypted with the wallet master key
  when the wallet is encrypted and cleared on lock;
- `backupwallet` includes the PQ keys and recovery seed; losing `wallet.dat`
  without a backup loses the PQ funds. A seed only reconstructs keys created
  after the seed was established, so a wallet that already had legacy PQ keys
  needs one fresh `wallet.dat` backup after the seed is created; `getpqinfo`
  reports this as `seed_legacy_keys=true` and `dumppqseed` reports
  `legacy_keys=true`. A wallet with a seed requires a binary that understands the
  seed record; do not downgrade it. Restoring an older wallet backup now expands
  missing seed-derived addresses and rescans automatically. If only the seed is
  available, use `importpqseed` and the automatic rescan;
- PQ transactions cannot use RBF;
- `walletprocesspsbt` can sign PQ P2WSH inputs;
- standard transactions are capped at 8 `OP_CHECKPQCSIG` checks (relay policy,
  not consensus).

See [doc/release-notes.md](doc/release-notes.md) for the current release
history.

---

## What RCPU is

- **RandomX Proof-of-Work**: CPU-optimized, ASIC/GPU resistant (primary
  algorithm).
- **Etchash dual-algorithm** (height ≥ 21,000): ECIP-1099-style light
  verification on version-bit-30 blocks, competing freely with RandomX.
- **Post-quantum ownership**: ML-DSA-65 signatures activate at block 40,000.
- **PQ CT v5**: mainnet activation is scheduled at block 100,000 under the
  Route A conditional internal GO; testnet rehearsal is at block 40,000.
  This is internal risk acceptance, not a formal proof or external audit.
- **ASERT difficulty adjustment**: 2-day half-life, adjusted every block.
- **5-minute block time**: 288 blocks per day.
- **No pre-mine, no ICO.**
- **Subsidy**: 5,000 RCPU per block from height 1; halved every 210,000
  blocks; after 10 halvings a 1 RCPU tail remains.

## Current parameters

| Parameter | Value |
|---|---|
| P2P Port | **7227** |
| RPC Port | **7337** |
| PQ Activation | Block **40000** (mainnet), **35000** (testnet) |
| PQ CT v5 Activation | Block **100000** (mainnet), **40000** (testnet), **600** (regtest) |
| ECDSA Sunset | Block **145120** |
| ASERT Activation | Block **0** (genesis) |
| Dual-Algo Activation | Block **21,000** (activated 2026-11-02) |
| Etchash Epoch Length | **6000** blocks |
| Etchash Result Byte Order | **big-endian** from block 21,000 |
| Version Bit for Etchash | bit 30 (`0x40000000`) |
| Genesis nTime | **1788566400** (2026-09-05 UTC) |
| Block Time | 5 minutes |
| Halving Interval | 210,000 blocks |
| Block subsidy | 5,000 RCPU from height 1; genesis is 50 RCPU |
| After 10 halvings | 1 RCPU per block (tail emission, no hard cap) |
| Approx. subsidy by height 2,100,000 | ~2.10B RCPU (then +105,120 RCPU/year) |

Canonical values: [doc/consensus-params.md](doc/consensus-params.md).
If this README disagrees with that file or the code, the code wins.

## Address formats

- **`rcpu1...`** — transparent Bech32/P2WSH address. Use this for normal
  payments.
- **PQ P2WSH address** — generated by `getpqaddress`, also starts `rcpu1q...`
  but is a distinct P2WSH program. Use `getaddressinfo` or `getpqinfo` to
  distinguish it. It becomes spendable at PQ activation.

Base58 legacy addresses (`1...` / `3...`) are recognized for round-trip
compatibility, but wallet RPCs reject `legacy` on mainnet
(`getnewaddress` / `getrawchangeaddress`), and WIF private keys remain
disabled. Do not generate Base58 addresses with the wallet.

## Genesis block

Treat genesis `nTime = 1788566400` (2026-09-05 UTC) as the launch timestamp.
The coinbase news string is a frozen development artifact and is not the
block date. Do not change either value.

## Quick start

### Desktop GUI (optional)

```bash
# Ubuntu 22.04 / 24.04 GUI dependencies
sudo apt-get install -y qtbase5-dev qttools5-dev qttools5-dev-tools \
  libqrencode-dev libminiupnpc-dev libminiupnpc17 libprotobuf-dev protobuf-compiler

sudo apt-get install -y build-essential libtool autotools-dev automake \
  pkg-config bsdmainutils python3 cmake curl ca-certificates patch \
  libevent-dev libboost-dev libsqlite3-dev

sudo bash scripts/build-randomx.sh   # pinned v1.2.1, same as CI/Docker
./autogen.sh
./configure --with-gui=qt5
make -j$(nproc)

./src/qt/rcpu-qt
```

If `libminiupnpc.so` is missing at runtime:

```bash
sudo apt-get install -y libminiupnpc17
# or disable UPnP (off by default)
./src/qt/rcpu-qt -upnp=0
```

### Headless node

```bash
sudo apt-get install -y build-essential libtool autotools-dev automake \
  pkg-config bsdmainutils python3 cmake curl ca-certificates patch \
  libevent-dev libboost-dev libsqlite3-dev

sudo bash scripts/build-randomx.sh
./autogen.sh
./configure --without-gui --disable-bench
make -j$(nproc)
make check

./src/rcpud -daemon
./src/rcpu-cli getblockchaininfo
```

RPC authentication uses the `.cookie` file by default. Do not put an RPC
password on the command line.

## Historical hard forks

These are already active; they are kept here for operators syncing old data.

### v1.4.14 — block 29,909

From block 29,909, the dual-algo difficulty re-anchors an algorithm whose last
block is older than 12 hours. The target is taken from that last block and the
one-step increase is capped at 8x (`nDualAlgoMaxDrop`) or `powLimit`, whichever
is lower. The cap applies to the resume block itself; following blocks anchor
on it and continue with normal ASERT. A 13-hour gap is ≥ 1.20x, not 8x; the cap
binds only for gaps beyond about 6 days.

### v1.4.27 — block 31,939

From block 31,939, an algorithm that has produced no block since dual-algo
activation (21,000) re-anchors to the activation anchor instead of staying
pinned at `powLimit`: its resume block is capped at `nDualAlgoMaxDrop` (8x)
relative to the halved pre-activation target, and following blocks continue
with normal ASERT. Before 31,939 the chain validates exactly as v1.4.26, so no
reindex is required.

> The v1.4 Etchash hash domain (nonce zeroed in `header_hash`, passed
> separately as `nonce8`, big-endian comparison) is consensus from block
> 21,000. v1.3.x nodes fork off after 21,000. Miners need `rcpuminer`
> 1.0.27+ (1.0.28 recommended); pools need the matching Miningcore plugin.
> RCPU headers carry a 32-bit nonce; only the low 32 bits of an external
> 64-bit Ethash/Etchash nonce are used. Pools must not count the upper 32 bits
> as additional search space.

## Code signing policy

Windows binaries are signed with the project's Authenticode certificate when
`WINDOWS_SIGNING_CERT` is configured; otherwise the release workflow publishes
them with an explicit `-unsigned` suffix. The workflow does not call a
third-party signing service.

- Authors / committers: [@btcrcpu-max](https://github.com/btcrcpu-max)
- Reviewers: [@btcrcpu-max](https://github.com/btcrcpu-max); external pull
  requests require maintainer review before merge.
- Approvers: [@btcrcpu-max](https://github.com/btcrcpu-max)

Only artifacts built by GitHub Actions from tagged commits in this repository
are submitted for signing. No locally built or third-party binaries are signed.

Privacy policy: [PRIVACY.md](PRIVACY.md).

## Network

- Explorer: https://rcpu.ren/
- Mining Pool: https://pool.rcpuapp.top/
- Website: https://rcpuapp.top/
- Telegram: https://t.me/btc_rcpu

## License

MIT License. See [COPYING](COPYING) for details.

Copyright (c) 2009-2024 Bitcoin Core developers  
Copyright (c) 2024-2026 The RCPU developers
