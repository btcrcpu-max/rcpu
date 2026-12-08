# RCPU Core v1.6.21

## Audit hardening

- Added hard-coded mainnet/testnet genesis-hash asserts. A silent change to
  `CreateRcpuGenesisBlock()` parameters now aborts at startup instead of
  starting a node on a different chain.
  - mainnet: `8f8128ffccc36d188eabd7846dea187d23cba18cbb45cc16d62ec9b8ac2af8e8`
  - testnet: `d7852e66ed86b4591c2efc00513c8a8badefec20f9792353c2710c691abe15e6`
- Capped HTTP request bodies at 1 MiB instead of the 32 MiB P2P `MAX_SIZE`.
  RPC/REST request bodies are small; the old value needlessly allowed large
  authenticated bodies to be buffered.
- Removed the full LevelDB obfuscation-key hex from log output. The XOR key is
  obfuscation, not encryption; the log line was unnecessary.

## Audit triage

The 2026-12-08 external report listed 6 HIGH / 7 MEDIUM / 4 LOW issues. Static
re-review found most were false positives or severity-inflated. Confirmed and
fixed above were the genesis assert, HTTP body cap and key logging. REST is an
opt-in public API; wallet AES-CBC/KDF is the standard Bitcoin Core design;
CT Path B nonces are frozen with Path C available; RandomX commitment-only is
a two-phase pre-check with full verification in the header path; ConnectBlock
does not commit the failed view; `g_isRandomX` is chain-wide; FlatFileSeq seek
errors are checked. See the PR discussion for the full finding-by-finding
triage.

No consensus rule or activation height is changed.
