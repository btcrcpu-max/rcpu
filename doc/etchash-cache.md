# Etchash verification cache

RCPU stores one Etchash light-verification cache per epoch under
`<datadir>/etchash_cache/<epoch>.bin`. The file contains a magic marker, a
SHA-256 digest bound to the magic and epoch, and the cache payload. A damaged
file is ignored and rebuilt.

After initial block download, only epochs `tip_epoch-1 .. tip_epoch+2` may be
built on demand. A cache miss outside that window is reported as an unknown
verification result rather than invalid proof of work; peer headers are dropped
without a ban and `verifychain` skips only that historical PoW check (other
block checks continue).

During IBD the gate is open. A per-epoch build rate limit is intentionally not
applied there: headers-first sync can have the header cursor several epochs
ahead of the connected block cursor, and throttling those legitimate headers
would stall initial sync. This is an accepted residual risk, bounded by the
IBD-only window.

Operational note: if a running node's active tip falls more than two Etchash
epochs behind the network, restart it so the initial block download gate opens
and the missing historical caches can be rebuilt. Epoch length is 6,000 blocks.