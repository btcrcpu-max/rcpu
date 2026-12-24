# Etchash verification cache

RCPU stores one Etchash light-verification cache per epoch under
`<datadir>/etchash_cache/<epoch>.bin`. The file contains a magic marker, a
SHA-256 digest bound to the magic and epoch, and the cache payload. A damaged
file is ignored and rebuilt.

After initial block download, only epochs `tip_epoch-1 .. tip_epoch+2` may be
built on demand. A cache miss outside that window is reported as an unknown
verification result rather than invalid proof of work; peer headers are dropped
without a ban and `verifychain` skips those historical PoW checks.

Operational note: if a running node's active tip falls more than two Etchash
epochs behind the network, restart it so the initial block download gate opens
and the missing historical caches can be rebuilt. Epoch length is 6,000 blocks.