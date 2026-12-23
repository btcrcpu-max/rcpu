# RCPU Core v2.2.15 — cache retention and CT UTXO evidence

v2.2.15 bounds the Etchash cache directory, fixes the prefetch worker's datadir
lifetime, and adds CT UTXO replay evidence to the read-only scanner. Consensus
and activation heights are unchanged.

A full scan at height 38677 found **3076 unspent legacy 0x08/0x09 commitment
UTXOs**. Holders should migrate with `sweepct force=true` before the consensus
sunset at 40000.

This is an AI-assisted internal review, not an external audit.