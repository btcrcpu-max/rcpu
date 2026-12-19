#!/usr/bin/env python3
# Copyright (c) 2026 The RCPU Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Regtest: measure how many v5 private transfers fit in one block.

This test creates 7 v5 private transfers and mines them in a single block.
With typical v5 per-tx weight (~660 KB) the 4,000,000 weight cap should fit
5-6 of them (plus the coinbase). A 7th is intentionally created to exercise
the "weight eviction" path: if it is excluded from the block, it must still
be a valid transaction that lands in the next block (never a consensus
rejection).
"""

from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_greater_than_or_equal


class WalletPqctV5BlockCapacityTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        self.chain = 'rcpuregtest'
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [["-maxtxfee=10", "-fallbackfee=0.0002"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        node = self.nodes[0]
        node.createwallet(wallet_name="source", descriptors=True)
        source = node.get_wallet_rpc("source")
        mine = source.getnewaddress("", "bech32")

        while node.getblockcount() < 500:
            self.generatetoaddress(node, min(50, 500 - node.getblockcount()), mine)
        source.getpqctaddress()

        node.createwallet(wallet_name="dest", descriptors=True)
        dest = node.get_wallet_rpc("dest")
        dest_pqct = dest.getpqctaddress()

        # 7 targets so that with ~660 KB per v5 tx we have a good chance one
        # of them gets evicted by the 4,000,000 weight cap in a single block.
        targets = []
        for i in range(7):
            node.createwallet(wallet_name=f"target{i}", descriptors=True)
            target = node.get_wallet_rpc(f"target{i}")
            target_pqct = target.getpqctaddress()
            source.depositpqct(Decimal("1.0"), target_pqct)
            self.generatetoaddress(node, 1, mine)
            targets.append(target)

        # Activate v5 on regtest (default nPQCTV5ActivationHeight is 600).
        while node.getblockcount() < 650:
            self.generatetoaddress(node, min(50, 650 - node.getblockcount()), mine)

        v5_txids = []
        for target in targets:
            txid = target.sendpqct(dest_pqct, Decimal("0.9"), Decimal("0.01"))
            v5_txids.append(txid)

        # Mine one block that should hold the coinbase + as many v5 txs as fit.
        blockhash = self.generatetoaddress(node, 1, mine)[0]
        block = node.getblock(blockhash)
        tx_ids_in_block = set(block["tx"])
        coinbase_in_block = block["tx"][0]
        v5_in_block = [tid for tid in v5_txids if tid in tx_ids_in_block]
        v5_evicted = [tid for tid in v5_txids if tid not in tx_ids_in_block]

        block_weight = block["weight"]
        tx_count = len(block["tx"])
        self.log.info(f"block weight={block_weight} tx_count={tx_count} "
                      f"v5_in_block={len(v5_in_block)} v5_evicted={len(v5_evicted)}")

        # Hard weight ceiling (consensus rule).
        assert_greater_than_or_equal(4000000, block_weight)

        # We must include the coinbase and at least 5 v5 transactions.
        assert_greater_than_or_equal(tx_count, 6)
        assert_greater_than_or_equal(len(v5_in_block), 5)

        # At most coinbase + 7 v5 transactions can fit.
        assert_greater_than_or_equal(8, tx_count)

        # Any v5 that was not selected in the first block must still be valid:
        # it stays in mempool and lands in the next mined block (weight eviction,
        # never consensus rejection).
        if v5_evicted:
            mempool = node.getrawmempool()
            for evicted_tid in v5_evicted:
                assert evicted_tid in mempool, (
                    f"Evicted v5 tx {evicted_tid} should remain in mempool"
                )
            # Mine the next block — those evicted txs should fit now that
            # mempool pressure is gone.
            next_blockhash = self.generatetoaddress(node, 1, mine)[0]
            next_block = node.getblock(next_blockhash)
            next_ids = set(next_block["tx"])
            for evicted_tid in v5_evicted:
                assert evicted_tid in next_ids, (
                    f"Evicted v5 tx {evicted_tid} must land in next block "
                    f"(weight-evicted, not consensus-invalid)"
                )
            assert_greater_than_or_equal(4000000, next_block["weight"])


if __name__ == '__main__':
    WalletPqctV5BlockCapacityTest().main()
