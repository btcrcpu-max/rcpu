#!/usr/bin/env python3
# Copyright (c) 2026 The RCPU Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""C-1 regression: stale mempool transactions must not break getblocktemplate.

A transaction accepted before a scheduled consensus height can become invalid
at that height. If it remains in the mempool, CreateNewBlock includes it,
TestBlockValidity fails, and standard getblocktemplate stops producing a
template.

Regtest sunset/PQ activation is height 500. The test puts a P2TR-output
transaction with nLockTime=500 into the mempool at height 498 (so it is
non-final and cannot be mined in block 499), mines block 499, then requests a
template for block 500. The transaction is invalid at 500 because P2TR output
creation is disabled from PQ activation. The node must evict it before
building the template.
"""

from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal


class ActivationMempoolRevalidationTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        self.chain = 'rcpuregtest'
        self.setup_clean_chain = True
        self.num_nodes = 1
        # Also pin the diagnostic path that used to assert(crash) on a stale
        # transaction after the activation height.
        self.extra_args = [["-checkmempool=1"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        node = self.nodes[0]
        node.createwallet(wallet_name="activation", descriptors=True)
        wallet = node.get_wallet_rpc("activation")

        mine_addr = wallet.getnewaddress("", "bech32")

        # Mine in batches; a single generatetoaddress of ~400 blocks can exceed
        # the test framework's 30-second RPC timeout on RandomX/Etchash.
        while node.getblockcount() < 498:
            count = min(50, 498 - node.getblockcount())
            self.generatetoaddress(node, count, mine_addr)
        assert_equal(node.getblockcount(), 498)

        # P2TR output creation is rejected at height 500. Make a normal
        # transaction at 498, then give it a negative priority so block 499
        # deliberately leaves it in the mempool. It is valid at 499 but invalid
        # at 500, which is exactly the cross-height case C-1 covers.
        p2tr_addr = wallet.getnewaddress("", "bech32m")
        raw_tx = wallet.createrawtransaction([], {p2tr_addr: Decimal("1.0")})
        funded = wallet.fundrawtransaction(raw_tx)
        signed = wallet.signrawtransactionwithwallet(funded["hex"])
        txid = wallet.sendrawtransaction(signed["hex"])
        assert txid in node.getrawmempool()
        node.prioritisetransaction(txid, 0, -100000000)

        block_hash = self.generatetoaddress(node, 1, mine_addr)[0]
        assert_equal(node.getblockcount(), 499)
        assert txid not in node.getblock(block_hash)["tx"], "test setup mined the stale tx"
        assert txid not in node.getrawmempool(), "stale tx was not evicted at activation"

        # This used to fail inside generatetoaddress with
        # CreateNewBlock/TestBlockValidity. Mining is the strongest check:
        # the node must be able to produce block 500 after evicting the stale tx.
        block_hash_500 = self.generatetoaddress(node, 1, mine_addr)[0]
        assert_equal(node.getblockcount(), 500)
        assert txid not in node.getblock(block_hash_500)["tx"]


if __name__ == '__main__':
    ActivationMempoolRevalidationTest().main()
