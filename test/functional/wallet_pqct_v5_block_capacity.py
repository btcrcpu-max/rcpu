#!/usr/bin/env python3
# Copyright (c) 2026 The RCPU Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Regtest: measure how many v5 private transfers fit in one block."""

from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal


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

        targets = []
        for i in range(6):
            node.createwallet(wallet_name=f"target{i}", descriptors=True)
            target = node.get_wallet_rpc(f"target{i}")
            target_pqct = target.getpqctaddress()
            source.depositpqct(Decimal("1.0"), target_pqct)
            self.generatetoaddress(node, 1, mine)
            targets.append(target)

        while node.getblockcount() < 600:
            self.generatetoaddress(node, min(50, 600 - node.getblockcount()), mine)

        for target in targets:
            target.sendpqct(dest_pqct, Decimal("0.9"), Decimal("0.01"))

        blockhash = self.generatetoaddress(node, 1, mine)[0]
        block = node.getblock(blockhash)
        tx_count = len(block["tx"])
        print("v5 block transaction count (including coinbase):", tx_count)
        assert_equal(tx_count >= 2, True)
        assert_equal(block["weight"] <= 4000000, True)


if __name__ == '__main__':
    WalletPqctV5BlockCapacityTest().main()
