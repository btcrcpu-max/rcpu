#!/usr/bin/env python3
# Copyright (c) 2026 The RCPU Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Regtest: a v5 transaction spends a pre-v5 confidential PQCT note."""

from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal


class WalletPqctV5MigrationTest(BitcoinTestFramework):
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

        node.createwallet(wallet_name="target", descriptors=True)
        target = node.get_wallet_rpc("target")
        target_pqct = target.getpqctaddress()
        source.getpqctaddress()

        # v4 confidential note created before the v5 activation height.
        source.depositpqct(Decimal("1.0"))
        self.generatetoaddress(node, 1, mine)
        v4_txid = source.sendpqct(target_pqct, Decimal("0.4"), Decimal("0.01"))
        raw_v4 = node.getrawtransaction(v4_txid, True)
        assert_equal(raw_v4["version"], 4)
        self.generatetoaddress(node, 1, mine)
        assert_equal(target.getpqctbalance(), Decimal("0.4"))

        while node.getblockcount() < 600:
            self.generatetoaddress(node, min(50, 600 - node.getblockcount()), mine)

        node.createwallet(wallet_name="dest", descriptors=True)
        dest = node.get_wallet_rpc("dest")
        dest_pqct = dest.getpqctaddress()

        # target's only spendable note is the v4 output created above; the
        # v5 transaction must select and spend it.
        v5_txid = target.sendpqct(dest_pqct, Decimal("0.2"), Decimal("0.01"))
        raw_v5 = node.getrawtransaction(v5_txid, True)
        assert_equal(raw_v5["version"], 5)
        assert_equal(len(raw_v5["vin"][0]["txinwitness"]), 3)
        assert_equal(raw_v5["vin"][0]["txid"], v4_txid)
        self.generatetoaddress(node, 1, mine)

        assert_equal(dest.getpqctbalance(), Decimal("0.2"))
        assert_equal(target.getpqctbalance(), Decimal("0.19"))


if __name__ == '__main__':
    WalletPqctV5MigrationTest().main()
