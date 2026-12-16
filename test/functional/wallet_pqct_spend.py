#!/usr/bin/env python3
# Copyright (c) 2026 The RCPU Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""PQ CT wallet: public deposit bootstrap and v4 send/receive."""

import os
from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal


class WalletPqctSpendTest(BitcoinTestFramework):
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
        node.createwallet(wallet_name="pqct", descriptors=True)
        wallet = node.get_wallet_rpc("pqct")
        mine = wallet.getnewaddress("", "bech32")

        # Regtest PQ CT activation is 500. Mine spendable transparent coins
        # while also reaching the activation height.
        while node.getblockcount() < 500:
            self.generatetoaddress(node, min(50, 500 - node.getblockcount()), mine)

        pqct_addr = wallet.getpqctaddress()
        deposit_txid = wallet.depositpqct(Decimal("1.0"))
        self.generatetoaddress(node, 1, mine)

        assert_equal(wallet.getpqctbalance(), Decimal("1.0"))
        unspent = wallet.listpqctunspent()
        assert_equal(len(unspent), 1)
        assert_equal(Decimal(unspent[0]["amount"]), Decimal("1.0"))
        assert_equal(unspent[0]["txid"], deposit_txid)

        # The v2 note key and the deposit output must survive a wallet backup.
        backup = os.path.join(self.options.tmpdir, "pqct-wallet.backup")
        wallet.backupwallet(backup)
        node.restorewallet("restored", backup)
        restored = node.get_wallet_rpc("restored")
        assert_equal(restored.getpqctaddress(), pqct_addr)
        assert_equal(restored.getpqctbalance(), Decimal("1.0"))

        node.createwallet(wallet_name="recv", descriptors=True)
        recv = node.get_wallet_rpc("recv")
        recv_addr = recv.getpqctaddress()

        # Spend the public deposit into confidential v4 outputs. The fee is
        # large enough for the relay policy on the ~321 KiB proof.
        send_txid = wallet.sendpqct(recv_addr, Decimal("0.4"), Decimal("0.01"))
        self.generatetoaddress(node, 1, mine)

        assert_equal(recv.getpqctbalance(), Decimal("0.4"))
        assert_equal(wallet.getpqctbalance(), Decimal("0.59"))
        recv_unspent = recv.listpqctunspent()
        assert_equal(len(recv_unspent), 1)
        assert_equal(Decimal(recv_unspent[0]["amount"]), Decimal("0.4"))
        assert_equal(recv_unspent[0]["txid"], send_txid)


if __name__ == '__main__':
    WalletPqctSpendTest().main()
