#!/usr/bin/env python3
# Copyright (c) 2026 The RCPU Core developers
# Distributed under the MIT software license.
"""Encrypted-wallet PQ receive and spend regression."""

from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal


class WalletPQSpendEncryptedTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        self.chain = 'rcpuregtest'
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [["-maxtxfee=10"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        node = self.nodes[0]
        node.createwallet(wallet_name="pq", descriptors=True, passphrase="testpass")
        wallet = node.get_wallet_rpc("pq")
        wallet.walletpassphrase("testpass", 600)
        mine = wallet.getnewaddress("", "bech32")
        while node.getblockcount() < 500:
            self.generatetoaddress(node, min(50, 500 - node.getblockcount()), mine)
        pq_addr = wallet.getpqaddress()
        txid = wallet.sendtoaddress(pq_addr, Decimal("1.0"))
        self.generatetoaddress(node, 1, mine)
        utxos = [u for u in wallet.listunspent() if u.get("txid") == txid and u.get("amount") == Decimal("1.0")]
        assert_equal(len(utxos), 1)

        dest = wallet.getnewaddress("", "bech32")
        result = wallet.sendall(
            recipients=[dest],
            options={"inputs": [{"txid": utxos[0]["txid"], "vout": utxos[0]["vout"]}], "fee_rate": 5},
        )
        assert_equal(result["complete"], True)
        self.generatetoaddress(node, 1, mine)
        assert_equal(wallet.getbalances()["mine"]["trusted"] > Decimal("0"), True)


if __name__ == '__main__':
    WalletPQSpendEncryptedTest().main()
