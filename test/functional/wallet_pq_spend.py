#!/usr/bin/env python3
# Copyright (c) 2026 The RCPU Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Phase 2 PQ spend: receive to the wallet PQ address and spend it."""

from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal


class WalletPQSpendTest(BitcoinTestFramework):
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
        node.createwallet(wallet_name="pq", descriptors=True)
        wallet = node.get_wallet_rpc("pq")
        mine = wallet.getnewaddress("", "bech32")

        # Regtest PQ activation is 500. Mine to it before receiving PQ funds.
        while node.getblockcount() < 500:
            self.generatetoaddress(node, min(50, 500 - node.getblockcount()), mine)
        pq_addr = wallet.getpqaddress()

        txid = wallet.sendtoaddress(pq_addr, Decimal("1.0"))
        self.generatetoaddress(node, 1, mine)
        utxos = [u for u in wallet.listunspent() if u.get("txid") == txid and u.get("amount") == Decimal("1.0")]
        assert_equal(len(utxos), 1)
        assert_equal(utxos[0]["amount"], Decimal("1.0"))

        dest = wallet.getnewaddress("", "bech32")
        result = wallet.sendall(
            recipients=[dest],
            options={"inputs": [{"txid": utxos[0]["txid"], "vout": utxos[0]["vout"]}], "fee_rate": 5},
        )
        assert_equal(result["complete"], True)
        assert result.get("txid")
        self.generatetoaddress(node, 1, mine)
        assert_equal(wallet.getbalances()["mine"]["trusted"] > Decimal("0"), True)


if __name__ == '__main__':
    WalletPQSpendTest().main()
