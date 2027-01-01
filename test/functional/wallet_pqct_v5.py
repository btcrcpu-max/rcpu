#!/usr/bin/env python3
# Copyright (c) 2026 The RCPU Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Regtest rehearsal: v5 proof format becomes mandatory after height 600."""

from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error


class WalletPqctV5Test(BitcoinTestFramework):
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
        assert_equal(node.getblockchaininfo()["pqct_proof_format"], "none")

        # v4 activates at 500; v5 proof format is the regtest rehearsal at 600.
        while node.getblockcount() < 500:
            self.generatetoaddress(node, min(50, 500 - node.getblockcount()), mine)

        pqct_addr = wallet.getpqctaddress()
        wallet.depositpqct(Decimal("1.0"))
        self.generatetoaddress(node, 1, mine)
        assert_equal(wallet.getpqctbalance(), Decimal("1.0"))
        assert_equal(node.getblockchaininfo()["pqct_proof_format"], "PQCTSTK4")

        while node.getblockcount() < 599:
            self.generatetoaddress(node, min(50, 599 - node.getblockcount()), mine)
        info = wallet.getpqinfo()
        assert_equal(info["pqct_v5_activation_height"], 600)
        assert_equal(info["pqct_v5_scheduled"], True)
        assert_equal(info["pqct_v5_activated"], True)
        assert_equal(node.getblockchaininfo()["pqct_proof_format"], "PQCTSTK5")

        while node.getblockcount() < 600:
            self.generatetoaddress(node, min(50, 600 - node.getblockcount()), mine)

        assert_equal(node.getblockchaininfo()["pqct_proof_format"], "PQCTSTK5")
        info = wallet.getpqinfo()
        assert_equal(info["pqct_v5_activation_height"], 600)
        assert_equal(info["pqct_v5_activated"], True)

        node.createwallet(wallet_name="recv", descriptors=True)
        recv = node.get_wallet_rpc("recv")
        recv_addr = recv.getpqctaddress()

        # At height 600 the next block is 601, so this spend must use PQCTSTK5.
        send_txid = wallet.sendpqct(recv_addr, Decimal("0.4"), Decimal("0.01"))
        raw = node.getrawtransaction(send_txid, True)
        assert_equal(raw["version"], 5)
        assert_equal(len(raw["vin"][0]["txinwitness"]), 3)
        entry = node.getmempoolentry(send_txid)
        print("v5 mempool weight:", entry["weight"], "vsize:", entry["vsize"])
        assert_equal(entry["weight"] < 3000000, True)
        self.generatetoaddress(node, 1, mine)

        assert_equal(recv.getpqctbalance(), Decimal("0.4"))
        assert_equal(wallet.getpqctbalance(), Decimal("0.59"))
        recv_unspent = recv.listpqctunspent()
        assert_equal(len(recv_unspent), 1)
        assert_equal(Decimal(recv_unspent[0]["amount"]), Decimal("0.4"))
        assert_equal(recv_unspent[0]["txid"], send_txid)

        # v5 exit: a transparent output is public and the remaining value stays
        # as a PQCT change note. After the ECDSA sunset the wallet rejects
        # ECDSA-only destinations but accepts a transparent PQ P2WSH output.
        assert_raises_rpc_error(-5, "ECDSA-only", wallet.withdrawpqct, mine,
                                Decimal("0.1"), Decimal("0.01"))
        withdraw_addr = wallet.getpqaddress()
        withdraw_txid = wallet.withdrawpqct(withdraw_addr, Decimal("0.5"), Decimal("0.01"))
        withdraw_entry = node.getmempoolentry(withdraw_txid)
        print("v5 withdraw mempool weight:", withdraw_entry["weight"],
              "vsize:", withdraw_entry["vsize"])
        assert_equal(withdraw_entry["weight"] < 3000000, True)
        raw_withdraw = node.getrawtransaction(withdraw_txid, True)
        assert_equal(raw_withdraw["version"], 5)
        assert_equal(len(raw_withdraw["vin"][0]["txinwitness"]), 3)
        transparent_outputs = [out for out in raw_withdraw["vout"]
                               if out["scriptPubKey"].get("address") == withdraw_addr]
        assert_equal(len(transparent_outputs), 1)
        assert_equal(Decimal(str(transparent_outputs[0]["value"])), Decimal("0.5"))
        self.generatetoaddress(node, 1, mine)
        assert_equal(wallet.getpqctbalance(), Decimal("0.08"))


if __name__ == '__main__':
    WalletPqctV5Test().main()
