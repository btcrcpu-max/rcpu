#!/usr/bin/env python3
# Copyright (c) 2026 The RCPU Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""N-12: PQ receive/change defaults and ECDSA-sunset restrictions."""

from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error


class WalletPqSunsetTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        self.chain = 'rcpuregtest'
        self.setup_clean_chain = True
        self.num_nodes = 1

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        node = self.nodes[0]
        node.createwallet(wallet_name="pq", descriptors=True)
        wallet = node.get_wallet_rpc("pq")

        # Regtest PQ activation is 500. Mine to height 499 with an ECDSA
        # address, then make block 500 a PQ coinbase so it is mature at the
        # ECDSA sunset (600).
        mine_bech32 = wallet.getnewaddress("", "bech32")
        while node.getblockcount() < 499:
            self.generatetoaddress(node, min(50, 499 - node.getblockcount()), mine_bech32)
        assert_equal(node.getblockcount(), 499)
        pq_addr = wallet.getpqaddress()
        self.generatetoaddress(node, 1, pq_addr)
        assert_equal(node.getblockcount(), 500)

        # At PQ activation, no-type receive address defaults to a PQ address.
        # Each call allocates a fresh external PQ address; explicit bech32
        # remains available until the ECDSA sunset.
        pq_new = wallet.getnewaddress()
        assert pq_new != pq_addr
        bech32_dest = wallet.getnewaddress("", "bech32")
        pq_new2 = wallet.getnewaddress("", "pq")
        assert pq_new2 != pq_new and pq_new2 != pq_addr

        # Regtest ECDSA sunset is 600. Mine the next 100 blocks to the PQ
        # address so the block-500 coinbase is mature and PQ-spendable.
        while node.getblockcount() < 600:
            self.generatetoaddress(node, min(50, 600 - node.getblockcount()), pq_addr)
        assert_equal(node.getblockcount(), 600)

        assert_raises_rpc_error(-4, "ECDSA receive addresses are disabled",
                                wallet.getnewaddress, "", "bech32")
        pq_after_sunset = wallet.getnewaddress()
        pq_after_sunset2 = wallet.getnewaddress("", "pq")
        assert pq_after_sunset != pq_addr and pq_after_sunset2 != pq_after_sunset

        assert_raises_rpc_error(-4, "ECDSA change addresses are disabled",
                                wallet.getrawchangeaddress, "bech32")
        assert wallet.getrawchangeaddress() not in (pq_addr, pq_after_sunset, pq_after_sunset2)

        # Outgoing payments to a known ECDSA-only address are refused; a PQ
        # recipient is allowed (the wallet uses PQ change at the sunset).
        assert_raises_rpc_error(-6, "ECDSA sunset",
                                wallet.sendtoaddress, bech32_dest, Decimal("0.01"))
        txid = wallet.sendtoaddress(pq_addr, Decimal("0.01"))
        assert len(txid) == 64


if __name__ == '__main__':
    WalletPqSunsetTest().main()
