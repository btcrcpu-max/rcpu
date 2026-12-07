#!/usr/bin/env python3
# Copyright (c) 2026 The RCPU Core developers
# Distributed under the MIT software license.
"""M-2: a standard transaction cannot carry unbounded PQ input verifications."""

from decimal import Decimal
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error


class PQInputLimitTest(BitcoinTestFramework):
    def add_options(self, parser): self.add_wallet_options(parser)
    def set_test_params(self):
        self.chain='rcpuregtest'; self.setup_clean_chain=True; self.num_nodes=1
        self.extra_args=[["-maxtxfee=10"]]
    def skip_test_if_missing_module(self): self.skip_if_no_wallet()
    def run_test(self):
        node=self.nodes[0]
        node.createwallet(wallet_name="pq", descriptors=True)
        wallet=node.get_wallet_rpc("pq")
        mine=wallet.getnewaddress("", "bech32")
        while node.getblockcount()<500:
            self.generatetoaddress(node,min(50,500-node.getblockcount()),mine)
        pq=wallet.getpqaddress()
        txids=[]
        for _ in range(9):
            txids.append(wallet.sendtoaddress(pq,Decimal("0.1")))
        self.generatetoaddress(node,1,mine)
        utxos=[u for u in wallet.listunspent() if u.get("amount")==Decimal("0.1") and u.get("txid") in txids]
        assert_equal(len(utxos),9)
        dest=wallet.getnewaddress("", "bech32")
        assert_raises_rpc_error(-4, "too-many-pq-inputs", wallet.sendall,
            recipients=[dest],
            options={"inputs":[{"txid":u["txid"],"vout":u["vout"]} for u in utxos],"fee_rate":5})

if __name__=='__main__': PQInputLimitTest().main()
