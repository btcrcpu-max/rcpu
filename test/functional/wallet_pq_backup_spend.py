#!/usr/bin/env python3
# Copyright (c) 2026 The RCPU Core developers
# Distributed under the MIT software license.
"""Restore a wallet backup and spend its PQ output."""

from decimal import Decimal
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal


class WalletPQBackupSpendTest(BitcoinTestFramework):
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
        txid=wallet.sendtoaddress(pq,Decimal("1.0"))
        self.generatetoaddress(node,1,mine)
        backup=self.options.tmpdir+"/pq-spend.backup"
        wallet.backupwallet(backup)
        node.restorewallet("restored",backup)
        restored=node.get_wallet_rpc("restored")
        assert_equal(restored.getpqaddress(),pq)
        utxos=[u for u in restored.listunspent() if u.get("txid")==txid and u.get("amount")==Decimal("1.0")]
        assert_equal(len(utxos),1)
        dest=restored.getnewaddress("", "bech32")
        res=restored.sendall(recipients=[dest],options={"inputs":[{"txid":utxos[0]["txid"],"vout":utxos[0]["vout"]}],"fee_rate":5})
        assert_equal(res["complete"],True)
        self.generatetoaddress(node,1,mine)

if __name__=='__main__': WalletPQBackupSpendTest().main()
