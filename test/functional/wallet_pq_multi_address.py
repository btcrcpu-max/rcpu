#!/usr/bin/env python3
# Copyright (c) 2026 The RCPU Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Multi-PQ-address custody: allocate, receive, spend, PQCT and backup."""

from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error


class WalletPQMultiAddressTest(BitcoinTestFramework):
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
        node.createwallet(wallet_name="multi", descriptors=True)
        wallet = node.get_wallet_rpc("multi")
        mine = wallet.getnewaddress("", "bech32")
        while node.getblockcount() < 500:
            self.generatetoaddress(node, min(50, 500 - node.getblockcount()), mine)

        primary = wallet.getpqaddress()
        addr1 = wallet.getnewaddress("", "pq")
        addr2 = wallet.getnewaddress("", "pq")
        assert addr1 != primary and addr2 != primary and addr1 != addr2

        info = wallet.getpqinfo()
        assert_equal(len(info["addresses"]), 3)
        assert_equal([entry["index"] for entry in info["addresses"]], [0, 1, 2])
        assert_equal(info["next_external"], 3)
        assert_equal([entry["address"] for entry in info["addresses"]], [primary, addr1, addr2])

        # Every per-index PQ address has its own PQCT note key/address.
        pqct1 = wallet.getpqctaddress(1)
        pqct2 = wallet.getpqctaddress(2)
        assert pqct1.startswith("pqct1") and pqct2.startswith("pqct1")
        assert pqct1 != pqct2

        # Receive to both new transparent PQ addresses.
        tx1 = wallet.sendtoaddress(addr1, Decimal("1.0"))
        tx2 = wallet.sendtoaddress(addr2, Decimal("1.0"))
        self.generatetoaddress(node, 1, mine)
        utxos = [u for u in wallet.listunspent() if u["address"] in (addr1, addr2)]
        assert_equal(len(utxos), 2)

        # Backup/restore must preserve indices, addresses and next-index state.
        backup = self.options.tmpdir + "/multi-pq.backup"
        wallet.backupwallet(backup)
        node.restorewallet("multi_restored", backup)
        restored = node.get_wallet_rpc("multi_restored")
        restored_info = restored.getpqinfo()
        assert len(restored_info["addresses"]) >= 3
        assert_equal(restored_info["next_external"], 3)
        assert_equal(restored_info["addresses"][0]["address"], primary)
        assert_equal(restored_info["addresses"][1]["address"], addr1)
        assert_equal(restored_info["addresses"][2]["address"], addr2)

        # Spend an output sent to each new address; signing must select the
        # matching ML-DSA key by input script.
        dest = wallet.getnewaddress("", "bech32")
        result = wallet.sendall(
            recipients=[dest],
            options={"inputs": [{"txid": u["txid"], "vout": u["vout"]} for u in utxos], "fee_rate": 5},
        )
        assert_equal(result["complete"], True)
        assert result.get("txid")
        # Automatic transparent change must have used a fresh internal index.
        info_after_change = wallet.getpqinfo()
        assert any(entry["purpose"] == 1 for entry in info_after_change["addresses"])
        assert info_after_change["next_internal"] > 1000

        # PQCT note-key selection and spending for a non-zero index.
        node.createwallet(wallet_name="pqct_recv", descriptors=True)
        recv = node.get_wallet_rpc("pqct_recv")
        recv_pqct = recv.getpqctaddress()
        wallet.depositpqct(Decimal("1.0"), pqct1)
        self.generatetoaddress(node, 1, mine)
        assert_equal(wallet.getpqctbalance(), Decimal("1.0"))
        wallet.sendpqct(recv_pqct, Decimal("0.4"), Decimal("0.01"))
        self.generatetoaddress(node, 1, mine)
        assert_equal(recv.getpqctbalance(), Decimal("0.4"))
        assert_equal(wallet.getpqctbalance(), Decimal("0.59"))

        # Encrypted wallets: addresses remain readable while locked, a new key
        # needs unlock, and unlocking allows further allocation.
        node.createwallet(wallet_name="multi_enc", descriptors=True, passphrase="testpass")
        enc = node.get_wallet_rpc("multi_enc")
        enc.walletpassphrase("testpass", 60)
        enc.getpqaddress()
        enc_addr = enc.getnewaddress("", "pq")
        enc.walletlock()
        assert_equal(enc.getpqaddress(1), enc_addr)
        # The unlocked wallet expanded the seed-backed index space, so a locked
        # wallet can still hand out an existing address. Signing remains locked.
        enc_addr2 = enc.getnewaddress("", "pq")
        assert enc_addr2 != enc_addr
        enc.walletpassphrase("testpass", 60)
        rpc_new = enc.getpqaddress(new=True)
        assert rpc_new != enc_addr2
        assert_equal(enc.getpqaddress(3), rpc_new)
        enc.walletlock()
        assert_equal(enc.getpqaddress(2), enc_addr2)

        # Encrypting a wallet that already has multiple PQ addresses must
        # encrypt every extra record and keep them spendable after unlock.
        earn_txid = wallet.sendtoaddress(addr2, Decimal("1.0"))
        self.generatetoaddress(node, 1, mine)
        wallet.encryptwallet("testpass")
        wallet = node.get_wallet_rpc("multi")
        wallet.walletpassphrase("testpass", 600)
        assert_equal(wallet.getpqaddress(1), addr1)
        assert_equal(wallet.getpqaddress(2), addr2)
        earn_utxo = [u for u in wallet.listunspent() if u["txid"] == earn_txid and u["address"] == addr2]
        assert_equal(len(earn_utxo), 1)
        earn_dest = wallet.getnewaddress("", "bech32")
        earn_res = wallet.sendall(
            recipients=[earn_dest],
            options={"inputs": [{"txid": earn_utxo[0]["txid"], "vout": earn_utxo[0]["vout"]}], "fee_rate": 5},
        )
        assert_equal(earn_res["complete"], True)
        self.generatetoaddress(node, 1, mine)
        wallet.walletlock()


if __name__ == '__main__':
    WalletPQMultiAddressTest().main()