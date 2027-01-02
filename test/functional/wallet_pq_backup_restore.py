#!/usr/bin/env python3
# Copyright (c) 2026 The RCPU Core developers
# Distributed under the MIT software license.
"""Restoring an older wallet backup must expose seed-derived PQ funds."""

from decimal import Decimal
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal


class WalletPQBackupRestoreTest(BitcoinTestFramework):
    def add_options(self, parser): self.add_wallet_options(parser)
    def set_test_params(self):
        self.chain = 'rcpuregtest'
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [["-maxtxfee=10"]]
    def skip_test_if_missing_module(self): self.skip_if_no_wallet()

    def run_test(self):
        node = self.nodes[0]

        # A pure ECDSA wallet must not acquire or pre-expand a PQ key set merely
        # because it was reopened by a PQ-capable binary.
        node.createwallet(wallet_name="plain", descriptors=True)
        plain = node.get_wallet_rpc("plain")
        assert_equal(plain.getpqinfo()["addresses"], [])
        node.unloadwallet("plain")
        node.loadwallet("plain")
        plain = node.get_wallet_rpc("plain")
        assert_equal(plain.getpqinfo()["has_key"], False)
        assert_equal(plain.getpqinfo()["addresses"], [])

        node.createwallet(wallet_name="miner", descriptors=True)
        miner = node.get_wallet_rpc("miner")
        mining_address = miner.getnewaddress("", "bech32")
        while node.getblockcount() < 500:
            self.generatetoaddress(node, min(10, 500 - node.getblockcount()), mining_address)

        node.createwallet(wallet_name="pqsrc", descriptors=True)
        source = node.get_wallet_rpc("pqsrc")
        assert_equal(source.getpqinfo()["has_seed"], True)
        source.getpqaddress()
        source.getpqaddress(new=True)

        # The backup predates the address and transaction created below.
        backup = self.options.tmpdir + "/pq-src.backup"
        source.backupwallet(backup)

        new_address = source.getnewaddress("", "pq")
        amount = Decimal("1.8")
        miner.sendtoaddress(new_address, amount)
        self.generatetoaddress(node, 1, mining_address)

        node.restorewallet("pqrestored", backup)
        restored = node.get_wallet_rpc("pqrestored")
        assert_equal(restored.getpqinfo()["has_seed"], True)
        assert_equal(restored.getpqinfo()["seed_legacy_keys"], False)
        assert_equal(restored.getpqinfo()["next_external"], 2)
        assert_equal(restored.getpqaddress(2), new_address)
        restored_info = restored.getpqinfo()
        assert_equal(restored_info["pq_rescan_pending"], False)
        assert_equal([entry["index"] for entry in restored_info["addresses"]], [0, 1, 2])
        assert_equal([entry["used"] for entry in restored_info["addresses"]], [False, False, True])
        assert_equal(restored.getbalances()["mine"]["trusted"], amount)
        utxos = [u for u in restored.listunspent() if u["address"] == new_address]
        assert_equal(len(utxos), 1)
        assert_equal(utxos[0]["amount"], amount)

        # Encrypted wallets cannot expand the encrypted seed while locked.
        # Unlocking must perform the expansion and rescan for historical funds.
        node.createwallet(wallet_name="pqenc", descriptors=True, passphrase="testpass")
        encrypted = node.get_wallet_rpc("pqenc")
        # Encrypting/creating an encrypted wallet must not expand the PQ index
        # space before the first interactive unlock.
        assert_equal(encrypted.getpqinfo()["has_key"], False)
        assert_equal(encrypted.getpqinfo()["addresses"], [])
        encrypted.walletpassphrase("testpass", 60)
        encrypted.getpqaddress()
        encrypted.getpqaddress(new=True)
        enc_backup = self.options.tmpdir + "/pq-enc.backup"
        encrypted.backupwallet(enc_backup)
        enc_new_address = encrypted.getnewaddress("", "pq")
        miner.sendtoaddress(enc_new_address, amount)
        self.generatetoaddress(node, 1, mining_address)

        node.restorewallet("pqencrestored", enc_backup)
        restored_enc = node.get_wallet_rpc("pqencrestored")
        assert_equal(restored_enc.getpqinfo()["has_seed"], True)
        restored_enc.walletpassphrase("testpass", 60)
        assert_equal(restored_enc.getpqinfo()["next_external"], 2)
        assert_equal(restored_enc.getpqinfo()["pq_rescan_pending"], False)
        assert_equal(restored_enc.getpqaddress(2), enc_new_address)
        assert_equal(restored_enc.getbalances()["mine"]["trusted"], amount)


if __name__ == '__main__':
    WalletPQBackupRestoreTest().main()
