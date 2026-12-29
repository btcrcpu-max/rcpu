#!/usr/bin/env python3
# Copyright (c) 2026 The RCPU Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Phase 1 PQ wallet custody: generate, persist, backup/restore, encrypt."""

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error


class WalletPQKeyTest(BitcoinTestFramework):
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

        address = wallet.getpqaddress()
        assert address.startswith("rrcpu1"), address
        info = wallet.getpqinfo()
        assert_equal(info["has_key"], True)
        assert_equal(info["activated"], True)
        assert_equal(info["address"], address)

        # Persistence across a wallet/node reload.
        self.restart_node(0)
        node.loadwallet("pq")
        wallet = node.get_wallet_rpc("pq")
        assert_equal(wallet.getpqaddress(), address)

        # Wallet backup must include the PQ key.
        backup = self.options.tmpdir + "/pq-wallet.backup"
        wallet.backupwallet(backup)
        node.restorewallet("restored", backup)
        restored = node.get_wallet_rpc("restored")
        assert_equal(restored.getpqaddress(), address)

        # Encrypted wallet: generate after unlock, address remains readable
        # while locked, and survives restart.
        node.createwallet(wallet_name="enc", descriptors=True, passphrase="testpass")
        enc = node.get_wallet_rpc("enc")
        enc.walletpassphrase("testpass", 60)
        enc.getpqaddress()
        enc_encrypted = enc.getpqaddress()
        enc.walletlock()
        assert_equal(enc.getpqaddress(), enc_encrypted)
        self.restart_node(0)
        node.loadwallet("enc")
        enc = node.get_wallet_rpc("enc")
        assert_equal(enc.getpqaddress(), enc_encrypted)
        enc.walletpassphrase("testpass", 60)
        assert_equal(enc.getpqaddress(), enc_encrypted)

        # A locked encrypted wallet without a PQ key cannot create one: the PQ
        # secret is stored under the master key. The Qt receive dialog relies on
        # this contract to prompt for the passphrase instead of failing silently.
        node.createwallet(wallet_name="enc_locked", descriptors=True, passphrase="testpass")
        enc_locked = node.get_wallet_rpc("enc_locked")
        enc_locked.walletlock()
        assert_raises_rpc_error(-4, "Unable to generate PQ key; unlock the wallet and retry", enc_locked.getpqaddress)
        enc_locked.walletpassphrase("testpass", 60)
        enc_locked_address = enc_locked.getpqaddress()
        assert enc_locked_address.startswith("rrcpu1"), enc_locked_address
        # Each wallet keeps its own PQ key, so an existing PQ wallet does not
        # block another wallet from creating one.
        assert enc_locked_address != address


if __name__ == '__main__':
    WalletPQKeyTest().main()
