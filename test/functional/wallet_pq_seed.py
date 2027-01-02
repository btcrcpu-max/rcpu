#!/usr/bin/env python3
# Copyright (c) 2026 The RCPU Core developers
# Distributed under the MIT software license.
"""Recover deterministic PQ keys from the wallet recovery seed."""

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error


class WalletPQSeedTest(BitcoinTestFramework):
    def add_options(self, parser): self.add_wallet_options(parser)
    def set_test_params(self):
        self.chain='rcpuregtest'
        self.setup_clean_chain=True
        self.num_nodes=1
        self.extra_args=[["-maxtxfee=10"]]
    def skip_test_if_missing_module(self): self.skip_if_no_wallet()

    def run_test(self):
        node = self.nodes[0]
        node.createwallet(wallet_name="pq", descriptors=True)
        wallet = node.get_wallet_rpc("pq")
        assert_equal(wallet.getpqinfo()["has_seed"], True)

        mine = wallet.getnewaddress("", "bech32")
        while node.getblockcount() < 500:
            self.generatetoaddress(node, min(10, 500 - node.getblockcount()), mine)

        wallet.getpqaddress()
        wallet.getpqaddress(new=True)
        seed_info = wallet.dumppqseed()
        seed = seed_info["seed"]
        assert_equal(len(seed), 64)
        assert_equal(seed_info["legacy_keys"], False)
        assert_equal(wallet.getpqinfo()["has_seed"], True)
        assert_equal(wallet.getpqinfo()["seed_legacy_keys"], False)

        index0 = wallet.getpqaddress(0)
        index1 = wallet.getpqaddress(1)
        assert_equal(len(index0), len(index1))
        assert_equal(index0 != index1, True)

        node.createwallet(wallet_name="restored", descriptors=True)
        restored = node.get_wallet_rpc("restored")
        assert_equal(restored.importpqseed(seed), True)
        assert_equal(restored.getpqaddress(0), index0)
        assert_equal(restored.getpqaddress(1), index1)
        assert_equal(restored.getpqinfo()["has_key"], True)
        assert_equal(restored.getpqinfo()["has_seed"], True)
        assert_equal(restored.getpqinfo()["pq_rescan_pending"], False)
        assert_equal(restored.getpqinfo()["seed_legacy_keys"], False)
        assert_equal(restored.getpqinfo()["next_external"], 1)
        assert_equal(restored.getnewaddress("", "pq"), index1)
        assert_equal(restored.getpqinfo()["next_external"], 2)
        assert_equal(restored.getpqaddress(new=True), restored.getpqaddress(2))

        # A second seed must not silently replace the wallet's existing seed.
        assert_raises_rpc_error(-4, "must not be all zero",
            restored.importpqseed, "00" * 32)
        other_seed = "01" * 32
        assert_raises_rpc_error(-4, "different PQ recovery seed",
            restored.importpqseed, other_seed)


if __name__=='__main__': WalletPQSeedTest().main()
