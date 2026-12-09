#!/usr/bin/env python3
# Copyright (c) 2026 The RCPU Core developers
# Distributed under the MIT software license.
"""A submitblock body larger than 1 MiB must reach RPC, not be rejected by HTTP."""

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_raises_rpc_error


class RPCBodyLimitTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = 'rcpuregtest'
        self.setup_clean_chain = True
        self.num_nodes = 1

    def run_test(self):
        fake_block = "00" * (2 * 1024 * 1024)
        assert_raises_rpc_error(-22, "Block does not start with a coinbase", self.nodes[0].submitblock, fake_block)


if __name__ == '__main__':
    RPCBodyLimitTest().main()
