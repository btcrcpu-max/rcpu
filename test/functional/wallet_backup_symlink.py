#!/usr/bin/env python3
# Copyright (c) 2026 The RCPU Core developers
# Distributed under the MIT software license.
"""backupwallet must not follow a symlink at the destination."""

import os
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_raises_rpc_error
from test_framework.test_framework import SkipTest


class WalletBackupSymlinkTest(BitcoinTestFramework):
    def add_options(self, parser): self.add_wallet_options(parser)
    def set_test_params(self):
        self.chain = 'rcpuregtest'; self.setup_clean_chain = True; self.num_nodes = 1
    def skip_test_if_missing_module(self): self.skip_if_no_wallet()
    def run_test(self):
        node = self.nodes[0]
        node.createwallet(wallet_name="w", descriptors=True)
        wallet = node.get_wallet_rpc("w")
        link = os.path.join(self.options.tmpdir, "backup-link.dat")
        target = os.path.join(self.options.tmpdir, "outside.dat")
        try:
            os.symlink(target, link)
        except OSError:
            raise SkipTest("symlink creation is not permitted on this platform")
        assert_raises_rpc_error(-8, "is a symlink", wallet.backupwallet, link)
        assert not os.path.exists(target)


if __name__ == '__main__':
    WalletBackupSymlinkTest().main()
