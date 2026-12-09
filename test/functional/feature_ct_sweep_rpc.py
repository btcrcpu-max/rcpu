#!/usr/bin/env python3
# Copyright (c) 2026 The RCPU Core developers
# Distributed under the MIT software license.
"""CT sunset sweep RPC: multiple CT inputs, mixed transparent balance, dry-run."""

from decimal import Decimal
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error


class CTSweepRPCTest(BitcoinTestFramework):
    def add_options(self, parser): self.add_wallet_options(parser)
    def set_test_params(self):
        self.chain = 'rcpuregtest'; self.setup_clean_chain = True; self.num_nodes = 1
    def skip_test_if_missing_module(self): self.skip_if_no_wallet()
    def run_test(self):
        node = self.nodes[0]
        node.createwallet(wallet_name="source", descriptors=True)
        node.createwallet(wallet_name="receiver", descriptors=True)
        node.createwallet(wallet_name="sunset_receiver", descriptors=True)
        source = node.get_wallet_rpc("source")
        receiver = node.get_wallet_rpc("receiver")
        sunset_receiver = node.get_wallet_rpc("sunset_receiver")
        self.generatetoaddress(node, 101, source.getnewaddress("", "bech32"))

        conf_addr = receiver.getnewaddress("", "confidential")
        source.sendtoaddress(conf_addr, Decimal("1.0"))
        self.generatetoaddress(node, 1, source.getnewaddress("", "bech32"))
        source.sendtoaddress(conf_addr, Decimal("0.5"))
        source.sendtoaddress(receiver.getnewaddress("", "bech32"), Decimal("0.1"))
        source.sendtoaddress(sunset_receiver.getnewaddress("", "confidential"), Decimal("0.2"))
        self.generatetoaddress(node, 1, source.getnewaddress("", "bech32"))

        transparent = receiver.getnewaddress("", "bech32")
        ct_utxos = [u for u in receiver.listunspent() if u.get("ct_status") not in (None, "explicit")]
        assert_equal(len(ct_utxos), 2)
        assert_equal(sum(Decimal(str(u["amount"])) for u in ct_utxos), Decimal("1.5"))
        transparent_utxos = [u for u in receiver.listunspent()
                             if u.get("ct_status") in (None, "explicit") and u.get("amount") == Decimal("0.1")]
        assert_equal(len(transparent_utxos), 1)

        before = receiver.getbalances()
        dry = receiver.sweepct(transparent, 5, True)
        assert_equal(dry["broadcast"], False)
        assert dry.get("hex")
        after = receiver.getbalances()
        assert_equal(after["mine"]["trusted"], before["mine"]["trusted"])
        after_ct = [u for u in receiver.listunspent() if u.get("ct_status") not in (None, "explicit")]
        assert_equal(len(after_ct), 2)
        assert_equal(sum(Decimal(str(u["amount"])) for u in after_ct), Decimal("1.5"))

        result = receiver.sweepct(transparent, 5, False)
        assert_equal(result["broadcast"], True)
        self.generatetoaddress(node, 1, source.getnewaddress("", "bech32"))

        remaining_ct = [u for u in receiver.listunspent() if u.get("ct_status") not in (None, "explicit")]
        assert_equal(len(remaining_ct), 0)
        transparent_after = [u for u in receiver.listunspent()
                             if u.get("ct_status") in (None, "explicit") and u.get("amount") == Decimal("0.1")]
        assert_equal(len(transparent_after), 1)
        assert receiver.getbalances()["mine"]["trusted"] > Decimal("0")

        source.sendtoaddress(receiver.getnewaddress("", "confidential"), Decimal("0.2"))
        self.generatetoaddress(node, 1, source.getnewaddress("", "bech32"))
        force_dest = receiver.getnewaddress("", "bech32")
        # Split the 383-block advance; a single generatetoaddress call exceeds
        # the 30-second RPC timeout on CI.
        for count in (100, 100, 100, 83):
            self.generatetoaddress(node, count, source.getnewaddress("", "bech32"))
        assert_equal(node.getblockcount(), 488)
        assert_raises_rpc_error(-4, "migration window closed", receiver.sweepct, force_dest, 5, False, False)
        forced = receiver.sweepct(force_dest, 5, False, True)
        assert_equal(forced["broadcast"], True)
        self.generatetoaddress(node, 1, source.getnewaddress("", "bech32"))

        sunset_dest = sunset_receiver.getnewaddress("", "bech32")
        self.generatetoaddress(node, 11, source.getnewaddress("", "bech32"))
        assert_equal(node.getblockcount(), 500)
        assert_raises_rpc_error(-4, "frozen at the consensus sunset", sunset_receiver.sweepct, sunset_dest, 5, False, True)

if __name__ == '__main__': CTSweepRPCTest().main()
