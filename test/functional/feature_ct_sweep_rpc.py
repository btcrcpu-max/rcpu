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

        # M-4: fee_rate must be positive.
        assert_raises_rpc_error(-8, "fee_rate is out of range", receiver.sweepct, transparent, 0, True)
        assert_raises_rpc_error(-8, "fee_rate is out of range", receiver.sweepct, transparent, -1, True)

        # H-2 regression: a locked confidential output must not inflate the sweep
        # amount beyond the confirmed unlocked inputs actually selected.
        locked_ct = {"txid": ct_utxos[0]["txid"], "vout": ct_utxos[0]["vout"]}
        receiver.lockunspent(False, [locked_ct])
        dry_locked = receiver.sweepct(transparent, 5, True)
        assert_equal(dry_locked["broadcast"], False)
        assert_equal(dry_locked["skipped_locked"], 1)
        assert_equal(dry_locked["anchor"], Decimal("0.00001"))
        receiver.lockunspent(True, [locked_ct])

        before = receiver.getbalances()
        dry = receiver.sweepct(transparent, 5, True)
        assert_equal(dry["broadcast"], False)
        assert dry.get("hex")
        after = receiver.getbalances()
        assert_equal(after["mine"]["trusted"], before["mine"]["trusted"])
        after_ct = [u for u in receiver.listunspent() if u.get("ct_status") not in (None, "explicit")]
        assert_equal(len(after_ct), 2)
        assert_equal(sum(Decimal(str(u["amount"])) for u in after_ct), Decimal("1.5"))

        pre_transparent = sum(
            Decimal(str(u["amount"])) for u in receiver.listunspent()
            if u.get("ct_status") in (None, "explicit"))
        result = receiver.sweepct(transparent, 5, False)
        assert_equal(result["broadcast"], True)
        assert_equal(result["anchor"], Decimal("0.00001"))
        self.generatetoaddress(node, 1, source.getnewaddress("", "bech32"))
        anchors = [u for u in receiver.listunspent()
                   if u.get("ct_status") in (None, "explicit")
                   and u.get("amount") == Decimal("0.00001")]
        assert_equal(len(anchors), 1)

        remaining_ct = [u for u in receiver.listunspent() if u.get("ct_status") not in (None, "explicit")]
        assert_equal(len(remaining_ct), 0)
        transparent_after = [u for u in receiver.listunspent()
                             if u.get("ct_status") in (None, "explicit") and u.get("amount") == Decimal("0.1")]
        assert_equal(len(transparent_after), 1)
        post_transparent = sum(
            Decimal(str(u["amount"])) for u in receiver.listunspent()
            if u.get("ct_status") in (None, "explicit"))
        assert_equal(post_transparent,
                     pre_transparent + Decimal("1.5") - Decimal(str(result["fee"])))

        source.sendtoaddress(receiver.getnewaddress("", "confidential"), Decimal("0.2"))
        self.generatetoaddress(node, 1, source.getnewaddress("", "bech32"))

        # H-2 regression: an unconfirmed confidential output must not inflate the
        # sweep amount beyond the confirmed inputs actually selected.
        source.sendtoaddress(receiver.getnewaddress("", "confidential"), Decimal("0.25"))
        node.syncwithvalidationinterfacequeue()
        dry_unconfirmed = receiver.sweepct(transparent, 5, True)
        assert_equal(dry_unconfirmed["broadcast"], False)
        assert_equal(dry_unconfirmed["skipped_unconfirmed"], 1)
        self.generatetoaddress(node, 1, source.getnewaddress("", "bech32"))

        force_dest = receiver.getnewaddress("", "bech32")
        # Split the 382-block advance to height 488; a single generatetoaddress
        # call exceeds the 30-second RPC timeout on CI.
        for count in (100, 100, 100, 82):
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
