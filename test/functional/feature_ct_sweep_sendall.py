#!/usr/bin/env python3
# Copyright (c) 2026 The RCPU Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""End-to-end shape of the CT sunset sweep: sendall CT inputs to rcpu1."""

from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal


class CTSweepSendallTest(BitcoinTestFramework):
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
        node.createwallet(wallet_name="source", descriptors=True)
        node.createwallet(wallet_name="receiver", descriptors=True)
        source = node.get_wallet_rpc("source")
        receiver = node.get_wallet_rpc("receiver")

        self.generatetoaddress(node, 101, source.getnewaddress("", "bech32"))

        conf_addr = receiver.getnewaddress("", "confidential")
        txid = source.sendtoaddress(conf_addr, Decimal("1.0"))
        self.generatetoaddress(node, 1, source.getnewaddress("", "bech32"))

        conf_utxos = [u for u in receiver.listunspent() if u.get("ct_status") not in (None, "explicit")]
        assert_equal(len(conf_utxos), 1)
        assert_equal(conf_utxos[0]["amount"], Decimal("1.0"))
        assert_equal(conf_utxos[0]["amount_known"], True)

        transparent = receiver.getnewaddress("", "bech32")
        inputs = [{"txid": conf_utxos[0]["txid"], "vout": conf_utxos[0]["vout"]}]
        result = receiver.sendall(
            recipients=[transparent],
            options={"inputs": inputs, "fee_rate": 5},
        )
        assert_equal(result["complete"], True)
        assert result.get("txid")
        self.generatetoaddress(node, 1, source.getnewaddress("", "bech32"))

        # The confidential value must have moved to an explicit transparent coin.
        balances = receiver.getbalances()
        assert_equal(balances["ct_unreadable"]["amount_known"], True)
        remaining_ct = [u for u in receiver.listunspent() if u.get("ct_status") not in (None, "explicit")]
        assert_equal(sum(Decimal(str(u["amount"])) for u in remaining_ct), Decimal("0"))
        assert receiver.getbalances()["mine"]["trusted"] >= Decimal("0.99")

        self.log.info("CT sendall sweep to transparent completed: %s", result["txid"])


if __name__ == '__main__':
    CTSweepSendallTest().main()
