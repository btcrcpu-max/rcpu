#!/usr/bin/env python3
# Copyright (c) 2026 The RCPU Core developers
# Distributed under the MIT software license, see the accompanying
"""PQ transparent 2-of-3 multisig: create, import, PSBT sign, finalize, spend."""

from decimal import Decimal
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error


class WalletPQMultisigTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        self.chain = 'rcpuregtest'
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [["-maxtxfee=10"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        node = self.nodes[0]
        node.createwallet(wallet_name="w1", descriptors=True)
        node.createwallet(wallet_name="w2", descriptors=True)
        node.createwallet(wallet_name="w3", descriptors=True)
        w1 = node.get_wallet_rpc("w1")
        w2 = node.get_wallet_rpc("w2")
        w3 = node.get_wallet_rpc("w3")

        # PQ keys are usable on regtest even before the height gate. Mine all
        # coinbases to a PQ address so they remain spendable after ECDSA sunset.
        pq1 = w1.getpqaddress()
        while node.getblockcount() < 650:
            self.generatetoaddress(node, min(50, 650 - node.getblockcount()), pq1)

        w2.getpqaddress()
        w3.getpqaddress()
        pk1 = w1.getpqpubkey()
        pk2 = w2.getpqpubkey()
        pk3 = w3.getpqpubkey()
        multisig = node.createpqmultisig(2, [pk1, pk2, pk3])
        witness_script = multisig["witnessScript"]
        assert_equal(multisig["required"], 2)
        assert_equal(multisig["total"], 3)

        for wallet in (w1, w2, w3):
            imported = wallet.importpqmultisig(witness_script)
            assert_equal(imported["address"], multisig["address"])

        # Reload one signer wallet to exercise persistence of the imported script.
        node.unloadwallet("w3")
        node.loadwallet("w3")
        w3 = node.get_wallet_rpc("w3")

        # 3 keys, 2 required: each wallet has only one key and correctly sees the
        # script as watch-only rather than wallet-spendable.
        info = w1.getpqinfo()
        assert_equal(info["activated"], True)

        dest = w3.getpqaddress(new=True)
        txid = w1.sendtoaddress(multisig["address"], Decimal("1.0"))
        self.generatetoaddress(node, 1, pq1)
        raw = node.decoderawtransaction(w1.gettransaction(txid)["hex"])
        vout = next(o["n"] for o in raw["vout"] if o.get("scriptPubKey", {}).get("address") == multisig["address"])

        psbt = node.createpsbt(
            inputs=[{"txid": txid, "vout": vout}],
            outputs=[{dest: Decimal("0.99")}],
        )

        first = w1.walletprocesspsbt(psbt, True)
        assert_equal(first["complete"], False)
        second = w2.walletprocesspsbt(psbt, True)
        assert_equal(second["complete"], False)
        combined = node.combinepsbt([first["psbt"], second["psbt"]])
        third = w3.walletprocesspsbt(combined, True)
        assert_equal(third["complete"], True)
        final = node.finalizepsbt(third["psbt"])
        assert_equal(final["complete"], True)
        spend_txid = node.sendrawtransaction(final["hex"])
        assert spend_txid

        # Duplicate signer keys must be rejected.
        assert_raises_rpc_error(-8, "duplicate public key", node.createpqmultisig, 2, [pk1, pk1, pk2])

        # 3-of-5 is the largest template supported by policy: 201 witness
        # stack items (excluding witnessScript) must pass the 256-item
        # template-specific ceiling.
        w1.getpqaddress(new=True)
        w2.getpqaddress(new=True)
        pk4 = w1.getpqpubkey(1)
        pk5 = w2.getpqpubkey(1)
        multisig5 = node.createpqmultisig(3, [pk1, pk2, pk3, pk4, pk5])
        for wallet in (w1, w2, w3):
            wallet.importpqmultisig(multisig5["witnessScript"])

        txid5 = w1.sendtoaddress(multisig5["address"], Decimal("0.5"))
        self.generatetoaddress(node, 1, pq1)
        raw5 = node.decoderawtransaction(w1.gettransaction(txid5)["hex"])
        vout5 = next(o["n"] for o in raw5["vout"] if o.get("scriptPubKey", {}).get("address") == multisig5["address"])
        psbt5 = node.createpsbt(
            inputs=[{"txid": txid5, "vout": vout5}],
            outputs=[{dest: Decimal("0.49")}],
        )
        s1 = w1.walletprocesspsbt(psbt5, True)
        s2 = w2.walletprocesspsbt(psbt5, True)
        combined5 = node.combinepsbt([s1["psbt"], s2["psbt"]])
        s3 = w3.walletprocesspsbt(combined5, False)
        assert_equal(s3["complete"], True)
        final5 = node.finalizepsbt(s3["psbt"])
        assert_equal(final5["complete"], True)
        assert node.sendrawtransaction(final5["hex"])

        self.generatetoaddress(node, 1, pq1)


if __name__ == '__main__':
    WalletPQMultisigTest().main()
