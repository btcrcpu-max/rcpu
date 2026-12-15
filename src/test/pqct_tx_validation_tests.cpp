// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#include <pq/mldsa65/mldsa65.h>
#include <pq/mlkem768/mlkem768.h>
#include <pq/pqct_signature.h>
#include <pqct/address.h>
#include <pqct/block.h>
#include <pqct/commitment.h>
#include <pqct/ctransaction_adapter.h>
#include <pqct/ctransaction_block.h>
#include <pqct/merkle.h>
#include <pqct/stark.h>
#include <pqct/stark_serialize.h>
#include <pqct/statement.h>
#include <pqct/transaction.h>
#include <pqct/tx_validation.h>
#include <pqct/utxo.h>
#include <primitives/transaction.h>

extern "C" {
#include <pq/mldsa65/api.h>
}

#include <boost/test/unit_test.hpp>

#include <cstdint>
#include <string>
#include <vector>

namespace {

pqct::Hash256 HashText(const std::string& text)
{
    return pqct::Sha256(reinterpret_cast<const unsigned char*>(text.data()), text.size());
}

pqct::Hash256 TestSeed()
{
    constexpr unsigned char seed[] = "pqct-tx-validation-test-seed";
    return pqct::Sha256(seed, sizeof(seed) - 1);
}

struct ValidCase {
    pqct::Hash256 chain_id{};
    pqct::PqctStatement statement;
    pqct::PqctWitness witness;
    pqct::PqctTransaction tx;
    std::vector<pqct::PqctSpentOutput> spent;
};

bool MakeKeyPair(std::vector<unsigned char>& public_key,
                 std::vector<unsigned char>& secret_key)
{
    public_key.assign(pq::MLDSA65_PUBKEY_SIZE, 0);
    secret_key.assign(PQCLEAN_MLDSA65_CLEAN_CRYPTO_SECRETKEYBYTES, 0);
    return PQCLEAN_MLDSA65_CLEAN_crypto_sign_keypair(
               public_key.data(), secret_key.data()) == 0;
}

pqct::PqctAddress MakeAddress(const std::vector<unsigned char>& spend_public_key,
                              const std::vector<unsigned char>& note_public_key)
{
    pqct::PqctAddress address;
    BOOST_REQUIRE(pqct::MakePqctAddress(
        Span<const unsigned char>{spend_public_key.data(), spend_public_key.size()},
        Span<const unsigned char>{note_public_key.data(), note_public_key.size()},
        address));
    return address;
}

ValidCase MakeValidCase()
{
    using pqct::CommitAmount;
    using pqct::Goldilocks;

    ValidCase result;
    result.chain_id = HashText("pqct-validation-chain");

    std::vector<unsigned char> public_key_0;
    std::vector<unsigned char> secret_key_0;
    std::vector<unsigned char> public_key_1;
    std::vector<unsigned char> secret_key_1;
    BOOST_REQUIRE(MakeKeyPair(public_key_0, secret_key_0));
    BOOST_REQUIRE(MakeKeyPair(public_key_1, secret_key_1));

    std::vector<unsigned char> note_public_key;
    std::vector<unsigned char> note_secret_key;
    BOOST_REQUIRE(pq::MLKEM768KeyPair(note_public_key, note_secret_key));

    const pqct::PqctAddress input_address_0 = MakeAddress(public_key_0, note_public_key);
    const pqct::PqctAddress input_address_1 = MakeAddress(public_key_1, note_public_key);
    const pqct::PqctAddress output_address = MakeAddress(public_key_0, note_public_key);
    const std::vector<unsigned char> input_script_0 =
        pqct::SerializePqctScriptPubKey(input_address_0);
    const std::vector<unsigned char> input_script_1 =
        pqct::SerializePqctScriptPubKey(input_address_1);
    const std::vector<unsigned char> output_script =
        pqct::SerializePqctScriptPubKey(output_address);
    BOOST_REQUIRE(!input_script_0.empty());
    BOOST_REQUIRE(!input_script_1.empty());
    BOOST_REQUIRE(!output_script.empty());

    result.statement.fee = 10;
    result.statement.inputs.push_back(CommitAmount(Goldilocks::FromU64(100),
                                                   Goldilocks::FromU64(11)));
    result.statement.inputs.push_back(CommitAmount(Goldilocks::FromU64(50),
                                                   Goldilocks::FromU64(12)));
    result.statement.outputs.push_back(CommitAmount(Goldilocks::FromU64(140),
                                                    Goldilocks::FromU64(13)));

    result.witness.input_amounts = {Goldilocks::FromU64(100), Goldilocks::FromU64(50)};
    result.witness.input_blindings = {Goldilocks::FromU64(11), Goldilocks::FromU64(12)};
    result.witness.output_amounts = {Goldilocks::FromU64(140)};
    result.witness.output_blindings = {Goldilocks::FromU64(13)};

    result.tx.version = pqct::PQCT_TX_VERSION;
    result.tx.lock_time = 7;
    result.tx.fee = result.statement.fee;

    pqct::PqctTxInput input_0;
    input_0.outpoint.txid = HashText("pqct-validation-input-0");
    input_0.outpoint.vout = 1;
    input_0.sequence = 0xFFFFFFFEU;
    input_0.public_key = public_key_0;
    result.tx.inputs.push_back(input_0);

    pqct::PqctTxInput input_1;
    input_1.outpoint.txid = HashText("pqct-validation-input-1");
    input_1.outpoint.vout = 2;
    input_1.sequence = 0xFFFFFFFFU;
    input_1.public_key = public_key_1;
    result.tx.inputs.push_back(input_1);

    pqct::PqctTxOutput output;
    output.commitment = result.statement.outputs[0];
    output.script_pubkey = output_script;
    output.note = {0x01, 0x02, 0x03, 0x04};
    result.tx.outputs.push_back(output);

    const pqct::PqctTxContext context = pqct::BuildPqctTxContext(result.tx, result.chain_id);
    pqct::PqctStarkProof proof;
    BOOST_REQUIRE(pqct::ProvePqctStark(
        result.statement, result.witness, context, TestSeed(), proof));
    result.tx.proof = pqct::SerializePqctStarkProof(proof);
    BOOST_REQUIRE(!result.tx.proof.empty());

    const pqct::Hash256 proof_hash = pqct::ComputePqctProofHash(result.tx.proof);
    BOOST_REQUIRE(pq::SignPqctInputSignature(
        Span<const unsigned char>{secret_key_0.data(), secret_key_0.size()},
        context, proof_hash, 0, result.tx.inputs[0].signature));
    BOOST_REQUIRE(pq::SignPqctInputSignature(
        Span<const unsigned char>{secret_key_1.data(), secret_key_1.size()},
        context, proof_hash, 1, result.tx.inputs[1].signature));

    result.spent.resize(2);
    result.spent[0].outpoint = result.tx.inputs[0].outpoint;
    result.spent[0].commitment = result.statement.inputs[0];
    result.spent[0].script_pubkey = input_script_0;
    result.spent[1].outpoint = result.tx.inputs[1].outpoint;
    result.spent[1].commitment = result.statement.inputs[1];
    result.spent[1].script_pubkey = input_script_1;
    return result;
}

} // namespace

BOOST_AUTO_TEST_SUITE(pqct_tx_validation_tests)

BOOST_AUTO_TEST_CASE(valid_transaction_passes)
{
    const ValidCase valid = MakeValidCase();
    std::string error;
    BOOST_CHECK(pqct::ValidatePqctTransaction(
        valid.tx, valid.chain_id, valid.spent, &error));
    BOOST_CHECK(error.empty());
}

BOOST_AUTO_TEST_CASE(validation_rejects_proof_context_and_signature_tampering)
{
    const ValidCase valid = MakeValidCase();
    std::string error;

    {
        auto tx = valid.tx;
        tx.proof[0] ^= 0x01;
        BOOST_CHECK(!pqct::ValidatePqctTransaction(tx, valid.chain_id, valid.spent, &error));
        BOOST_CHECK(!error.empty());
    }
    {
        auto tx = valid.tx;
        tx.fee += 1;
        BOOST_CHECK(!pqct::ValidatePqctTransaction(tx, valid.chain_id, valid.spent, &error));
    }
    {
        auto tx = valid.tx;
        tx.outputs[0].script_pubkey[0] ^= 0x01;
        BOOST_CHECK(!pqct::ValidatePqctTransaction(tx, valid.chain_id, valid.spent, &error));
    }
    {
        auto tx = valid.tx;
        tx.outputs[0].note[0] ^= 0x01;
        BOOST_CHECK(!pqct::ValidatePqctTransaction(tx, valid.chain_id, valid.spent, &error));
    }
    {
        auto chain_id = valid.chain_id;
        chain_id[0] ^= 0x01;
        BOOST_CHECK(!pqct::ValidatePqctTransaction(valid.tx, chain_id, valid.spent, &error));
    }
    {
        auto spent = valid.spent;
        spent[0].commitment = pqct::CommitAmount(pqct::Goldilocks::FromU64(101),
                                                 pqct::Goldilocks::FromU64(11));
        BOOST_CHECK(!pqct::ValidatePqctTransaction(valid.tx, valid.chain_id, spent, &error));
    }
    {
        auto spent = valid.spent;
        spent[0].script_pubkey[5] ^= 0x01;
        BOOST_CHECK(!pqct::ValidatePqctTransaction(valid.tx, valid.chain_id, spent, &error));
    }
    {
        auto tx = valid.tx;
        tx.inputs[0].public_key[0] ^= 0x01;
        BOOST_CHECK(!pqct::ValidatePqctTransaction(tx, valid.chain_id, valid.spent, &error));
    }
    {
        auto tx = valid.tx;
        tx.inputs[0].signature[0] ^= 0x01;
        BOOST_CHECK(!pqct::ValidatePqctTransaction(tx, valid.chain_id, valid.spent, &error));
    }
    {
        auto tx = valid.tx;
        tx.inputs[0].signature.clear();
        BOOST_CHECK(!pqct::ValidatePqctTransaction(tx, valid.chain_id, valid.spent, &error));
    }
}

BOOST_AUTO_TEST_CASE(validation_rejects_bad_outpoints_and_duplicate_inputs)
{
    const ValidCase valid = MakeValidCase();
    std::string error;

    {
        auto spent = valid.spent;
        spent[0].outpoint.vout += 1;
        BOOST_CHECK(!pqct::ValidatePqctTransaction(valid.tx, valid.chain_id, spent, &error));
    }
    {
        auto spent = valid.spent;
        spent.pop_back();
        BOOST_CHECK(!pqct::ValidatePqctTransaction(valid.tx, valid.chain_id, spent, &error));
    }
    {
        auto tx = valid.tx;
        tx.inputs[1].outpoint = tx.inputs[0].outpoint;
        auto spent = valid.spent;
        spent[1].outpoint = spent[0].outpoint;
        BOOST_CHECK(!pqct::ValidatePqctTransaction(tx, valid.chain_id, spent, &error));
        BOOST_CHECK(error.find("duplicate") != std::string::npos);
    }
}

BOOST_AUTO_TEST_CASE(utxo_set_applies_once_and_is_atomic)
{
    const ValidCase valid = MakeValidCase();
    std::string error;

    auto add_valid_coins = [&](pqct::PqctUtxoSet& utxo) {
        for (const pqct::PqctSpentOutput& spent : valid.spent) {
            pqct::PqctCoin coin;
            coin.commitment = spent.commitment;
            coin.script_pubkey = spent.script_pubkey;
            BOOST_REQUIRE(utxo.AddCoin(spent.outpoint, coin));
        }
        BOOST_REQUIRE_EQUAL(utxo.Size(), valid.spent.size());
    };

    pqct::PqctUtxoSet empty;
    BOOST_CHECK(!empty.ValidateAndApply(valid.tx, valid.chain_id, &error));
    BOOST_CHECK(!error.empty());

    pqct::PqctUtxoSet utxo;
    add_valid_coins(utxo);
    BOOST_REQUIRE(utxo.ValidateAndApply(valid.tx, valid.chain_id, &error));
    BOOST_CHECK_EQUAL(utxo.Size(), valid.tx.outputs.size());

    pqct::PqctCoin coin;
    BOOST_CHECK(!utxo.GetCoin(valid.spent[0].outpoint, coin));
    BOOST_CHECK(!utxo.GetCoin(valid.spent[1].outpoint, coin));

    pqct::PqctOutPoint output_outpoint;
    output_outpoint.txid = pqct::ComputePqctTransactionId(valid.tx);
    output_outpoint.vout = 0;
    BOOST_REQUIRE(utxo.GetCoin(output_outpoint, coin));
    BOOST_CHECK(coin.commitment == valid.tx.outputs[0].commitment);
    BOOST_CHECK(coin.script_pubkey == valid.tx.outputs[0].script_pubkey);

    BOOST_CHECK(!utxo.ValidateAndApply(valid.tx, valid.chain_id, &error));
    BOOST_CHECK(!error.empty());
    BOOST_CHECK_EQUAL(utxo.Size(), 1U);

    // A failed transaction must not change the UTXO set.
    pqct::PqctUtxoSet atomic;
    add_valid_coins(atomic);
    auto bad_tx = valid.tx;
    bad_tx.inputs[0].signature[0] ^= 0x01;
    BOOST_CHECK(!atomic.ValidateAndApply(bad_tx, valid.chain_id, &error));
    BOOST_CHECK_EQUAL(atomic.Size(), 2U);
    BOOST_CHECK(atomic.GetCoin(valid.spent[0].outpoint, coin));
    BOOST_CHECK(atomic.GetCoin(valid.spent[1].outpoint, coin));

    // Duplicate coin insertion is rejected.
    pqct::PqctCoin existing;
    BOOST_CHECK(atomic.GetCoin(valid.spent[0].outpoint, existing));
    BOOST_CHECK(!atomic.AddCoin(valid.spent[0].outpoint, existing));
}

BOOST_AUTO_TEST_CASE(ctransaction_v4_validates_and_applies_to_utxo)
{
    const ValidCase valid = MakeValidCase();
    std::string error;

    CMutableTransaction wrapped;
    BOOST_REQUIRE(pqct::ConvertPqctTransaction(valid.tx, wrapped, &error));
    const CTransaction tx(wrapped);
    BOOST_CHECK(pqct::ValidatePqctCTransaction(tx, valid.chain_id, valid.spent, &error));

    pqct::PqctUtxoSet utxo;
    for (const pqct::PqctSpentOutput& spent : valid.spent) {
        pqct::PqctCoin coin;
        coin.commitment = spent.commitment;
        coin.script_pubkey = spent.script_pubkey;
        BOOST_REQUIRE(utxo.AddCoin(spent.outpoint, coin));
    }
    BOOST_REQUIRE(pqct::ValidateAndApplyPqctCTransaction(tx, valid.chain_id, utxo, &error));
    BOOST_CHECK_EQUAL(utxo.Size(), valid.tx.outputs.size());

    // A second application must fail and leave the post-state unchanged.
    BOOST_CHECK(!pqct::ValidateAndApplyPqctCTransaction(tx, valid.chain_id, utxo, &error));
    BOOST_CHECK_EQUAL(utxo.Size(), valid.tx.outputs.size());
}

BOOST_AUTO_TEST_CASE(ctransaction_v4_set_applies_atomically)
{
    const ValidCase valid = MakeValidCase();
    std::string error;

    CMutableTransaction wrapped;
    BOOST_REQUIRE(pqct::ConvertPqctTransaction(valid.tx, wrapped, &error));
    const CTransaction tx(wrapped);

    auto add_valid_coins = [&](pqct::PqctUtxoSet& utxo) {
        for (const pqct::PqctSpentOutput& spent : valid.spent) {
            pqct::PqctCoin coin;
            coin.commitment = spent.commitment;
            coin.script_pubkey = spent.script_pubkey;
            BOOST_REQUIRE(utxo.AddCoin(spent.outpoint, coin));
        }
        BOOST_REQUIRE_EQUAL(utxo.Size(), valid.spent.size());
    };

    pqct::PqctUtxoSet empty;
    BOOST_CHECK(!pqct::ValidateAndApplyPqctCTransactionSet(
        std::vector<CTransaction>{tx}, valid.chain_id, empty, &error));
    BOOST_CHECK(!error.empty());

    pqct::PqctUtxoSet atomic;
    add_valid_coins(atomic);
    BOOST_CHECK(!pqct::ValidateAndApplyPqctCTransactionSet(
        std::vector<CTransaction>{tx, tx}, valid.chain_id, atomic, &error));
    BOOST_CHECK_EQUAL(atomic.Size(), valid.spent.size());
    pqct::PqctCoin coin;
    BOOST_CHECK(atomic.GetCoin(valid.spent[0].outpoint, coin));
    BOOST_CHECK(atomic.GetCoin(valid.spent[1].outpoint, coin));

    pqct::PqctUtxoSet applied;
    add_valid_coins(applied);
    BOOST_REQUIRE(pqct::ValidateAndApplyPqctCTransactionSet(
        std::vector<CTransaction>{tx}, valid.chain_id, applied, &error));
    BOOST_CHECK_EQUAL(applied.Size(), valid.tx.outputs.size());
}

BOOST_AUTO_TEST_CASE(block_applies_atomically_and_rejects_double_spend)
{
    const ValidCase valid = MakeValidCase();
    std::string error;

    pqct::PqctUtxoSet utxo;
    for (const pqct::PqctSpentOutput& spent : valid.spent) {
        pqct::PqctCoin coin;
        coin.commitment = spent.commitment;
        coin.script_pubkey = spent.script_pubkey;
        BOOST_REQUIRE(utxo.AddCoin(spent.outpoint, coin));
    }

    pqct::PqctBlock double_block;
    double_block.transactions.push_back(valid.tx);
    double_block.transactions.push_back(valid.tx);
    BOOST_CHECK(!pqct::ValidateAndApplyBlock(
        double_block, valid.chain_id, utxo, &error));
    BOOST_CHECK(!error.empty());
    BOOST_CHECK_EQUAL(utxo.Size(), valid.spent.size());

    pqct::PqctCoin coin;
    BOOST_CHECK(utxo.GetCoin(valid.spent[0].outpoint, coin));
    BOOST_CHECK(utxo.GetCoin(valid.spent[1].outpoint, coin));

    pqct::PqctBlock block;
    block.transactions.push_back(valid.tx);
    BOOST_REQUIRE(pqct::ValidateAndApplyBlock(block, valid.chain_id, utxo, &error));
    BOOST_CHECK_EQUAL(utxo.Size(), valid.tx.outputs.size());

    BOOST_CHECK(!pqct::ValidateAndApplyBlock(block, valid.chain_id, utxo, &error));
    BOOST_CHECK_EQUAL(utxo.Size(), valid.tx.outputs.size());

    pqct::PqctBlock empty;
    BOOST_CHECK(pqct::ValidateAndApplyBlock(empty, valid.chain_id, utxo, &error));
    BOOST_CHECK_EQUAL(utxo.Size(), valid.tx.outputs.size());
}

BOOST_AUTO_TEST_SUITE_END()
