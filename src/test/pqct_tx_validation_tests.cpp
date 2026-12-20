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
#include <pqct/note.h>
#include <pqct/stark.h>
#include <pqct/stark_serialize.h>
#include <pqct/statement.h>
#include <pqct/transaction.h>
#include <pqct/tx_validation.h>
#include <pqct/utxo.h>
#include <coins.h>
#include <consensus/tx_check.h>
#include <consensus/tx_verify.h>
#include <consensus/validation.h>
#include <primitives/transaction.h>

extern "C" {
#include <pq/mldsa65/api.h>
}

#include <boost/test/unit_test.hpp>

#include <cstdint>
#include <limits>
#include <map>
#include <string>
#include <utility>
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

class PqctCoinsView : public CCoinsView
{
    std::map<COutPoint, Coin> m_coins;

public:
    void Add(const COutPoint& outpoint, Coin coin)
    {
        m_coins.emplace(outpoint, std::move(coin));
    }

    bool GetCoin(const COutPoint& outpoint, Coin& coin) const override
    {
        auto it = m_coins.find(outpoint);
        if (it == m_coins.end()) {
            return false;
        }
        coin = it->second;
        return true;
    }

    uint256 GetBestBlock() const override { return uint256{}; }

    bool BatchWrite(CCoinsMap& mapCoins, const uint256& hashBlock, bool erase) override
    {
        for (auto& [outpoint, entry] : mapCoins) {
            if (entry.flags & CCoinsCacheEntry::DIRTY) {
                m_coins[outpoint] = entry.coin;
            }
        }
        return true;
    }
};

Coin MakePqctCoin(const pqct::PqctSpentOutput& spent)
{
    CTxOut out;
    const auto commitment = spent.commitment.Serialize();
    BOOST_REQUIRE(out.nValue.SetToPqctCommitment(commitment.data(), commitment.size()));
    out.nNonce.SetNull();
    out.scriptPubKey = CScript(spent.script_pubkey.begin(), spent.script_pubkey.end());
    return Coin(std::move(out), 100, /*fCoinBase=*/false);
}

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
    output.note.assign(pqct::PQCT_NOTE_CIPHERTEXT_SIZE, 0x5A);
    output.note[0] = pqct::PQCT_NOTE_VERSION;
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

/// Build a v5 transaction with one confidential PQCT output and one transparent
/// output. The transparent output's commitment is CommitAmount(amount, 0) and
/// its transparent_amount field holds the explicit amount. Both outputs are
/// reflected in the statement with their commitments.
ValidCase MakeValidCaseV5WithTransparentOutput(
    const std::vector<unsigned char>& transparent_script = {})
{
    using pqct::CommitAmount;
    using pqct::Goldilocks;

    ValidCase result;
    result.chain_id = HashText("pqct-v5-validation-chain");

    std::vector<unsigned char> public_key_0;
    std::vector<unsigned char> secret_key_0;
    BOOST_REQUIRE(MakeKeyPair(public_key_0, secret_key_0));

    std::vector<unsigned char> note_public_key;
    std::vector<unsigned char> note_secret_key;
    BOOST_REQUIRE(pq::MLKEM768KeyPair(note_public_key, note_secret_key));

    const pqct::PqctAddress input_address = MakeAddress(public_key_0, note_public_key);
    const std::vector<unsigned char> input_script =
        pqct::SerializePqctScriptPubKey(input_address);

    // Two inputs, both confidential PQCT commitments.
    const uint64_t in0_amount = 1000;
    const uint64_t in1_amount = 2000;
    const uint64_t fee = 10;
    const uint64_t pqct_out_amount = 800;       // stays in privacy pool
    const uint64_t transparent_out_amount = 2190; // transparent exit

    result.statement.fee = fee;
    result.statement.inputs.push_back(
        CommitAmount(Goldilocks::FromU64(in0_amount), Goldilocks::FromU64(11)));
    result.statement.inputs.push_back(
        CommitAmount(Goldilocks::FromU64(in1_amount), Goldilocks::FromU64(12)));
    // Output 0: confidential commitment.
    result.statement.outputs.push_back(
        CommitAmount(Goldilocks::FromU64(pqct_out_amount), Goldilocks::FromU64(13)));
    // Output 1: transparent exit → commitment has blinding = 0.
    result.statement.outputs.push_back(
        CommitAmount(Goldilocks::FromU64(transparent_out_amount),
                     Goldilocks::FromU64(0)));

    result.witness.input_amounts = {Goldilocks::FromU64(in0_amount),
                                    Goldilocks::FromU64(in1_amount)};
    result.witness.input_blindings = {Goldilocks::FromU64(11),
                                     Goldilocks::FromU64(12)};
    result.witness.output_amounts = {Goldilocks::FromU64(pqct_out_amount),
                                     Goldilocks::FromU64(transparent_out_amount)};
    result.witness.output_blindings = {Goldilocks::FromU64(13),
                                       Goldilocks::FromU64(0)};

    result.tx.version = pqct::PQCT_V5_TX_VERSION;
    result.tx.lock_time = 7;
    result.tx.fee = result.statement.fee;

    // Two PQCT inputs.
    pqct::PqctTxInput input_0;
    input_0.outpoint.txid = HashText("pqct-v5-input-0");
    input_0.outpoint.vout = 1;
    input_0.sequence = 0xFFFFFFFEU;
    input_0.public_key = public_key_0;
    result.tx.inputs.push_back(input_0);

    pqct::PqctTxInput input_1;
    input_1.outpoint.txid = HashText("pqct-v5-input-1");
    input_1.outpoint.vout = 2;
    input_1.sequence = 0xFFFFFFFFU;
    input_1.public_key = public_key_0;
    result.tx.inputs.push_back(input_1);

    // Output 0: confidential PQCT output (commitment + note).
    pqct::PqctAddress pqct_output_address = MakeAddress(public_key_0,
                                                        note_public_key);
    pqct::PqctTxOutput pqct_out;
    pqct_out.commitment = result.statement.outputs[0];
    pqct_out.script_pubkey = pqct::SerializePqctScriptPubKey(pqct_output_address);
    pqct_out.note.assign(pqct::PQCT_NOTE_CIPHERTEXT_SIZE, 0x5A);
    pqct_out.note[0] = pqct::PQCT_NOTE_VERSION;
    result.tx.outputs.push_back(std::move(pqct_out));

    // Output 1: transparent exit (commitment with blinding=0,
    // transparent_amount field carries the explicit amount, no note).
    pqct::PqctTxOutput transparent_out;
    transparent_out.commitment = result.statement.outputs[1];
    if (transparent_script.empty()) {
        transparent_out.script_pubkey.assign("v5-transparent-pk",
                                            "v5-transparent-pk" + 14);
    } else {
        transparent_out.script_pubkey = transparent_script;
    }
    transparent_out.note.clear();
    transparent_out.transparent_amount = transparent_out_amount;
    result.tx.outputs.push_back(std::move(transparent_out));

    const pqct::PqctTxContext context = pqct::BuildPqctTxContext(result.tx,
                                                                 result.chain_id);
    pqct::PqctStarkProofV5 proof_v5;
    BOOST_REQUIRE(pqct::ProvePqctStarkV5(result.statement, result.witness,
                                          context, TestSeed(), proof_v5));
    result.tx.proof = pqct::SerializePqctStarkProofV5(proof_v5);
    BOOST_REQUIRE(!result.tx.proof.empty());

    const pqct::Hash256 proof_hash = pqct::ComputePqctProofHash(result.tx.proof);
    BOOST_REQUIRE(pq::SignPqctInputSignature(
        Span<const unsigned char>{secret_key_0.data(), secret_key_0.size()},
        context, proof_hash, 0, result.tx.inputs[0].signature));
    BOOST_REQUIRE(pq::SignPqctInputSignature(
        Span<const unsigned char>{secret_key_0.data(), secret_key_0.size()},
        context, proof_hash, 1, result.tx.inputs[1].signature));

    result.spent.resize(2);
    result.spent[0].outpoint = result.tx.inputs[0].outpoint;
    result.spent[0].commitment = result.statement.inputs[0];
    result.spent[0].script_pubkey = input_script;
    result.spent[1].outpoint = result.tx.inputs[1].outpoint;
    result.spent[1].commitment = result.statement.inputs[1];
    result.spent[1].script_pubkey = input_script;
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

BOOST_AUTO_TEST_CASE(ctransaction_v4_consensus_checks_and_utxo_write)
{
    const ValidCase valid = MakeValidCase();
    CMutableTransaction mutable_tx;
    std::string error;
    BOOST_REQUIRE(pqct::ConvertPqctTransaction(valid.tx, mutable_tx, &error));
    const CTransaction tx(mutable_tx);

    TxValidationState tx_state;
    BOOST_CHECK(CheckTransaction(tx, tx_state));

    PqctCoinsView base;
    for (size_t i = 0; i < valid.spent.size(); ++i) {
        base.Add(tx.vin[i].prevout, MakePqctCoin(valid.spent[i]));
    }
    CCoinsViewCache view{&base};

    const uint256 chain_id{Span<const unsigned char>{
        valid.chain_id.data(), valid.chain_id.size()}};
    constexpr int NO_HEIGHT = std::numeric_limits<int>::max();
    auto check_inputs = [&](const CTransaction& candidate,
                            TxValidationState& state,
                            int height,
                            CAmount& fee,
                            const uint256& chain) {
        return Consensus::CheckTxInputs(candidate, state, view, height, fee,
            /*nCTActivationHeight=*/0, NO_HEIGHT, NO_HEIGHT, NO_HEIGHT,
            NO_HEIGHT, NO_HEIGHT, /*nPQCTActivationHeight=*/100, chain);
    };

    CAmount fee = 0;
    TxValidationState state;
    BOOST_REQUIRE(check_inputs(tx, state, 100, fee, chain_id));
    BOOST_CHECK_EQUAL(fee, static_cast<CAmount>(valid.tx.fee));

    TxValidationState before_state;
    CAmount before_fee = 0;
    BOOST_CHECK(!check_inputs(tx, before_state, 99, before_fee, chain_id));
    BOOST_CHECK_EQUAL(before_state.GetRejectReason(), "bad-pqct-before-activation");

    uint256 wrong_chain = chain_id;
    wrong_chain.begin()[0] ^= 0x01;
    TxValidationState wrong_chain_state;
    CAmount wrong_chain_fee = 0;
    BOOST_CHECK(!check_inputs(tx, wrong_chain_state, 100, wrong_chain_fee, wrong_chain));

    CMutableTransaction bad_proof_tx = mutable_tx;
    bad_proof_tx.vchPqctProof[0] ^= 0x01;
    const CTransaction bad_proof(bad_proof_tx);
    TxValidationState bad_proof_state;
    CAmount bad_proof_fee = 0;
    BOOST_CHECK(!check_inputs(bad_proof, bad_proof_state, 100, bad_proof_fee, chain_id));

    CCoinsViewCache utxo_view{&base};
    for (const CTxIn& input : tx.vin) {
        utxo_view.SpendCoin(input.prevout);
    }
    AddCoins(utxo_view, tx, 100);
    for (uint32_t i = 0; i < tx.vout.size(); ++i) {
        BOOST_CHECK(utxo_view.HaveCoin(COutPoint(tx.GetHash(), i)));
    }

    CMutableTransaction coinbase_tx = mutable_tx;
    coinbase_tx.vin.resize(1);
    coinbase_tx.vin[0].prevout.SetNull();
    const CTransaction coinbase(coinbase_tx);
    TxValidationState coinbase_state;
    BOOST_CHECK(!CheckTransaction(coinbase, coinbase_state));
    BOOST_CHECK_EQUAL(coinbase_state.GetRejectReason(), "bad-txns-pqct-coinbase");
}

BOOST_AUTO_TEST_CASE(v5_activation_requires_v5_proof)
{
    const ValidCase valid = MakeValidCase();
    CMutableTransaction mutable_tx;
    std::string error;
    BOOST_REQUIRE(pqct::ConvertPqctTransaction(valid.tx, mutable_tx, &error));
    const CTransaction tx(mutable_tx);

    PqctCoinsView base;
    for (size_t i = 0; i < valid.spent.size(); ++i) {
        base.Add(tx.vin[i].prevout, MakePqctCoin(valid.spent[i]));
    }
    CCoinsViewCache view{&base};
    const uint256 chain_id{Span<const unsigned char>{
        valid.chain_id.data(), valid.chain_id.size()}};
    constexpr int NO_HEIGHT = std::numeric_limits<int>::max();

    auto check_inputs = [&](int height, int v5_height) {
        TxValidationState state;
        CAmount fee = 0;
        return Consensus::CheckTxInputs(tx, state, view, height, fee,
            /*nCTActivationHeight=*/0, NO_HEIGHT, NO_HEIGHT, NO_HEIGHT,
            NO_HEIGHT, NO_HEIGHT, /*nPQCTActivationHeight=*/50, chain_id,
            v5_height);
    };

    BOOST_CHECK(check_inputs(100, NO_HEIGHT));
    BOOST_CHECK(!check_inputs(100, 100));
    BOOST_CHECK(check_inputs(99, 100));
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

// ---------------------------------------------------------------------------
// v5 specific tests (new in this audit pass)
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(v5_valid_transaction_with_transparent_output_passes)
{
    const ValidCase valid = MakeValidCaseV5WithTransparentOutput();
    std::string error;
    BOOST_CHECK_EQUAL(valid.tx.version, pqct::PQCT_V5_TX_VERSION);
    BOOST_CHECK_EQUAL(valid.tx.outputs.size(), 2u);
    BOOST_CHECK(valid.tx.outputs[1].transparent_amount.has_value());

    pqct::PqctUtxoSet utxo;
    for (const pqct::PqctSpentOutput& spent : valid.spent) {
        pqct::PqctCoin coin;
        coin.commitment = spent.commitment;
        coin.script_pubkey = spent.script_pubkey;
        BOOST_REQUIRE(utxo.AddCoin(spent.outpoint, coin));
    }

    BOOST_CHECK(pqct::ValidatePqctTransaction(valid.tx, valid.chain_id,
                                               valid.spent, &error,
                                               /*use_v5=*/true));
    BOOST_CHECK(error.empty());
}

BOOST_AUTO_TEST_CASE(v5_transparent_output_tampering_is_rejected)
{
    const ValidCase valid = MakeValidCaseV5WithTransparentOutput();
    std::string error;

    // (a) Tamper the transparent output's commitment while leaving its
    //     explicit amount unchanged. The inner validator rejects the
    //     inconsistent pair before proof verification.
    {
        pqct::PqctTransaction tx = valid.tx;
        tx.outputs[1].commitment = pqct::CommitAmount(
            pqct::Goldilocks::FromU64(140), pqct::Goldilocks::FromU64(0));
        BOOST_CHECK(!pqct::ValidatePqctTransaction(tx, valid.chain_id,
                                                     valid.spent, &error,
                                                     /*use_v5=*/true));
        BOOST_CHECK_EQUAL(error, "PQ CT transparent output commitment mismatch");
    }

    // (b) Tamper the transparent output's script_pubkey. This changes the
    //     context digest absorbed by the STARK transcript, so proof
    //     verification rejects before ML-DSA signatures are checked.
    {
        pqct::PqctTransaction tx = valid.tx;
        tx.outputs[1].script_pubkey[0] ^= 0x01;
        BOOST_CHECK(!pqct::ValidatePqctTransaction(tx, valid.chain_id,
                                                     valid.spent, &error,
                                                     /*use_v5=*/true));
        BOOST_CHECK_EQUAL(error, "invalid PQ CT v5 STARK proof");
    }

    // (c) Tamper transparent_amount *and* recompute the matching commitment.
    //     The consistent pair passes the inner commitment invariant, but the
    //     changed commitment is absorbed by the STARK transcript, so the
    //     existing proof no longer verifies.
    {
        using pqct::CommitAmount;
        using pqct::Goldilocks;
        pqct::PqctTransaction tx = valid.tx;
        const uint64_t new_amount = 999;
        tx.outputs[1].transparent_amount = new_amount;
        tx.outputs[1].commitment =
            CommitAmount(Goldilocks::FromU64(new_amount),
                         Goldilocks::FromU64(0));
        BOOST_CHECK(!pqct::ValidatePqctTransaction(tx, valid.chain_id,
                                                     valid.spent, &error,
                                                     /*use_v5=*/true));
        BOOST_CHECK_EQUAL(error, "invalid PQ CT v5 STARK proof");
    }
}

BOOST_AUTO_TEST_CASE(v5_double_proof_tampering_is_rejected)
{
    const ValidCase valid = MakeValidCaseV5WithTransparentOutput();
    std::string error;

    // Deserialize -> tamper one subproof -> re-serialize.
    auto deserialize = [&](pqct::PqctStarkProofV5& out) {
        return pqct::DeserializePqctStarkProofV5(valid.tx.proof.data(),
                                                  valid.tx.proof.size(), out);
    };

    // (a) Corrupt only proof.first. STARK proof verification rejects before
    //     the ML-DSA signature path is reached.
    {
        pqct::PqctStarkProofV5 proof_v5;
        BOOST_REQUIRE(deserialize(proof_v5));
        proof_v5.first.trace_root[0] ^= 0x01;
        pqct::PqctTransaction tx = valid.tx;
        tx.proof = pqct::SerializePqctStarkProofV5(proof_v5);
        BOOST_CHECK(!pqct::ValidatePqctTransaction(tx, valid.chain_id,
                                                     valid.spent, &error,
                                                     /*use_v5=*/true));
        BOOST_CHECK_EQUAL(error, "invalid PQ CT v5 STARK proof");
    }

    // (b) Corrupt only proof.second. Same rejection paths.
    {
        pqct::PqctStarkProofV5 proof_v5;
        BOOST_REQUIRE(deserialize(proof_v5));
        proof_v5.second.trace_root[0] ^= 0x01;
        pqct::PqctTransaction tx = valid.tx;
        tx.proof = pqct::SerializePqctStarkProofV5(proof_v5);
        BOOST_CHECK(!pqct::ValidatePqctTransaction(tx, valid.chain_id,
                                                     valid.spent, &error,
                                                     /*use_v5=*/true));
        BOOST_CHECK_EQUAL(error, "invalid PQ CT v5 STARK proof");
    }

    // (c) Swap the two subproofs. The domain separators differ (A vs B) so
    //     VerifyPqctStarkWithDomains will reject on the wrong domain for each.
    {
        pqct::PqctStarkProofV5 proof_v5;
        BOOST_REQUIRE(deserialize(proof_v5));
        std::swap(proof_v5.first, proof_v5.second);
        pqct::PqctTransaction tx = valid.tx;
        tx.proof = pqct::SerializePqctStarkProofV5(proof_v5);
        BOOST_CHECK(!pqct::ValidatePqctTransaction(tx, valid.chain_id,
                                                     valid.spent, &error,
                                                     /*use_v5=*/true));
        BOOST_CHECK_EQUAL(error, "invalid PQ CT v5 STARK proof");
    }
}

BOOST_AUTO_TEST_CASE(v5_consensus_rejects_transparent_nvalue_tampering)
{
    const ValidCase valid = MakeValidCaseV5WithTransparentOutput();
    std::string error;

    CMutableTransaction mutable_tx;
    BOOST_REQUIRE(pqct::ConvertPqctTransaction(valid.tx, mutable_tx, &error));
    mutable_tx.nVersion = 5;
    const CTransaction tx(mutable_tx);

    TxValidationState tx_state;
    BOOST_CHECK(CheckTransaction(tx, tx_state));

    PqctCoinsView base;
    for (size_t i = 0; i < valid.spent.size(); ++i) {
        base.Add(tx.vin[i].prevout, MakePqctCoin(valid.spent[i]));
    }
    CCoinsViewCache view{&base};

    const uint256 chain_id{Span<const unsigned char>{
        valid.chain_id.data(), valid.chain_id.size()}};
    auto check_inputs = [&](const CTransaction& candidate,
                            TxValidationState& state,
                            int height,
                            CAmount& fee) {
        return Consensus::CheckTxInputs(candidate, state, view, height, fee,
            /*nCTActivationHeight=*/0,
            /*nBanPathAHeight=*/std::numeric_limits<int>::max(),
            /*nCTStrictRulesHeight=*/std::numeric_limits<int>::max(),
            /*nCTSunsetHeight=*/std::numeric_limits<int>::max(),
            /*nPQActivationHeight=*/0,
            /*nECDSASunsetHeight=*/std::numeric_limits<int>::max(),
            /*nPQCTActivationHeight=*/std::numeric_limits<int>::max(),
            chain_id,
            /*nPQCTV5ActivationHeight=*/100);
    };

    CAmount fee = 0;
    TxValidationState pass_state;
    BOOST_REQUIRE(check_inputs(tx, pass_state, 100, fee));

    // Tamper nValue of the transparent vout. ConvertPqctTransaction rebuilds
    // the commitment from nValue, producing CommitAmount(new_amount, 0), which
    // no longer matches the proof statement's CommitAmount(old_amount, 0).
    CMutableTransaction bad_tx = mutable_tx;
    const CAmount tampered = bad_tx.vout[1].nValue.GetAmount() + 50;
    bad_tx.vout[1].nValue.SetToAmount(tampered);
    const CTransaction bad_ctx(bad_tx);

    CAmount bad_fee = 0;
    TxValidationState bad_state;
    BOOST_CHECK(!check_inputs(bad_ctx, bad_state, 100, bad_fee));
    BOOST_CHECK_EQUAL(bad_state.GetRejectReason(), "bad-txns-pqct-invalid");

    // v5 transparent outputs must obey the same post-PQ legacy P2PK/P2TR ban.
    CScript p2tr;
    p2tr << OP_1 << std::vector<unsigned char>(32, 0);
    const std::vector<unsigned char> p2tr_bytes(p2tr.begin(), p2tr.end());
    const ValidCase p2tr_valid = MakeValidCaseV5WithTransparentOutput(p2tr_bytes);
    CMutableTransaction p2tr_mutable;
    BOOST_REQUIRE(pqct::ConvertPqctTransaction(p2tr_valid.tx, p2tr_mutable, &error));
    const CTransaction p2tr_tx(p2tr_mutable);
    PqctCoinsView p2tr_base;
    for (size_t i = 0; i < p2tr_valid.spent.size(); ++i) {
        p2tr_base.Add(p2tr_tx.vin[i].prevout, MakePqctCoin(p2tr_valid.spent[i]));
    }
    CCoinsViewCache p2tr_view{&p2tr_base};
    const uint256 p2tr_chain_id{Span<const unsigned char>{
        p2tr_valid.chain_id.data(), p2tr_valid.chain_id.size()}};
    CAmount p2tr_fee = 0;
    TxValidationState p2tr_state;
    BOOST_CHECK(!Consensus::CheckTxInputs(
        p2tr_tx, p2tr_state, p2tr_view, 100, p2tr_fee,
        /*nCTActivationHeight=*/0,
        /*nBanPathAHeight=*/std::numeric_limits<int>::max(),
        /*nCTStrictRulesHeight=*/std::numeric_limits<int>::max(),
        /*nCTSunsetHeight=*/std::numeric_limits<int>::max(),
        /*nPQActivationHeight=*/0,
        /*nECDSASunsetHeight=*/std::numeric_limits<int>::max(),
        /*nPQCTActivationHeight=*/std::numeric_limits<int>::max(),
        p2tr_chain_id,
        /*nPQCTV5ActivationHeight=*/100));
    BOOST_CHECK_EQUAL(p2tr_state.GetRejectReason(), "bad-pq-legacy-output");
}

BOOST_AUTO_TEST_SUITE_END()
