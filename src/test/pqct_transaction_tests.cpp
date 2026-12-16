// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#include <pqct/commitment.h>
#include <pqct/merkle.h>
#include <pqct/statement.h>
#include <pqct/transaction.h>

#include <boost/test/unit_test.hpp>

#include <cstdint>
#include <string>
#include <vector>

namespace {

pqct::Hash256 HashText(const std::string& text)
{
    return pqct::Sha256(reinterpret_cast<const unsigned char*>(text.data()), text.size());
}

pqct::PqctTransaction MakeTransaction()
{
    using pqct::CommitAmount;
    using pqct::Goldilocks;
    using pqct::PqctTransaction;
    using pqct::PqctTxInput;
    using pqct::PqctTxOutput;

    PqctTransaction tx;
    tx.version = pqct::PQCT_TX_VERSION;
    tx.lock_time = 1234;

    PqctTxInput first_input;
    first_input.outpoint.txid = HashText("pqct-tx-input-0");
    first_input.outpoint.vout = 1;
    first_input.sequence = 0xFFFFFFFEU;
    tx.inputs.push_back(first_input);

    PqctTxInput second_input;
    second_input.outpoint.txid = HashText("pqct-tx-input-1");
    second_input.outpoint.vout = 0;
    second_input.sequence = 0xFFFFFFFFU;
    second_input.signature.assign(pqct::PQCT_MAX_TX_SIGNATURE_BYTES, 0x22);
    second_input.public_key.assign(pqct::PQCT_MAX_TX_PUBLIC_KEY_BYTES, 0x33);
    tx.inputs.push_back(second_input);

    PqctTxOutput first_output;
    first_output.commitment = CommitAmount(Goldilocks::FromU64(100), Goldilocks::FromU64(11));
    first_output.script_pubkey = {0x51, 0x21, 0xaa, 0xbb};
    first_output.note = {0x01, 0x02, 0x03, 0x04};
    tx.outputs.push_back(first_output);

    PqctTxOutput second_output;
    second_output.commitment = CommitAmount(Goldilocks::FromU64(50), Goldilocks::FromU64(12));
    second_output.script_pubkey = {0x51, 0x21, 0xcc, 0xdd, 0xee};
    second_output.note = {0x05, 0x06, 0x07};
    tx.outputs.push_back(second_output);

    tx.fee = 7;
    tx.proof = {0xde, 0xad, 0xbe, 0xef};
    return tx;
}

pqct::PqctStatement MakeStatement(const pqct::PqctTransaction& tx)
{
    pqct::PqctStatement statement;
    for (size_t i = 0; i < tx.inputs.size(); ++i) {
        statement.inputs.push_back(pqct::CommitAmount(
            pqct::Goldilocks::FromU64(10 + i), pqct::Goldilocks::FromU64(20 + i)));
    }
    for (const pqct::PqctTxOutput& output : tx.outputs) {
        statement.outputs.push_back(output.commitment);
    }
    statement.fee = tx.fee;
    return statement;
}

} // namespace

BOOST_AUTO_TEST_SUITE(pqct_transaction_tests)

BOOST_AUTO_TEST_CASE(transaction_roundtrip_and_signing_context)
{
    const pqct::PqctTransaction tx = MakeTransaction();
    BOOST_REQUIRE(pqct::IsPqctTransactionValidShape(tx));

    const std::vector<unsigned char> bytes = pqct::SerializePqctTransaction(tx);
    BOOST_REQUIRE(!bytes.empty());

    pqct::PqctTransaction parsed;
    BOOST_REQUIRE(pqct::DeserializePqctTransaction(bytes.data(), bytes.size(), parsed));
    BOOST_CHECK_EQUAL(parsed.version, tx.version);
    BOOST_CHECK_EQUAL(parsed.lock_time, tx.lock_time);
    BOOST_REQUIRE_EQUAL(parsed.inputs.size(), tx.inputs.size());
    for (size_t i = 0; i < tx.inputs.size(); ++i) {
        BOOST_CHECK(parsed.inputs[i].outpoint.txid == tx.inputs[i].outpoint.txid);
        BOOST_CHECK_EQUAL(parsed.inputs[i].outpoint.vout, tx.inputs[i].outpoint.vout);
        BOOST_CHECK_EQUAL(parsed.inputs[i].sequence, tx.inputs[i].sequence);
        BOOST_CHECK(parsed.inputs[i].signature == tx.inputs[i].signature);
        BOOST_CHECK(parsed.inputs[i].public_key == tx.inputs[i].public_key);
    }
    BOOST_REQUIRE_EQUAL(parsed.outputs.size(), tx.outputs.size());
    for (size_t i = 0; i < tx.outputs.size(); ++i) {
        BOOST_CHECK(parsed.outputs[i].commitment == tx.outputs[i].commitment);
        BOOST_CHECK(parsed.outputs[i].script_pubkey == tx.outputs[i].script_pubkey);
        BOOST_CHECK(parsed.outputs[i].note == tx.outputs[i].note);
    }
    BOOST_CHECK_EQUAL(parsed.fee, tx.fee);
    BOOST_CHECK(parsed.proof == tx.proof);

    const pqct::Hash256 chain_id = HashText("pqct-test-chain");
    const pqct::Hash256 digest = pqct::ComputePqctContextDigest(
        pqct::BuildPqctTxContext(tx, chain_id));
    BOOST_CHECK(digest == pqct::ComputePqctContextDigest(
                            pqct::BuildPqctTxContext(parsed, chain_id)));

    const pqct::Hash256 sig0 = pqct::ComputePqctTransactionSignatureHash(tx, chain_id, 0);
    const pqct::Hash256 sig1 = pqct::ComputePqctTransactionSignatureHash(tx, chain_id, 1);
    BOOST_CHECK(sig0 != sig1);
    BOOST_CHECK(sig0 == pqct::ComputePqctTransactionSignatureHash(tx, chain_id, 0));
    BOOST_CHECK(sig0 != pqct::ComputePqctTransactionSignatureHash(tx, chain_id, 1));

    auto other_chain = chain_id;
    other_chain[0] ^= 0x01;
    BOOST_CHECK(sig0 != pqct::ComputePqctTransactionSignatureHash(tx, other_chain, 0));

    auto other_proof = tx;
    other_proof.proof[0] ^= 0x01;
    BOOST_CHECK(sig0 != pqct::ComputePqctTransactionSignatureHash(other_proof, chain_id, 0));
}

BOOST_AUTO_TEST_CASE(transaction_context_matches_statement)
{
    const pqct::PqctTransaction tx = MakeTransaction();
    const pqct::PqctStatement statement = MakeStatement(tx);
    const pqct::Hash256 chain_id = HashText("pqct-test-chain");
    const pqct::PqctTxContext context = pqct::BuildPqctTxContext(tx, chain_id);
    BOOST_CHECK(pqct::PqctContextMatchesStatement(context, statement));

    auto bad_statement = statement;
    bad_statement.inputs.pop_back();
    BOOST_CHECK(!pqct::PqctContextMatchesStatement(context, bad_statement));

    auto bad_outputs = statement;
    bad_outputs.outputs[0] = pqct::CommitAmount(pqct::Goldilocks::FromU64(999),
                                                pqct::Goldilocks::FromU64(1));
    BOOST_CHECK(!pqct::PqctContextMatchesStatement(context, bad_outputs));

    auto bad_fee = statement;
    bad_fee.fee += 1;
    BOOST_CHECK(!pqct::PqctContextMatchesStatement(context, bad_fee));

    // Scripts and notes are bound by the context digest, not by the statement
    // commitments alone.
    auto changed_output = tx;
    changed_output.outputs[0].note[0] ^= 0x01;
    const pqct::Hash256 base_digest = pqct::ComputePqctContextDigest(context);
    BOOST_CHECK(pqct::ComputePqctContextDigest(
                    pqct::BuildPqctTxContext(changed_output, chain_id)) != base_digest);
}

BOOST_AUTO_TEST_CASE(transaction_wire_rejects_malformed_data)
{
    const pqct::PqctTransaction tx = MakeTransaction();
    const std::vector<unsigned char> bytes = pqct::SerializePqctTransaction(tx);
    BOOST_REQUIRE(!bytes.empty());

    pqct::PqctTransaction parsed;
    auto truncated = bytes;
    truncated.pop_back();
    BOOST_CHECK(!pqct::DeserializePqctTransaction(truncated.data(), truncated.size(), parsed));

    auto trailing = bytes;
    trailing.push_back(0);
    BOOST_CHECK(!pqct::DeserializePqctTransaction(trailing.data(), trailing.size(), parsed));

    auto bad_magic = bytes;
    bad_magic[0] ^= 0x01;
    BOOST_CHECK(!pqct::DeserializePqctTransaction(bad_magic.data(), bad_magic.size(), parsed));

    auto bad_version = bytes;
    bad_version[8] = 3;
    bad_version[9] = 0;
    bad_version[10] = 0;
    bad_version[11] = 0;
    BOOST_CHECK(!pqct::DeserializePqctTransaction(bad_version.data(), bad_version.size(), parsed));

    auto bad_input_count = bytes;
    bad_input_count[16] = 0xff;
    bad_input_count[17] = 0;
    bad_input_count[18] = 0;
    bad_input_count[19] = 0;
    BOOST_CHECK(!pqct::DeserializePqctTransaction(
        bad_input_count.data(), bad_input_count.size(), parsed));

    // The single input is followed by an output count; use a minimal
    // transaction to exercise the output bound and commitment encoding.
    pqct::PqctTransaction minimal;
    minimal.version = pqct::PQCT_TX_VERSION;
    minimal.inputs.push_back(tx.inputs[0]);
    minimal.outputs.push_back(tx.outputs[0]);
    minimal.fee = tx.fee;
    minimal.proof = tx.proof;
    const auto minimal_bytes = pqct::SerializePqctTransaction(minimal);
    BOOST_REQUIRE(!minimal_bytes.empty());
    auto oversized_output_count = minimal_bytes;
    const size_t output_count_offset = 8 + 4 + 4 + 4 + 32 + 4 + 4 + 4 + 4;
    oversized_output_count[output_count_offset] = 0xff;
    BOOST_CHECK(!pqct::DeserializePqctTransaction(
        oversized_output_count.data(), oversized_output_count.size(), parsed));

    // Non-canonical commitment in a minimal transaction with empty blobs.
    pqct::PqctTransaction minimal_empty;
    minimal_empty.version = pqct::PQCT_TX_VERSION;
    minimal_empty.inputs.push_back(tx.inputs[0]);
    minimal_empty.outputs.push_back(tx.outputs[0]);
    minimal_empty.fee = tx.fee;
    const auto minimal_empty_bytes = pqct::SerializePqctTransaction(minimal_empty);
    BOOST_REQUIRE(!minimal_empty_bytes.empty());
    auto noncanonical = minimal_empty_bytes;
    const uint64_t modulus = pqct::Goldilocks::MODULUS;
    const size_t commitment_offset = output_count_offset + 4;
    for (size_t i = 0; i < 8; ++i) {
        noncanonical[commitment_offset + i] = static_cast<unsigned char>((modulus >> (8 * i)) & 0xFF);
    }
    BOOST_CHECK(!pqct::DeserializePqctTransaction(
        noncanonical.data(), noncanonical.size(), parsed));
}

BOOST_AUTO_TEST_CASE(transaction_shape_limits)
{
    pqct::PqctTransaction tx = MakeTransaction();
    BOOST_CHECK(pqct::IsPqctTransactionValidShape(tx));

    auto bad_version = tx;
    bad_version.version = 3;
    BOOST_CHECK(!pqct::IsPqctTransactionValidShape(bad_version));

    auto no_inputs = tx;
    no_inputs.inputs.clear();
    BOOST_CHECK(!pqct::IsPqctTransactionValidShape(no_inputs));

    auto no_outputs = tx;
    no_outputs.outputs.clear();
    BOOST_CHECK(!pqct::IsPqctTransactionValidShape(no_outputs));

    auto bad_signature = tx;
    bad_signature.inputs[0].signature.assign(100, 0x11);
    BOOST_CHECK(!pqct::IsPqctTransactionValidShape(bad_signature));

    auto bad_public_key = tx;
    bad_public_key.inputs[0].public_key.assign(100, 0x11);
    BOOST_CHECK(!pqct::IsPqctTransactionValidShape(bad_public_key));

    auto oversized_script = tx;
    oversized_script.outputs[0].script_pubkey.assign(pqct::PQCT_MAX_TX_SCRIPT_BYTES + 1, 0x11);
    BOOST_CHECK(!pqct::IsPqctTransactionValidShape(oversized_script));

    auto oversized_note = tx;
    oversized_note.outputs[0].note.assign(pqct::PQCT_MAX_TX_NOTE_BYTES + 1, 0x11);
    BOOST_CHECK(!pqct::IsPqctTransactionValidShape(oversized_note));

    auto oversized_fee = tx;
    oversized_fee.fee = pqct::PQCT_MAX_FEE;
    BOOST_CHECK(!pqct::IsPqctTransactionValidShape(oversized_fee));
}

BOOST_AUTO_TEST_SUITE_END()
