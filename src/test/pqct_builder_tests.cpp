// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#include <pq/mldsa65/mldsa65.h>
#include <pq/mlkem768/mlkem768.h>
#include <pqct/address.h>
#include <pqct/note.h>
#include <pqct/stark.h>
#include <pqct/tx_builder.h>
#include <pqct/tx_validation.h>
#include <pqct/utxo.h>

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
    constexpr unsigned char seed[] = "pqct-builder-test-seed";
    return pqct::Sha256(seed, sizeof(seed) - 1);
}

std::vector<unsigned char> TestNonce()
{
    std::vector<unsigned char> nonce(pqct::PQCT_NOTE_NONCE_SIZE, 0);
    for (size_t i = 0; i < nonce.size(); ++i) {
        nonce[i] = static_cast<unsigned char>(i + 1);
    }
    return nonce;
}

void MakeMLDSAKeyPair(std::vector<unsigned char>& public_key,
                      std::vector<unsigned char>& secret_key)
{
    public_key.assign(pq::MLDSA65_PUBKEY_SIZE, 0);
    secret_key.assign(PQCLEAN_MLDSA65_CLEAN_CRYPTO_SECRETKEYBYTES, 0);
    BOOST_REQUIRE_EQUAL(PQCLEAN_MLDSA65_CLEAN_crypto_sign_keypair(
                            public_key.data(), secret_key.data()),
                        0);
}

void MakeMLKEMKeyPair(std::vector<unsigned char>& public_key,
                      std::vector<unsigned char>& secret_key)
{
    BOOST_REQUIRE(pq::MLKEM768KeyPair(public_key, secret_key));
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

struct OwnerFixture {
    pqct::PqctAddress address;
    std::vector<unsigned char> public_key;
    std::vector<unsigned char> secret_key;
    std::vector<unsigned char> note_public_key;
    std::vector<unsigned char> note_secret_key;
};

OwnerFixture MakeOwner()
{
    OwnerFixture owner;
    MakeMLDSAKeyPair(owner.public_key, owner.secret_key);
    MakeMLKEMKeyPair(owner.note_public_key, owner.note_secret_key);
    owner.address = MakeAddress(owner.public_key, owner.note_public_key);
    return owner;
}

} // namespace

BOOST_AUTO_TEST_SUITE(pqct_builder_tests)

BOOST_AUTO_TEST_CASE(builder_creates_a_valid_spend_and_recipient_note)
{
    const OwnerFixture owner = MakeOwner();
    const OwnerFixture recipient_owner = MakeOwner();
    const pqct::PqctAddress recipient_address = recipient_owner.address;

    const pqct::Hash256 chain_id = HashText("pqct-builder-chain");
    pqct::PqctSpendInput input;
    input.outpoint.txid = HashText("pqct-builder-input");
    input.outpoint.vout = 0;
    input.sequence = 0xFFFFFFFEU;
    input.amount = pqct::Goldilocks::FromU64(100);
    input.blinding = pqct::Goldilocks::FromU64(11);
    input.coin.commitment = pqct::CommitAmount(input.amount, input.blinding);
    input.coin.script_pubkey = pqct::SerializePqctScriptPubKey(owner.address);
    input.public_key = owner.public_key;
    input.secret_key.assign(owner.secret_key.begin(), owner.secret_key.end());

    pqct::PqctRecipient recipient;
    recipient.address = recipient_address;
    recipient.amount = pqct::Goldilocks::FromU64(90);
    recipient.blinding = pqct::Goldilocks::FromU64(13);
    recipient.nonce = TestNonce();

    pqct::PqctTransaction tx;
    std::string error;
    BOOST_REQUIRE(pqct::BuildPqctTransaction(
        {input}, {recipient}, 10, chain_id, 5, TestSeed(), tx, &error));
    BOOST_CHECK(error.empty());
    BOOST_REQUIRE_EQUAL(tx.inputs.size(), 1U);
    BOOST_REQUIRE_EQUAL(tx.outputs.size(), 1U);
    BOOST_CHECK(tx.inputs[0].public_key == owner.public_key);
    BOOST_CHECK_EQUAL(tx.inputs[0].signature.size(), pq::MLDSA65_SIGNATURE_SIZE);

    pqct::PqctSpentOutput spent;
    spent.outpoint = input.outpoint;
    spent.commitment = input.coin.commitment;
    spent.script_pubkey = input.coin.script_pubkey;
    BOOST_CHECK(pqct::ValidatePqctTransaction(tx, chain_id, {spent}, &error));

    BOOST_CHECK(tx.outputs[0].commitment == pqct::CommitAmount(
                                               recipient.amount, recipient.blinding));
    BOOST_CHECK(tx.outputs[0].script_pubkey ==
                pqct::SerializePqctScriptPubKey(recipient_address));

    pqct::PqctNote decrypted;
    BOOST_REQUIRE(pqct::DecryptPqctNote(
        Span<const unsigned char>{recipient_owner.note_secret_key.data(),
                                  recipient_owner.note_secret_key.size()},
        tx.outputs[0].commitment,
        Span<const unsigned char>{tx.outputs[0].note.data(), tx.outputs[0].note.size()},
        decrypted));
    BOOST_CHECK(decrypted.amount == recipient.amount);
    BOOST_CHECK(decrypted.blinding == recipient.blinding);

    pqct::PqctUtxoSet utxo;
    pqct::PqctCoin coin;
    coin.commitment = input.coin.commitment;
    coin.script_pubkey = input.coin.script_pubkey;
    BOOST_REQUIRE(utxo.AddCoin(input.outpoint, coin));
    BOOST_REQUIRE(utxo.ValidateAndApply(tx, chain_id, &error));

    pqct::PqctOutPoint output_outpoint;
    output_outpoint.txid = pqct::ComputePqctTransactionId(tx);
    output_outpoint.vout = 0;
    pqct::PqctCoin output_coin;
    BOOST_REQUIRE(utxo.GetCoin(output_outpoint, output_coin));
    BOOST_CHECK(output_coin.commitment == tx.outputs[0].commitment);
}

BOOST_AUTO_TEST_CASE(builder_creates_v5_proof_and_validation_requires_v5)
{
    const OwnerFixture owner = MakeOwner();
    const OwnerFixture recipient_owner = MakeOwner();
    const pqct::PqctAddress recipient_address = recipient_owner.address;

    const pqct::Hash256 chain_id = HashText("pqct-builder-chain");
    pqct::PqctSpendInput input;
    input.outpoint.txid = HashText("pqct-builder-v5-input");
    input.outpoint.vout = 0;
    input.sequence = 0xFFFFFFFEU;
    input.amount = pqct::Goldilocks::FromU64(100);
    input.blinding = pqct::Goldilocks::FromU64(11);
    input.coin.commitment = pqct::CommitAmount(input.amount, input.blinding);
    input.coin.script_pubkey = pqct::SerializePqctScriptPubKey(owner.address);
    input.public_key = owner.public_key;
    input.secret_key.assign(owner.secret_key.begin(), owner.secret_key.end());

    pqct::PqctRecipient recipient;
    recipient.address = recipient_address;
    recipient.amount = pqct::Goldilocks::FromU64(90);
    recipient.blinding = pqct::Goldilocks::FromU64(13);
    recipient.nonce = TestNonce();

    pqct::PqctTransaction tx;
    std::string error;
    BOOST_REQUIRE(pqct::BuildPqctTransaction(
        {input}, {recipient}, 10, chain_id, 5, TestSeed(), tx, &error, true));
    BOOST_CHECK(error.empty());

    pqct::PqctSpentOutput spent;
    spent.outpoint = input.outpoint;
    spent.commitment = input.coin.commitment;
    spent.script_pubkey = input.coin.script_pubkey;
    BOOST_CHECK(pqct::ValidatePqctTransaction(tx, chain_id, {spent}, &error, true));
    BOOST_CHECK(!pqct::ValidatePqctTransaction(tx, chain_id, {spent}, &error, false));
}

BOOST_AUTO_TEST_CASE(builder_rejects_unbalanced_or_mismatched_inputs)
{
    const OwnerFixture owner = MakeOwner();
    const OwnerFixture recipient_owner = MakeOwner();
    const pqct::PqctAddress recipient_address = recipient_owner.address;
    const pqct::Hash256 chain_id = HashText("pqct-builder-chain");

    pqct::PqctSpendInput input;
    input.outpoint.txid = HashText("pqct-builder-input");
    input.amount = pqct::Goldilocks::FromU64(100);
    input.blinding = pqct::Goldilocks::FromU64(11);
    input.coin.commitment = pqct::CommitAmount(input.amount, input.blinding);
    input.coin.script_pubkey = pqct::SerializePqctScriptPubKey(owner.address);
    input.public_key = owner.public_key;
    input.secret_key.assign(owner.secret_key.begin(), owner.secret_key.end());

    pqct::PqctRecipient recipient;
    recipient.address = recipient_address;
    recipient.amount = pqct::Goldilocks::FromU64(90);
    recipient.blinding = pqct::Goldilocks::FromU64(13);
    recipient.nonce = TestNonce();

    pqct::PqctTransaction tx;
    std::string error;
    BOOST_CHECK(!pqct::BuildPqctTransaction(
        {input}, {recipient}, 9, chain_id, 0, TestSeed(), tx, &error));
    BOOST_CHECK(!error.empty());

    auto bad_commitment = input;
    bad_commitment.coin.commitment = pqct::CommitAmount(pqct::Goldilocks::FromU64(101),
                                                        pqct::Goldilocks::FromU64(11));
    BOOST_CHECK(!pqct::BuildPqctTransaction(
        {bad_commitment}, {recipient}, 10, chain_id, 0, TestSeed(), tx, &error));

    auto bad_public_key = input;
    bad_public_key.public_key = recipient_owner.public_key;
    BOOST_CHECK(!pqct::BuildPqctTransaction(
        {bad_public_key}, {recipient}, 10, chain_id, 0, TestSeed(), tx, &error));

    auto bad_address = recipient;
    bad_address.address.version = 3;
    BOOST_CHECK(!pqct::BuildPqctTransaction(
        {input}, {bad_address}, 10, chain_id, 0, TestSeed(), tx, &error));

    auto second = recipient;
    second.amount = pqct::Goldilocks::FromU64(0);
    second.nonce = recipient.nonce;
    BOOST_CHECK(!pqct::BuildPqctTransaction(
        {input}, {recipient, second}, 10, chain_id, 0, TestSeed(), tx, &error));
}

BOOST_AUTO_TEST_SUITE_END()
