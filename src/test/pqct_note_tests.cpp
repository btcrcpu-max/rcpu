// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#include <pq/mlkem768/mlkem768.h>
#include <pqct/note.h>
#include <pqct/transaction.h>

#include <boost/test/unit_test.hpp>

#include <cstdint>
#include <vector>

namespace {

const std::vector<unsigned char> MakeNonce()
{
    std::vector<unsigned char> nonce(pqct::PQCT_NOTE_NONCE_SIZE);
    for (size_t i = 0; i < nonce.size(); ++i) {
        nonce[i] = static_cast<unsigned char>(i + 1);
    }
    return nonce;
}

} // namespace

BOOST_AUTO_TEST_SUITE(pqct_note_tests)

BOOST_AUTO_TEST_CASE(note_roundtrip_and_key_binding)
{
    std::vector<unsigned char> public_key;
    std::vector<unsigned char> secret_key;
    BOOST_REQUIRE(pq::MLKEM768KeyPair(public_key, secret_key));

    pqct::PqctNote note;
    note.amount = pqct::Goldilocks::FromU64(123456);
    note.blinding = pqct::Goldilocks::FromU64(789);
    const pqct::Commitment commitment = pqct::CommitAmount(note.amount, note.blinding);
    const std::vector<unsigned char> nonce = MakeNonce();

    std::vector<unsigned char> ciphertext;
    BOOST_REQUIRE(pqct::EncryptPqctNote(
        Span<const unsigned char>{public_key.data(), public_key.size()},
        commitment, note,
        Span<const unsigned char>{nonce.data(), nonce.size()},
        ciphertext));
    BOOST_REQUIRE_EQUAL(ciphertext.size(), pqct::PQCT_NOTE_CIPHERTEXT_SIZE);
    BOOST_CHECK_EQUAL(ciphertext[0], pqct::PQCT_NOTE_VERSION);

    pqct::PqctNote decrypted;
    BOOST_REQUIRE(pqct::DecryptPqctNote(
        Span<const unsigned char>{secret_key.data(), secret_key.size()},
        commitment,
        Span<const unsigned char>{ciphertext.data(), ciphertext.size()},
        decrypted));
    BOOST_CHECK(decrypted.amount == note.amount);
    BOOST_CHECK(decrypted.blinding == note.blinding);

    // A second encapsulation with the same nonce must still produce a fresh
    // KEM ciphertext and AEAD payload.
    std::vector<unsigned char> second;
    BOOST_REQUIRE(pqct::EncryptPqctNote(
        Span<const unsigned char>{public_key.data(), public_key.size()},
        commitment, note,
        Span<const unsigned char>{nonce.data(), nonce.size()},
        second));
    BOOST_CHECK(second != ciphertext);
}

BOOST_AUTO_TEST_CASE(note_rejects_wrong_key_context_and_payload)
{
    std::vector<unsigned char> public_key;
    std::vector<unsigned char> secret_key;
    BOOST_REQUIRE(pq::MLKEM768KeyPair(public_key, secret_key));
    std::vector<unsigned char> other_public;
    std::vector<unsigned char> other_secret;
    BOOST_REQUIRE(pq::MLKEM768KeyPair(other_public, other_secret));

    pqct::PqctNote note;
    note.amount = pqct::Goldilocks::FromU64(42);
    note.blinding = pqct::Goldilocks::FromU64(99);
    const pqct::Commitment commitment = pqct::CommitAmount(note.amount, note.blinding);
    const std::vector<unsigned char> nonce = MakeNonce();

    std::vector<unsigned char> ciphertext;
    BOOST_REQUIRE(pqct::EncryptPqctNote(
        Span<const unsigned char>{public_key.data(), public_key.size()},
        commitment, note,
        Span<const unsigned char>{nonce.data(), nonce.size()},
        ciphertext));

    pqct::PqctNote decrypted;
    BOOST_CHECK(!pqct::DecryptPqctNote(
        Span<const unsigned char>{other_secret.data(), other_secret.size()},
        commitment,
        Span<const unsigned char>{ciphertext.data(), ciphertext.size()},
        decrypted));

    auto wrong_commitment = commitment;
    wrong_commitment.lanes[0] += pqct::Goldilocks::FromU64(1);
    BOOST_CHECK(!pqct::DecryptPqctNote(
        Span<const unsigned char>{secret_key.data(), secret_key.size()},
        wrong_commitment,
        Span<const unsigned char>{ciphertext.data(), ciphertext.size()},
        decrypted));

    // Encryption itself must reject a note that does not open the commitment.
    BOOST_CHECK(!pqct::EncryptPqctNote(
        Span<const unsigned char>{public_key.data(), public_key.size()},
        wrong_commitment, note,
        Span<const unsigned char>{nonce.data(), nonce.size()},
        ciphertext));

    // The note amount is bounded by the same 56-bit amount limit as the AIR.
    pqct::PqctNote oversized;
    oversized.amount = pqct::Goldilocks::FromU64(1ULL << 56);
    oversized.blinding = note.blinding;
    const pqct::Commitment oversized_commitment =
        pqct::CommitAmount(oversized.amount, oversized.blinding);
    std::vector<unsigned char> rejected;
    BOOST_CHECK(!pqct::EncryptPqctNote(
        Span<const unsigned char>{public_key.data(), public_key.size()},
        oversized_commitment, oversized,
        Span<const unsigned char>{nonce.data(), nonce.size()},
        rejected));

    std::vector<unsigned char> short_nonce = nonce;
    short_nonce.pop_back();
    BOOST_CHECK(!pqct::EncryptPqctNote(
        Span<const unsigned char>{public_key.data(), public_key.size()},
        commitment, note,
        Span<const unsigned char>{short_nonce.data(), short_nonce.size()},
        rejected));
}

BOOST_AUTO_TEST_CASE(note_rejects_tampering_and_bad_shapes)
{
    std::vector<unsigned char> public_key;
    std::vector<unsigned char> secret_key;
    BOOST_REQUIRE(pq::MLKEM768KeyPair(public_key, secret_key));

    pqct::PqctNote note;
    note.amount = pqct::Goldilocks::FromU64(7);
    note.blinding = pqct::Goldilocks::FromU64(11);
    const pqct::Commitment commitment = pqct::CommitAmount(note.amount, note.blinding);
    const std::vector<unsigned char> nonce = MakeNonce();

    std::vector<unsigned char> ciphertext;
    BOOST_REQUIRE(pqct::EncryptPqctNote(
        Span<const unsigned char>{public_key.data(), public_key.size()},
        commitment, note,
        Span<const unsigned char>{nonce.data(), nonce.size()},
        ciphertext));

    pqct::PqctNote decrypted;
    {
        auto tampered = ciphertext;
        tampered[0] = 2;
        BOOST_CHECK(!pqct::DecryptPqctNote(
            Span<const unsigned char>{secret_key.data(), secret_key.size()},
            commitment,
            Span<const unsigned char>{tampered.data(), tampered.size()},
            decrypted));
    }
    {
        auto tampered = ciphertext;
        tampered[1] ^= 0x01;
        BOOST_CHECK(!pqct::DecryptPqctNote(
            Span<const unsigned char>{secret_key.data(), secret_key.size()},
            commitment,
            Span<const unsigned char>{tampered.data(), tampered.size()},
            decrypted));
    }
    {
        auto tampered = ciphertext;
        tampered[1 + pqct::PQCT_NOTE_KEM_CIPHERTEXT_SIZE] ^= 0x01;
        BOOST_CHECK(!pqct::DecryptPqctNote(
            Span<const unsigned char>{secret_key.data(), secret_key.size()},
            commitment,
            Span<const unsigned char>{tampered.data(), tampered.size()},
            decrypted));
    }
    {
        auto tampered = ciphertext;
        tampered[ciphertext.size() - 1] ^= 0x01;
        BOOST_CHECK(!pqct::DecryptPqctNote(
            Span<const unsigned char>{secret_key.data(), secret_key.size()},
            commitment,
            Span<const unsigned char>{tampered.data(), tampered.size()},
            decrypted));
    }
    {
        auto truncated = ciphertext;
        truncated.pop_back();
        BOOST_CHECK(!pqct::DecryptPqctNote(
            Span<const unsigned char>{secret_key.data(), secret_key.size()},
            commitment,
            Span<const unsigned char>{truncated.data(), truncated.size()},
            decrypted));
    }
    {
        auto extended = ciphertext;
        extended.push_back(0);
        BOOST_CHECK(!pqct::DecryptPqctNote(
            Span<const unsigned char>{secret_key.data(), secret_key.size()},
            commitment,
            Span<const unsigned char>{extended.data(), extended.size()},
            decrypted));
    }
}

BOOST_AUTO_TEST_CASE(note_travels_in_transaction_output)
{
    std::vector<unsigned char> public_key;
    std::vector<unsigned char> secret_key;
    BOOST_REQUIRE(pq::MLKEM768KeyPair(public_key, secret_key));

    pqct::PqctNote note;
    note.amount = pqct::Goldilocks::FromU64(1000);
    note.blinding = pqct::Goldilocks::FromU64(333);
    const pqct::Commitment commitment = pqct::CommitAmount(note.amount, note.blinding);
    const std::vector<unsigned char> nonce = MakeNonce();
    std::vector<unsigned char> note_ciphertext;
    BOOST_REQUIRE(pqct::EncryptPqctNote(
        Span<const unsigned char>{public_key.data(), public_key.size()},
        commitment, note,
        Span<const unsigned char>{nonce.data(), nonce.size()},
        note_ciphertext));

    pqct::PqctTransaction tx;
    tx.version = pqct::PQCT_TX_VERSION;
    pqct::PqctTxInput input;
    input.sequence = 0;
    tx.inputs.push_back(input);
    pqct::PqctTxOutput output;
    output.commitment = commitment;
    output.script_pubkey = {0x51, 0x21, 0xaa};
    output.note = note_ciphertext;
    tx.outputs.push_back(output);

    const std::vector<unsigned char> encoded = pqct::SerializePqctTransaction(tx);
    BOOST_REQUIRE(!encoded.empty());
    pqct::PqctTransaction decoded;
    BOOST_REQUIRE(pqct::DeserializePqctTransaction(encoded.data(), encoded.size(), decoded));
    BOOST_REQUIRE_EQUAL(decoded.outputs.size(), 1U);
    BOOST_CHECK(decoded.outputs[0].commitment == commitment);
    BOOST_CHECK(decoded.outputs[0].note == note_ciphertext);

    pqct::PqctNote decrypted;
    BOOST_REQUIRE(pqct::DecryptPqctNote(
        Span<const unsigned char>{secret_key.data(), secret_key.size()},
        decoded.outputs[0].commitment,
        Span<const unsigned char>{decoded.outputs[0].note.data(),
                                  decoded.outputs[0].note.size()},
        decrypted));
    BOOST_CHECK(decrypted.amount == note.amount);
    BOOST_CHECK(decrypted.blinding == note.blinding);
}

BOOST_AUTO_TEST_SUITE_END()
