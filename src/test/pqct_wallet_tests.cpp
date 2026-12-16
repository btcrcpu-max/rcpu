// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#include <crypto/common.h>
#include <crypto/hmac_sha512.h>
#include <pq/mldsa65/mldsa65.h>
#include <pqct/address.h>
#include <pqct/ctransaction_adapter.h>
#include <pqct/ctransaction_wallet.h>
#include <pqct/note.h>
#include <pqct/note_key.h>
#include <pqct/note_scan.h>
#include <pqct/transaction.h>
#include <pqct/wallet_key.h>
#include <pqct/wallet_key_file.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <vector>

namespace {

std::vector<unsigned char> MakeNonce(uint32_t index)
{
    std::vector<unsigned char> nonce(pqct::PQCT_NOTE_NONCE_SIZE, 0);
    for (size_t i = 0; i < 4; ++i) {
        nonce[i] = static_cast<unsigned char>((index >> (8 * i)) & 0xFF);
    }
    return nonce;
}

std::vector<unsigned char> MakeLegacyWalletKeyFile(
    const pqct::PqctWalletKey& key,
    Span<const unsigned char> password,
    Span<const unsigned char> salt,
    Span<const unsigned char> nonce)
{
    constexpr uint32_t iterations = pqct::PQCT_WALLET_KEY_FILE_LEGACY_ITERATIONS;
    std::array<unsigned char, 64> u{};
    std::array<unsigned char, 64> t{};
    const std::array<unsigned char, 4> block_be{0x00, 0x00, 0x00, 0x01};
    CHMAC_SHA512 first(password.data(), password.size());
    first.Write(salt.data(), salt.size());
    first.Write(block_be.data(), block_be.size());
    first.Finalize(u.data());
    t = u;
    for (uint32_t i = 1; i < iterations; ++i) {
        CHMAC_SHA512 hmac(password.data(), password.size());
        hmac.Write(u.data(), u.size());
        hmac.Finalize(u.data());
        for (size_t j = 0; j < t.size(); ++j) {
            t[j] ^= u[j];
        }
    }

    std::array<unsigned char, 32> file_key{};
    std::copy(t.begin(), t.begin() + file_key.size(), file_key.begin());
    std::vector<unsigned char> sealed;
    BOOST_REQUIRE(pqct::SealPqctWalletKey(key, file_key, nonce, sealed));

    const std::array<unsigned char, 8> magic{'P', 'Q', 'C', 'T', 'W', 'K', 'F', 'L'};
    std::vector<unsigned char> file;
    file.insert(file.end(), magic.begin(), magic.end());
    file.push_back(1); // version
    file.push_back(1); // PBKDF2-HMAC-SHA512
    unsigned char encoded_iterations[4];
    WriteLE32(encoded_iterations, iterations);
    file.insert(file.end(), encoded_iterations, encoded_iterations + 4);
    file.insert(file.end(), salt.begin(), salt.end());
    file.insert(file.end(), sealed.begin(), sealed.end());
    return file;
}

std::vector<unsigned char> MakeScript(const pqct::PqctNoteKey& note_key)
{
    std::vector<unsigned char> spend_public(pq::MLDSA65_PUBKEY_SIZE, 0x11);
    pqct::PqctAddress address;
    BOOST_REQUIRE(pqct::MakePqctAddress(
        Span<const unsigned char>{spend_public.data(), spend_public.size()},
        Span<const unsigned char>{note_key.public_key.data(), note_key.public_key.size()},
        address));
    return pqct::SerializePqctScriptPubKey(address);
}

pqct::PqctTxOutput MakeOutput(const pqct::PqctNoteKey& key,
                              uint64_t amount,
                              uint64_t blinding,
                              uint32_t nonce_index,
                              bool valid_note = true)
{
    pqct::PqctNote note;
    note.amount = pqct::Goldilocks::FromU64(amount);
    note.blinding = pqct::Goldilocks::FromU64(blinding);

    pqct::PqctTxOutput output;
    output.commitment = pqct::CommitAmount(note.amount, note.blinding);
    output.script_pubkey = MakeScript(key);
    if (valid_note) {
        const std::vector<unsigned char> nonce = MakeNonce(nonce_index);
        BOOST_REQUIRE(pqct::EncryptPqctNote(
            Span<const unsigned char>{key.public_key.data(), key.public_key.size()},
            output.commitment, note,
            Span<const unsigned char>{nonce.data(), nonce.size()},
            output.note));
    } else {
        output.note.assign(pqct::PQCT_NOTE_CIPHERTEXT_SIZE, 0);
    }
    return output;
}

} // namespace

BOOST_AUTO_TEST_SUITE(pqct_wallet_tests)

BOOST_AUTO_TEST_CASE(scan_notes_for_the_right_key)
{
    pqct::PqctNoteKey key_a;
    pqct::PqctNoteKey key_b;
    pqct::PqctNoteKey key_c;
    BOOST_REQUIRE(pqct::GeneratePqctNoteKey(key_a));
    BOOST_REQUIRE(pqct::GeneratePqctNoteKey(key_b));
    BOOST_REQUIRE(pqct::GeneratePqctNoteKey(key_c));
    BOOST_CHECK(pqct::IsValidPqctNoteKey(key_a));
    BOOST_CHECK(pqct::IsValidPqctNoteKey(key_b));
    BOOST_CHECK(pqct::IsValidPqctNoteKey(key_c));

    std::vector<pqct::PqctTxOutput> outputs;
    outputs.push_back(MakeOutput(key_a, 10, 1, 1));
    outputs.push_back(MakeOutput(key_b, 20, 2, 2));
    outputs.push_back(MakeOutput(key_a, 30, 3, 3));
    outputs.push_back(MakeOutput(key_a, 40, 4, 4, false));
    outputs.push_back(MakeOutput(key_b, 50, 5, 5));

    const auto found_a = pqct::ScanPqctNotes(key_a, outputs);
    BOOST_REQUIRE_EQUAL(found_a.size(), 2U);
    BOOST_CHECK_EQUAL(found_a[0].output_index, 0U);
    BOOST_CHECK_EQUAL(found_a[0].note.amount.Value(), 10U);
    BOOST_CHECK_EQUAL(found_a[0].note.blinding.Value(), 1U);
    BOOST_CHECK_EQUAL(found_a[1].output_index, 2U);
    BOOST_CHECK_EQUAL(found_a[1].note.amount.Value(), 30U);
    BOOST_CHECK_EQUAL(found_a[1].note.blinding.Value(), 3U);

    const auto found_b = pqct::ScanPqctNotes(key_b, outputs);
    BOOST_REQUIRE_EQUAL(found_b.size(), 2U);
    BOOST_CHECK_EQUAL(found_b[0].output_index, 1U);
    BOOST_CHECK_EQUAL(found_b[0].note.amount.Value(), 20U);
    BOOST_CHECK_EQUAL(found_b[1].output_index, 4U);
    BOOST_CHECK_EQUAL(found_b[1].note.amount.Value(), 50U);

    BOOST_CHECK(pqct::ScanPqctNotes(key_c, outputs).empty());

    const std::vector<unsigned char> short_secret(1, 0);
    BOOST_CHECK(pqct::ScanPqctNotes(
                    Span<const unsigned char>{short_secret.data(), short_secret.size()},
                    outputs)
                    .empty());
}

BOOST_AUTO_TEST_CASE(scan_skips_tampered_or_mismatched_outputs)
{
    pqct::PqctNoteKey key;
    BOOST_REQUIRE(pqct::GeneratePqctNoteKey(key));

    std::vector<pqct::PqctTxOutput> outputs;
    outputs.push_back(MakeOutput(key, 10, 1, 1));
    outputs.push_back(MakeOutput(key, 20, 2, 2));
    BOOST_REQUIRE_EQUAL(pqct::ScanPqctNotes(key, outputs).size(), 2U);

    auto tampered = outputs;
    tampered[0].note[1] ^= 0x01;
    const auto after_tamper = pqct::ScanPqctNotes(key, tampered);
    BOOST_REQUIRE_EQUAL(after_tamper.size(), 1U);
    BOOST_CHECK_EQUAL(after_tamper[0].output_index, 1U);

    auto wrong_commitment = outputs;
    wrong_commitment[0].commitment.lanes[0] += pqct::Goldilocks::FromU64(1);
    const auto after_commitment = pqct::ScanPqctNotes(key, wrong_commitment);
    BOOST_REQUIRE_EQUAL(after_commitment.size(), 1U);
    BOOST_CHECK_EQUAL(after_commitment[0].output_index, 1U);

    pqct::PqctNoteKey other;
    BOOST_REQUIRE(pqct::GeneratePqctNoteKey(other));
    auto wrong_script = outputs;
    wrong_script[0].script_pubkey = MakeScript(other);
    const auto after_script = pqct::ScanPqctNotes(key, wrong_script);
    BOOST_REQUIRE_EQUAL(after_script.size(), 1U);
    BOOST_CHECK_EQUAL(after_script[0].output_index, 1U);

    pqct::PqctNoteKey invalid = key;
    invalid.secret_key.pop_back();
    BOOST_CHECK(!pqct::IsValidPqctNoteKey(invalid));
    BOOST_CHECK(pqct::ScanPqctNotes(invalid, outputs).empty());
}

BOOST_AUTO_TEST_CASE(scan_ctransaction_v4_outputs)
{
    pqct::PqctNoteKey key;
    BOOST_REQUIRE(pqct::GeneratePqctNoteKey(key));

    pqct::PqctTransaction inner;
    inner.version = pqct::PQCT_TX_VERSION;
    inner.lock_time = 3;
    inner.fee = 0;
    pqct::PqctTxInput input;
    input.outpoint.vout = 1;
    inner.inputs.push_back(input);
    inner.outputs.push_back(MakeOutput(key, 123, 45, 1));

    std::string error;
    CMutableTransaction wrapped;
    BOOST_REQUIRE(pqct::ConvertPqctTransaction(inner, wrapped, &error));
    const CTransaction tx(wrapped);

    std::vector<pqct::PqctScannedNote> found;
    BOOST_REQUIRE(pqct::ScanPqctCTransaction(tx, key, found, &error));
    BOOST_REQUIRE_EQUAL(found.size(), 1U);
    BOOST_CHECK_EQUAL(found[0].output_index, 0U);
    BOOST_CHECK_EQUAL(found[0].note.amount.Value(), 123U);
    BOOST_CHECK_EQUAL(found[0].note.blinding.Value(), 45U);

    pqct::PqctNoteKey other;
    BOOST_REQUIRE(pqct::GeneratePqctNoteKey(other));
    BOOST_REQUIRE(pqct::ScanPqctCTransaction(tx, other, found, &error));
    BOOST_CHECK(found.empty());

    CMutableTransaction legacy;
    legacy.nVersion = 2;
    legacy.nLockTime = 1;
    legacy.vin.emplace_back();
    legacy.vout.emplace_back(CAmount{1}, CScript());
    const CTransaction legacy_tx(legacy);
    BOOST_CHECK(!pqct::ScanPqctCTransaction(legacy_tx, key, found, &error));
    BOOST_CHECK(!error.empty());
}

BOOST_AUTO_TEST_CASE(wallet_key_bundle_serialization_roundtrip)
{
    pqct::PqctWalletKey key;
    BOOST_REQUIRE(pqct::GeneratePqctWalletKey(key));
    std::string error;
    std::vector<unsigned char> blob;
    BOOST_REQUIRE(pqct::SerializePqctWalletKey(key, blob, &error));
    BOOST_CHECK(error.empty());
    BOOST_CHECK_EQUAL(blob.size(), 10866U);

    pqct::PqctWalletKey parsed;
    BOOST_REQUIRE(pqct::DeserializePqctWalletKey(blob.data(), blob.size(), parsed, &error));
    BOOST_CHECK(error.empty());
    BOOST_CHECK(parsed.spend_public_key == key.spend_public_key);
    BOOST_CHECK(parsed.spend_secret_key == key.spend_secret_key);
    BOOST_CHECK(parsed.note_key.public_key == key.note_key.public_key);
    BOOST_CHECK(parsed.note_key.secret_key == key.note_key.secret_key);
    BOOST_CHECK(parsed.address.spend_key_hash == key.address.spend_key_hash);
    BOOST_CHECK(parsed.address.note_public_key == key.address.note_public_key);
    BOOST_CHECK(pqct::IsValidPqctWalletKey(parsed));

    auto tampered = blob;
    tampered[100] ^= 0x01;
    BOOST_CHECK(!pqct::DeserializePqctWalletKey(
        tampered.data(), tampered.size(), parsed, &error));
    BOOST_CHECK(!error.empty());

    auto bad_version = blob;
    bad_version[8] = 2;
    BOOST_CHECK(!pqct::DeserializePqctWalletKey(
        bad_version.data(), bad_version.size(), parsed, &error));

    auto truncated = blob;
    truncated.pop_back();
    BOOST_CHECK(!pqct::DeserializePqctWalletKey(
        truncated.data(), truncated.size(), parsed, &error));

    auto invalid = key;
    invalid.spend_public_key[0] ^= 0x01;
    std::vector<unsigned char> rejected;
    BOOST_CHECK(!pqct::SerializePqctWalletKey(invalid, rejected, &error));
    BOOST_CHECK(!error.empty());
}

BOOST_AUTO_TEST_CASE(wallet_key_bundle_sealing_roundtrip)
{
    pqct::PqctWalletKey key;
    BOOST_REQUIRE(pqct::GeneratePqctWalletKey(key));
    std::array<unsigned char, 32> sealing_key{};
    std::array<unsigned char, 12> nonce{};
    for (size_t i = 0; i < sealing_key.size(); ++i) {
        sealing_key[i] = static_cast<unsigned char>(i + 1);
    }
    for (size_t i = 0; i < nonce.size(); ++i) {
        nonce[i] = static_cast<unsigned char>(i + 11);
    }
    std::string error;
    std::vector<unsigned char> sealed;
    BOOST_REQUIRE(pqct::SealPqctWalletKey(
        key,
        Span<const unsigned char>{sealing_key.data(), sealing_key.size()},
        Span<const unsigned char>{nonce.data(), nonce.size()},
        sealed, &error));
    BOOST_CHECK_EQUAL(sealed.size(), 10903U);

    pqct::PqctWalletKey opened;
    BOOST_REQUIRE(pqct::OpenPqctWalletKey(
        Span<const unsigned char>{sealed.data(), sealed.size()},
        Span<const unsigned char>{sealing_key.data(), sealing_key.size()},
        opened, &error));
    BOOST_CHECK(opened.spend_public_key == key.spend_public_key);
    BOOST_CHECK(opened.spend_secret_key == key.spend_secret_key);
    BOOST_CHECK(opened.note_key.secret_key == key.note_key.secret_key);
    BOOST_CHECK(opened.address.note_public_key == key.address.note_public_key);

    auto wrong_key = sealing_key;
    wrong_key[0] ^= 0x01;
    BOOST_CHECK(!pqct::OpenPqctWalletKey(
        Span<const unsigned char>{sealed.data(), sealed.size()},
        Span<const unsigned char>{wrong_key.data(), wrong_key.size()},
        opened, &error));

    auto bad_nonce = sealed;
    bad_nonce[9] ^= 0x01;
    BOOST_CHECK(!pqct::OpenPqctWalletKey(
        Span<const unsigned char>{bad_nonce.data(), bad_nonce.size()},
        Span<const unsigned char>{sealing_key.data(), sealing_key.size()},
        opened, &error));

    auto bad_ciphertext = sealed;
    bad_ciphertext.back() ^= 0x01;
    BOOST_CHECK(!pqct::OpenPqctWalletKey(
        Span<const unsigned char>{bad_ciphertext.data(), bad_ciphertext.size()},
        Span<const unsigned char>{sealing_key.data(), sealing_key.size()},
        opened, &error));

    auto bad_version = sealed;
    bad_version[8] = 2;
    BOOST_CHECK(!pqct::OpenPqctWalletKey(
        Span<const unsigned char>{bad_version.data(), bad_version.size()},
        Span<const unsigned char>{sealing_key.data(), sealing_key.size()},
        opened, &error));

    auto truncated = sealed;
    truncated.pop_back();
    BOOST_CHECK(!pqct::OpenPqctWalletKey(
        Span<const unsigned char>{truncated.data(), truncated.size()},
        Span<const unsigned char>{sealing_key.data(), sealing_key.size()},
        opened, &error));

    std::vector<unsigned char> short_key(31, 0);
    BOOST_CHECK(!pqct::SealPqctWalletKey(
        key, Span<const unsigned char>{short_key.data(), short_key.size()},
        Span<const unsigned char>{nonce.data(), nonce.size()}, sealed, &error));
    std::vector<unsigned char> short_nonce(11, 0);
    BOOST_CHECK(!pqct::SealPqctWalletKey(
        key, Span<const unsigned char>{sealing_key.data(), sealing_key.size()},
        Span<const unsigned char>{short_nonce.data(), short_nonce.size()}, sealed, &error));
}

BOOST_AUTO_TEST_CASE(wallet_key_file_password_roundtrip)
{
    pqct::PqctWalletKey key;
    BOOST_REQUIRE(pqct::GeneratePqctWalletKey(key));
    std::vector<unsigned char> password = {'c', 'o', 'r', 'r', 'e', 'c', 't', ' ',
                                           'h', 'o', 'r', 's', 'e'};
    std::array<unsigned char, 16> salt{};
    std::array<unsigned char, 12> nonce{};
    for (size_t i = 0; i < salt.size(); ++i) {
        salt[i] = static_cast<unsigned char>(i + 3);
    }
    for (size_t i = 0; i < nonce.size(); ++i) {
        nonce[i] = static_cast<unsigned char>(i + 5);
    }
    std::string error;
    std::vector<unsigned char> file;
    BOOST_REQUIRE(pqct::EncryptPqctWalletKeyFile(
        key,
        Span<const unsigned char>{password.data(), password.size()},
        Span<const unsigned char>{salt.data(), salt.size()},
        Span<const unsigned char>{nonce.data(), nonce.size()},
        file, &error));
    BOOST_CHECK_EQUAL(file.size(), 10933U);
    BOOST_CHECK_EQUAL(ReadLE32(file.data() + 10), pqct::PQCT_WALLET_KEY_FILE_ITERATIONS);

    pqct::PqctWalletKey decrypted;
    BOOST_REQUIRE(pqct::DecryptPqctWalletKeyFile(
        Span<const unsigned char>{file.data(), file.size()},
        Span<const unsigned char>{password.data(), password.size()},
        decrypted, &error));
    BOOST_CHECK(decrypted.spend_public_key == key.spend_public_key);
    BOOST_CHECK(decrypted.spend_secret_key == key.spend_secret_key);
    BOOST_CHECK(decrypted.note_key.public_key == key.note_key.public_key);
    BOOST_CHECK(decrypted.note_key.secret_key == key.note_key.secret_key);
    BOOST_CHECK(decrypted.address.note_public_key == key.address.note_public_key);

    auto wrong_password = password;
    wrong_password[0] ^= 0x01;
    BOOST_CHECK(!pqct::DecryptPqctWalletKeyFile(
        Span<const unsigned char>{file.data(), file.size()},
        Span<const unsigned char>{wrong_password.data(), wrong_password.size()},
        decrypted, &error));

    auto bad_salt = file;
    bad_salt[14] ^= 0x01;
    BOOST_CHECK(!pqct::DecryptPqctWalletKeyFile(
        Span<const unsigned char>{bad_salt.data(), bad_salt.size()},
        Span<const unsigned char>{password.data(), password.size()},
        decrypted, &error));

    auto bad_iterations = file;
    bad_iterations[10] ^= 0x01;
    BOOST_CHECK(!pqct::DecryptPqctWalletKeyFile(
        Span<const unsigned char>{bad_iterations.data(), bad_iterations.size()},
        Span<const unsigned char>{password.data(), password.size()},
        decrypted, &error));

    auto bad_ciphertext = file;
    bad_ciphertext.back() ^= 0x01;
    BOOST_CHECK(!pqct::DecryptPqctWalletKeyFile(
        Span<const unsigned char>{bad_ciphertext.data(), bad_ciphertext.size()},
        Span<const unsigned char>{password.data(), password.size()},
        decrypted, &error));

    std::vector<unsigned char> empty_password;
    BOOST_CHECK(!pqct::EncryptPqctWalletKeyFile(
        key,
        Span<const unsigned char>{empty_password.data(), empty_password.size()},
        Span<const unsigned char>{salt.data(), salt.size()},
        Span<const unsigned char>{nonce.data(), nonce.size()},
        file, &error));

    std::array<unsigned char, 15> short_salt{};
    BOOST_CHECK(!pqct::EncryptPqctWalletKeyFile(
        key,
        Span<const unsigned char>{password.data(), password.size()},
        Span<const unsigned char>{short_salt.data(), short_salt.size()},
        Span<const unsigned char>{nonce.data(), nonce.size()},
        file, &error));
}

BOOST_AUTO_TEST_CASE(wallet_key_file_legacy_200k_compatibility)
{
    pqct::PqctWalletKey key;
    BOOST_REQUIRE(pqct::GeneratePqctWalletKey(key));
    std::vector<unsigned char> password = {'l', 'e', 'g', 'a', 'c', 'y'};
    std::array<unsigned char, 16> salt{};
    std::array<unsigned char, 12> nonce{};
    for (size_t i = 0; i < salt.size(); ++i) {
        salt[i] = static_cast<unsigned char>(i + 7);
    }
    for (size_t i = 0; i < nonce.size(); ++i) {
        nonce[i] = static_cast<unsigned char>(i + 13);
    }

    const std::vector<unsigned char> legacy = MakeLegacyWalletKeyFile(
        key,
        Span<const unsigned char>{password.data(), password.size()},
        Span<const unsigned char>{salt.data(), salt.size()},
        Span<const unsigned char>{nonce.data(), nonce.size()});
    BOOST_CHECK_EQUAL(legacy.size(), 10933U);
    BOOST_CHECK_EQUAL(ReadLE32(legacy.data() + 10),
                      pqct::PQCT_WALLET_KEY_FILE_LEGACY_ITERATIONS);

    pqct::PqctWalletKey decrypted;
    std::string error;
    BOOST_REQUIRE(pqct::DecryptPqctWalletKeyFile(
        Span<const unsigned char>{legacy.data(), legacy.size()},
        Span<const unsigned char>{password.data(), password.size()},
        decrypted, &error));
    BOOST_CHECK(decrypted.spend_public_key == key.spend_public_key);
    BOOST_CHECK(decrypted.note_key.public_key == key.note_key.public_key);
}

BOOST_AUTO_TEST_CASE(wallet_key_file_write_and_read)
{
    pqct::PqctWalletKey key;
    BOOST_REQUIRE(pqct::GeneratePqctWalletKey(key));
    std::vector<unsigned char> password = {'w', 'r', 'i', 't', 'e', ' ',
                                           'p', 'a', 's', 's'};
    std::array<unsigned char, 16> salt{};
    std::array<unsigned char, 12> nonce{};
    for (size_t i = 0; i < salt.size(); ++i) {
        salt[i] = static_cast<unsigned char>(i + 7);
    }
    for (size_t i = 0; i < nonce.size(); ++i) {
        nonce[i] = static_cast<unsigned char>(i + 9);
    }
    std::error_code ec;
    const std::filesystem::path path =
        std::filesystem::temp_directory_path(ec) / "pqct_wallet_key_file_test.bin";
    BOOST_REQUIRE(!ec);
    std::filesystem::remove(path, ec);

    std::string error;
    BOOST_REQUIRE(pqct::WritePqctWalletKeyFile(
        path.string(), key,
        Span<const unsigned char>{password.data(), password.size()},
        Span<const unsigned char>{salt.data(), salt.size()},
        Span<const unsigned char>{nonce.data(), nonce.size()},
        &error));
    BOOST_CHECK(std::filesystem::exists(path));

    pqct::PqctWalletKey read;
    BOOST_REQUIRE(pqct::ReadPqctWalletKeyFile(
        path.string(),
        Span<const unsigned char>{password.data(), password.size()},
        read, &error));
    BOOST_CHECK(read.spend_public_key == key.spend_public_key);
    BOOST_CHECK(read.spend_secret_key == key.spend_secret_key);
    BOOST_CHECK(read.note_key.public_key == key.note_key.public_key);
    BOOST_CHECK(read.note_key.secret_key == key.note_key.secret_key);
    BOOST_CHECK(read.address.note_public_key == key.address.note_public_key);

    auto wrong_password = password;
    wrong_password[0] ^= 0x01;
    BOOST_CHECK(!pqct::ReadPqctWalletKeyFile(
        path.string(),
        Span<const unsigned char>{wrong_password.data(), wrong_password.size()},
        read, &error));

    std::filesystem::remove(path, ec);
    BOOST_CHECK(!pqct::ReadPqctWalletKeyFile(
        path.string(),
        Span<const unsigned char>{password.data(), password.size()},
        read, &error));
}

BOOST_AUTO_TEST_CASE(wallet_key_bundle_generation_and_validation)
{
    pqct::PqctWalletKey key;
    BOOST_REQUIRE(pqct::GeneratePqctWalletKey(key));
    BOOST_CHECK(pqct::IsValidPqctWalletKey(key));
    BOOST_CHECK_EQUAL(key.spend_public_key.size(), pq::MLDSA65_PUBKEY_SIZE);
    BOOST_CHECK(pqct::IsValidPqctAddress(key.address));
    BOOST_CHECK(key.address.note_public_key == key.note_key.public_key);

    auto bad_spend = key;
    bad_spend.spend_public_key[0] ^= 0x01;
    BOOST_CHECK(!pqct::IsValidPqctWalletKey(bad_spend));

    auto bad_note = key;
    bad_note.note_key.public_key[0] ^= 0x01;
    BOOST_CHECK(!pqct::IsValidPqctWalletKey(bad_note));

    auto bad_address = key;
    bad_address.address.spend_key_hash[0] ^= 0x01;
    BOOST_CHECK(!pqct::IsValidPqctWalletKey(bad_address));

    auto bad_spend_secret = key;
    bad_spend_secret.spend_secret_key[0] ^= 0x01;
    BOOST_CHECK(!pqct::IsValidPqctWalletKey(bad_spend_secret));

    auto bad_note_secret = key;
    bad_note_secret.note_key.secret_key[0] ^= 0x01;
    BOOST_CHECK(!pqct::IsValidPqctWalletKey(bad_note_secret));
}

BOOST_AUTO_TEST_SUITE_END()
