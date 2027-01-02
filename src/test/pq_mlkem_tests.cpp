// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#include <pq/mlkem768/mlkem768.h>

extern "C" {
#include <pq/mlkem768/kem.h>
}

#include <crypto/sha256.h>

#include <boost/test/unit_test.hpp>

#include <array>
#include <cstring>
#include <vector>

BOOST_AUTO_TEST_SUITE(pq_mlkem_tests)

BOOST_AUTO_TEST_CASE(mlkem768_roundtrip_and_tamper)
{
    std::vector<unsigned char> public_key;
    std::vector<unsigned char> secret_key;
    BOOST_REQUIRE(pq::MLKEM768KeyPair(public_key, secret_key));
    BOOST_REQUIRE_EQUAL(public_key.size(), pq::MLKEM768_PUBKEY_SIZE);
    BOOST_REQUIRE_EQUAL(secret_key.size(), pq::MLKEM768_SECRETKEY_SIZE);

    std::vector<unsigned char> ciphertext;
    std::vector<unsigned char> sender_secret;
    BOOST_REQUIRE(pq::MLKEM768Encapsulate(
        Span<const unsigned char>{public_key.data(), public_key.size()},
        ciphertext, sender_secret));
    BOOST_REQUIRE_EQUAL(ciphertext.size(), pq::MLKEM768_CIPHERTEXT_SIZE);
    BOOST_REQUIRE_EQUAL(sender_secret.size(), pq::MLKEM768_SHARED_SECRET_SIZE);

    std::vector<unsigned char> receiver_secret;
    BOOST_REQUIRE(pq::MLKEM768Decapsulate(
        Span<const unsigned char>{ciphertext.data(), ciphertext.size()},
        Span<const unsigned char>{secret_key.data(), secret_key.size()},
        receiver_secret));
    BOOST_CHECK(sender_secret == receiver_secret);

    std::vector<unsigned char> repeated;
    BOOST_REQUIRE(pq::MLKEM768Decapsulate(
        Span<const unsigned char>{ciphertext.data(), ciphertext.size()},
        Span<const unsigned char>{secret_key.data(), secret_key.size()},
        repeated));
    BOOST_CHECK(repeated == receiver_secret);

    auto tampered = ciphertext;
    tampered[0] ^= 0x01;
    std::vector<unsigned char> rejected;
    BOOST_REQUIRE(pq::MLKEM768Decapsulate(
        Span<const unsigned char>{tampered.data(), tampered.size()},
        Span<const unsigned char>{secret_key.data(), secret_key.size()},
        rejected));
    BOOST_CHECK(rejected != sender_secret);

    std::vector<unsigned char> other_public;
    std::vector<unsigned char> other_secret;
    BOOST_REQUIRE(pq::MLKEM768KeyPair(other_public, other_secret));
    std::vector<unsigned char> wrong_key;
    BOOST_REQUIRE(pq::MLKEM768Decapsulate(
        Span<const unsigned char>{ciphertext.data(), ciphertext.size()},
        Span<const unsigned char>{other_secret.data(), other_secret.size()},
        wrong_key));
    BOOST_CHECK(wrong_key != sender_secret);

    std::vector<unsigned char> ciphertext_b;
    std::vector<unsigned char> secret_b;
    BOOST_REQUIRE(pq::MLKEM768Encapsulate(
        Span<const unsigned char>{public_key.data(), public_key.size()},
        ciphertext_b, secret_b));
    BOOST_CHECK(ciphertext_b != ciphertext);
    BOOST_CHECK(secret_b != sender_secret);
}

BOOST_AUTO_TEST_CASE(mlkem768_deterministic_vector)
{
    // Cross-checked against libsodium's deterministic ML-KEM-768 seed/enc API.
    std::vector<unsigned char> seed(64, 0);
    for (size_t i = 0; i < seed.size(); ++i) {
        seed[i] = static_cast<unsigned char>(i + 1);
    }
    std::vector<unsigned char> coins(32, 0);
    for (size_t i = 0; i < coins.size(); ++i) {
        coins[i] = static_cast<unsigned char>(i + 101);
    }

    std::vector<unsigned char> public_key(pq::MLKEM768_PUBKEY_SIZE);
    std::vector<unsigned char> secret_key(pq::MLKEM768_SECRETKEY_SIZE);
    BOOST_REQUIRE_EQUAL(PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair_derand(
                            public_key.data(), secret_key.data(), seed.data()),
                        0);

    std::vector<unsigned char> ciphertext(pq::MLKEM768_CIPHERTEXT_SIZE);
    std::vector<unsigned char> shared_secret(pq::MLKEM768_SHARED_SECRET_SIZE);
    BOOST_REQUIRE_EQUAL(PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc_derand(
                            ciphertext.data(), shared_secret.data(),
                            public_key.data(), coins.data()),
                        0);

    std::vector<unsigned char> decapsulated(pq::MLKEM768_SHARED_SECRET_SIZE);
    BOOST_REQUIRE_EQUAL(PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec(
                            decapsulated.data(), ciphertext.data(), secret_key.data()),
                        0);
    BOOST_CHECK(decapsulated == shared_secret);

    CSHA256 hasher;
    hasher.Write(public_key.data(), public_key.size());
    hasher.Write(secret_key.data(), secret_key.size());
    hasher.Write(ciphertext.data(), ciphertext.size());
    hasher.Write(shared_secret.data(), shared_secret.size());
    std::array<unsigned char, 32> digest{};
    hasher.Finalize(digest.data());

    const std::array<unsigned char, 32> expected = {
        0xa4, 0x1f, 0x34, 0x38, 0x24, 0xbe, 0xc7, 0x5e,
        0x10, 0x9e, 0x44, 0xff, 0xe4, 0x5d, 0xbf, 0xa4,
        0xed, 0xd0, 0x17, 0x1e, 0x9f, 0xb3, 0x18, 0x49,
        0xaa, 0x99, 0x5d, 0xc7, 0x01, 0x71, 0x11, 0x23};
    BOOST_CHECK(std::memcmp(digest.data(), expected.data(), expected.size()) == 0);
}

BOOST_AUTO_TEST_CASE(mlkem768_rejects_bad_sizes)
{
    std::vector<unsigned char> ciphertext;
    std::vector<unsigned char> shared_secret;
    const std::vector<unsigned char> short_key(pq::MLKEM768_PUBKEY_SIZE - 1, 0);
    BOOST_CHECK(!pq::MLKEM768Encapsulate(
        Span<const unsigned char>{short_key.data(), short_key.size()},
        ciphertext, shared_secret));

    const std::vector<unsigned char> short_ciphertext(pq::MLKEM768_CIPHERTEXT_SIZE - 1, 0);
    const std::vector<unsigned char> secret_key(pq::MLKEM768_SECRETKEY_SIZE, 0);
    BOOST_CHECK(!pq::MLKEM768Decapsulate(
        Span<const unsigned char>{short_ciphertext.data(), short_ciphertext.size()},
        Span<const unsigned char>{secret_key.data(), secret_key.size()},
        shared_secret));

    const std::vector<unsigned char> ciphertext_full(pq::MLKEM768_CIPHERTEXT_SIZE, 0);
    const std::vector<unsigned char> short_secret(pq::MLKEM768_SECRETKEY_SIZE - 1, 0);
    BOOST_CHECK(!pq::MLKEM768Decapsulate(
        Span<const unsigned char>{ciphertext_full.data(), ciphertext_full.size()},
        Span<const unsigned char>{short_secret.data(), short_secret.size()},
        shared_secret));
}

BOOST_AUTO_TEST_CASE(mlkem768_deterministic_keygen)
{
    std::vector<unsigned char> seed(pq::MLKEM768_SEED_SIZE);
    for (size_t i = 0; i < seed.size(); ++i) seed[i] = static_cast<unsigned char>(0x51 + i);
    const Span<const unsigned char> seed_span{seed.data(), seed.size()};

    std::vector<unsigned char> pk1, sk1, pk2, sk2;
    BOOST_REQUIRE(pq::MLKEM768KeyPairFromSeed(pk1, sk1, seed_span));
    BOOST_REQUIRE(pq::MLKEM768KeyPairFromSeed(pk2, sk2, seed_span));
    BOOST_CHECK_EQUAL(pk1.size(), pq::MLKEM768_PUBKEY_SIZE);
    BOOST_CHECK_EQUAL(sk1.size(), pq::MLKEM768_SECRETKEY_SIZE);
    BOOST_CHECK(pk1 == pk2);
    BOOST_CHECK(sk1 == sk2);

    std::vector<unsigned char> other_seed = seed;
    other_seed[0] ^= 0x01;
    std::vector<unsigned char> pk3, sk3;
    BOOST_REQUIRE(pq::MLKEM768KeyPairFromSeed(pk3, sk3,
        Span<const unsigned char>{other_seed.data(), other_seed.size()}));
    BOOST_CHECK(pk1 != pk3);
    BOOST_CHECK(sk1 != sk3);

    std::vector<unsigned char> short_seed(seed.begin(), seed.end() - 1);
    std::vector<unsigned char> pk4, sk4;
    BOOST_CHECK(!pq::MLKEM768KeyPairFromSeed(pk4, sk4,
        Span<const unsigned char>{short_seed.data(), short_seed.size()}));
    BOOST_CHECK(pk4.empty());
    BOOST_CHECK(sk4.empty());

    std::vector<unsigned char> short_seed32(seed.begin(), seed.begin() + 32);
    std::vector<unsigned char> pk5, sk5;
    BOOST_CHECK(!pq::MLKEM768KeyPairFromSeed(pk5, sk5,
        Span<const unsigned char>{short_seed32.data(), short_seed32.size()}));
    BOOST_CHECK(pk5.empty());
    BOOST_CHECK(sk5.empty());
}

BOOST_AUTO_TEST_CASE(mlkem768_implicit_rejection_z_does_not_change_public_key)
{
    std::array<unsigned char, pq::MLKEM768_SEED_SIZE> coins1{};
    std::array<unsigned char, pq::MLKEM768_SEED_SIZE> coins2{};
    for (size_t i = 0; i < coins1.size(); ++i) coins1[i] = static_cast<unsigned char>(0x20 + i);
    coins2 = coins1;
    coins2[32] ^= 0x01; // only the implicit-rejection secret z changes

    std::vector<unsigned char> pk1(pq::MLKEM768_PUBKEY_SIZE, 0);
    std::vector<unsigned char> sk1(pq::MLKEM768_SECRETKEY_SIZE, 0);
    std::vector<unsigned char> pk2(pq::MLKEM768_PUBKEY_SIZE, 0);
    std::vector<unsigned char> sk2(pq::MLKEM768_SECRETKEY_SIZE, 0);
    BOOST_REQUIRE_EQUAL(PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair_derand(
        pk1.data(), sk1.data(), coins1.data()), 0);
    BOOST_REQUIRE_EQUAL(PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair_derand(
        pk2.data(), sk2.data(), coins2.data()), 0);
    BOOST_CHECK(pk1 == pk2);
    BOOST_CHECK(sk1 != sk2);

    std::vector<unsigned char> ciphertext;
    std::vector<unsigned char> sender_secret;
    BOOST_REQUIRE(pq::MLKEM768Encapsulate(
        Span<const unsigned char>{pk1.data(), pk1.size()}, ciphertext, sender_secret));

    std::vector<unsigned char> recovered1;
    std::vector<unsigned char> recovered2;
    BOOST_REQUIRE(pq::MLKEM768Decapsulate(
        Span<const unsigned char>{ciphertext.data(), ciphertext.size()},
        Span<const unsigned char>{sk1.data(), sk1.size()}, recovered1));
    BOOST_REQUIRE(pq::MLKEM768Decapsulate(
        Span<const unsigned char>{ciphertext.data(), ciphertext.size()},
        Span<const unsigned char>{sk2.data(), sk2.size()}, recovered2));
    BOOST_CHECK(recovered1 == sender_secret);
    BOOST_CHECK(recovered2 == sender_secret);
}

BOOST_AUTO_TEST_SUITE_END()
