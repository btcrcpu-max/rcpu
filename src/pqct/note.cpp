// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#include <pqct/note.h>

#include <crypto/chacha20poly1305.h>
#include <crypto/common.h>
#include <crypto/sha256.h>
#include <pq/mlkem768/mlkem768.h>
#include <support/cleanse.h>

#include <array>
#include <cstring>
#include <vector>

namespace pqct {
namespace {

static constexpr unsigned char KEY_DOMAIN[] = "RCPU-PQCT-NOTE-KEY-v1";
static constexpr unsigned char AAD_DOMAIN[] = "RCPU-PQCT-NOTE-AAD-v1";

static_assert(PQCT_NOTE_CIPHERTEXT_SIZE == 1133);

std::array<unsigned char, 32> DeriveNoteKey(const std::vector<unsigned char>& shared_secret,
                                             const Commitment& commitment,
                                             const unsigned char* kem_ciphertext)
{
    CSHA256 hasher;
    hasher.Write(KEY_DOMAIN, sizeof(KEY_DOMAIN) - 1);
    hasher.Write(shared_secret.data(), shared_secret.size());
    const auto commitment_bytes = commitment.Serialize();
    hasher.Write(commitment_bytes.data(), commitment_bytes.size());
    hasher.Write(kem_ciphertext, PQCT_NOTE_KEM_CIPHERTEXT_SIZE);
    std::array<unsigned char, 32> key{};
    hasher.Finalize(key.data());
    return key;
}

std::vector<unsigned char> BuildNoteAad(const Commitment& commitment)
{
    std::vector<unsigned char> aad;
    aad.reserve(sizeof(AAD_DOMAIN) - 1 + 1 + PQCT_COMMITMENT_BYTES);
    aad.insert(aad.end(), AAD_DOMAIN, AAD_DOMAIN + sizeof(AAD_DOMAIN) - 1);
    aad.push_back(PQCT_NOTE_VERSION);
    const auto commitment_bytes = commitment.Serialize();
    aad.insert(aad.end(), commitment_bytes.begin(), commitment_bytes.end());
    return aad;
}

AEADChaCha20Poly1305::Nonce96 MakeNonce(const unsigned char* nonce)
{
    return AEADChaCha20Poly1305::Nonce96{ReadLE32(nonce), ReadLE64(nonce + 4)};
}

void Wipe(std::vector<unsigned char>& data)
{
    if (!data.empty()) {
        memory_cleanse(data.data(), data.size());
    }
}

} // namespace

bool EncryptPqctNote(Span<const unsigned char> recipient_public_key,
                     const Commitment& commitment,
                     const PqctNote& note,
                     Span<const unsigned char> nonce,
                     std::vector<unsigned char>& ciphertext)
{
    ciphertext.clear();
    if (recipient_public_key.size() != pq::MLKEM768_PUBKEY_SIZE ||
        nonce.size() != PQCT_NOTE_NONCE_SIZE) {
        return false;
    }
    if (note.amount.Value() >= PQCT_MAX_AMOUNT) {
        return false;
    }
    if (CommitAmount(note.amount, note.blinding) != commitment) {
        return false;
    }

    std::vector<unsigned char> kem_ciphertext;
    std::vector<unsigned char> shared_secret;
    if (!pq::MLKEM768Encapsulate(recipient_public_key, kem_ciphertext, shared_secret)) {
        Wipe(shared_secret);
        return false;
    }

    std::array<unsigned char, 32> key =
        DeriveNoteKey(shared_secret, commitment, kem_ciphertext.data());
    const std::vector<unsigned char> aad = BuildNoteAad(commitment);

    std::array<std::byte, PQCT_NOTE_PAYLOAD_SIZE> plain{};
    const auto amount_bytes = note.amount.ToLittleEndian();
    const auto blinding_bytes = note.blinding.ToLittleEndian();
    std::memcpy(plain.data(), amount_bytes.data(), amount_bytes.size());
    std::memcpy(plain.data() + amount_bytes.size(), blinding_bytes.data(), blinding_bytes.size());

    std::array<std::byte, PQCT_NOTE_PAYLOAD_SIZE + PQCT_NOTE_AEAD_TAG_SIZE> encrypted{};
    AEADChaCha20Poly1305 aead{
        Span<const std::byte>{reinterpret_cast<const std::byte*>(key.data()), key.size()}};
    aead.Encrypt(
        Span<const std::byte>{plain.data(), plain.size()},
        Span<const std::byte>{reinterpret_cast<const std::byte*>(aad.data()), aad.size()},
        MakeNonce(nonce.data()),
        Span<std::byte>{encrypted.data(), encrypted.size()});

    ciphertext.assign(PQCT_NOTE_CIPHERTEXT_SIZE, 0);
    ciphertext[0] = PQCT_NOTE_VERSION;
    std::memcpy(ciphertext.data() + 1, kem_ciphertext.data(), kem_ciphertext.size());
    std::memcpy(ciphertext.data() + 1 + PQCT_NOTE_KEM_CIPHERTEXT_SIZE,
                nonce.data(), nonce.size());
    std::memcpy(ciphertext.data() + 1 + PQCT_NOTE_KEM_CIPHERTEXT_SIZE + PQCT_NOTE_NONCE_SIZE,
                encrypted.data(), encrypted.size());

    Wipe(shared_secret);
    memory_cleanse(key.data(), key.size());
    memory_cleanse(plain.data(), plain.size());
    return true;
}

bool DecryptPqctNote(Span<const unsigned char> recipient_secret_key,
                     const Commitment& commitment,
                     Span<const unsigned char> ciphertext,
                     PqctNote& note)
{
    if (recipient_secret_key.size() != pq::MLKEM768_SECRETKEY_SIZE ||
        ciphertext.size() != PQCT_NOTE_CIPHERTEXT_SIZE) {
        return false;
    }
    if (ciphertext[0] != PQCT_NOTE_VERSION) {
        return false;
    }

    const unsigned char* kem_ciphertext = ciphertext.data() + 1;
    const unsigned char* nonce = ciphertext.data() + 1 + PQCT_NOTE_KEM_CIPHERTEXT_SIZE;
    const unsigned char* encrypted =
        ciphertext.data() + 1 + PQCT_NOTE_KEM_CIPHERTEXT_SIZE + PQCT_NOTE_NONCE_SIZE;

    std::vector<unsigned char> shared_secret;
    if (!pq::MLKEM768Decapsulate(
            Span<const unsigned char>{kem_ciphertext, PQCT_NOTE_KEM_CIPHERTEXT_SIZE},
            recipient_secret_key, shared_secret)) {
        Wipe(shared_secret);
        return false;
    }

    std::array<unsigned char, 32> key =
        DeriveNoteKey(shared_secret, commitment, kem_ciphertext);
    const std::vector<unsigned char> aad = BuildNoteAad(commitment);

    std::array<std::byte, PQCT_NOTE_PAYLOAD_SIZE> plain{};
    AEADChaCha20Poly1305 aead{
        Span<const std::byte>{reinterpret_cast<const std::byte*>(key.data()), key.size()}};
    if (!aead.Decrypt(
            Span<const std::byte>{reinterpret_cast<const std::byte*>(encrypted),
                                  PQCT_NOTE_PAYLOAD_SIZE + PQCT_NOTE_AEAD_TAG_SIZE},
            Span<const std::byte>{reinterpret_cast<const std::byte*>(aad.data()), aad.size()},
            MakeNonce(nonce),
            Span<std::byte>{plain.data(), plain.size()})) {
        Wipe(shared_secret);
        memory_cleanse(key.data(), key.size());
        memory_cleanse(plain.data(), plain.size());
        return false;
    }

    Goldilocks amount;
    Goldilocks blinding;
    bool ok = Goldilocks::FromLittleEndian(
                  reinterpret_cast<const unsigned char*>(plain.data()), 8, amount) &&
              Goldilocks::FromLittleEndian(
                  reinterpret_cast<const unsigned char*>(plain.data()) + 8, 8, blinding);
    if (!ok || amount.Value() >= PQCT_MAX_AMOUNT ||
        CommitAmount(amount, blinding) != commitment) {
        Wipe(shared_secret);
        memory_cleanse(key.data(), key.size());
        memory_cleanse(plain.data(), plain.size());
        return false;
    }

    note.amount = amount;
    note.blinding = blinding;
    Wipe(shared_secret);
    memory_cleanse(key.data(), key.size());
    memory_cleanse(plain.data(), plain.size());
    return true;
}

} // namespace pqct
