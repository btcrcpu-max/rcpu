// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#include <pq/pqct_signature.h>

#include <pq/mldsa65/mldsa65.h>

extern "C" {
#include <pq/mldsa65/api.h>
}

namespace pq {

bool SignPqctInputSignature(Span<const unsigned char> secret_key,
                            const pqct::PqctTxContext& context,
                            const pqct::Hash256& proof_hash,
                            uint32_t input_index,
                            std::vector<unsigned char>& signature)
{
    if (secret_key.size() != PQCLEAN_MLDSA65_CLEAN_CRYPTO_SECRETKEYBYTES) {
        return false;
    }

    const pqct::Hash256 context_digest = pqct::ComputePqctContextDigest(context);
    const pqct::Hash256 message = pqct::ComputePqctSignatureHash(
        context_digest, proof_hash, input_index);

    signature.assign(MLDSA65_SIGNATURE_SIZE, 0);
    size_t signature_len = 0;
    const auto* ml_dsa_context = reinterpret_cast<const uint8_t*>(pqct::PQCT_MLDSA_CONTEXT);
    const size_t ml_dsa_context_len = sizeof(pqct::PQCT_MLDSA_CONTEXT) - 1;
    if (PQCLEAN_MLDSA65_CLEAN_crypto_sign_signature_ctx(
            signature.data(), &signature_len,
            message.data(), message.size(),
            ml_dsa_context, ml_dsa_context_len,
            secret_key.data()) != 0) {
        return false;
    }
    return signature_len == signature.size();
}

bool VerifyPqctInputSignature(Span<const unsigned char> public_key,
                              Span<const unsigned char> signature,
                              const pqct::PqctTxContext& context,
                              const pqct::Hash256& proof_hash,
                              uint32_t input_index)
{
    if (public_key.size() != MLDSA65_PUBKEY_SIZE ||
        signature.size() != MLDSA65_SIGNATURE_SIZE) {
        return false;
    }

    const pqct::Hash256 context_digest = pqct::ComputePqctContextDigest(context);
    const pqct::Hash256 message = pqct::ComputePqctSignatureHash(
        context_digest, proof_hash, input_index);
    const Span<const unsigned char> message_span{message.data(), message.size()};
    const auto* ml_dsa_context = reinterpret_cast<const unsigned char*>(pqct::PQCT_MLDSA_CONTEXT);
    const Span<const unsigned char> context_span{ml_dsa_context,
                                                 sizeof(pqct::PQCT_MLDSA_CONTEXT) - 1};
    return VerifyMLDSA65(public_key, signature, message_span, context_span);
}

} // namespace pq
