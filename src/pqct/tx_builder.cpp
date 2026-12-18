// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#include <pqct/tx_builder.h>

#include <pq/mldsa65/mldsa65.h>
#include <pq/pqct_signature.h>
#include <pqct/note.h>
#include <pqct/stark.h>
#include <pqct/stark_serialize.h>

extern "C" {
#include <pq/mldsa65/api.h>
}

#include <limits>
#include <set>
#include <utility>
#include <vector>

namespace pqct {
namespace {

bool HasDuplicateNonce(const std::vector<std::vector<unsigned char>>& nonces)
{
    std::set<std::vector<unsigned char>> seen;
    for (const auto& nonce : nonces) {
        if (!seen.insert(nonce).second) {
            return true;
        }
    }
    return false;
}

} // namespace

bool BuildPqctTransaction(const std::vector<PqctSpendInput>& inputs,
                          const std::vector<PqctRecipient>& recipients,
                          uint64_t fee,
                          const Hash256& chain_id,
                          uint32_t lock_time,
                          const Hash256& proof_seed,
                          PqctTransaction& tx,
                          std::string* error,
                          bool use_v5)
{
    if (error != nullptr) {
        error->clear();
    }
    auto fail = [&](const char* message) {
        if (error != nullptr) {
            *error = message;
        }
        return false;
    };

    if (inputs.empty() || recipients.empty()) {
        return fail("PQ CT transaction needs inputs and outputs");
    }
    if (inputs.size() > PQCT_MAX_INPUTS || recipients.size() > PQCT_MAX_OUTPUTS) {
        return fail("PQ CT transaction exceeds input/output limits");
    }
    if (fee >= PQCT_MAX_FEE) {
        return fail("PQ CT fee is out of range");
    }

    uint64_t input_sum = 0;
    for (const PqctSpendInput& input : inputs) {
        if (input.amount.Value() >= PQCT_MAX_AMOUNT) {
            return fail("PQ CT input amount is out of range");
        }
        if (CommitAmount(input.amount, input.blinding) != input.coin.commitment) {
            return fail("PQ CT input coin commitment does not match amount/blinding");
        }
        if (input.public_key.size() != pq::MLDSA65_PUBKEY_SIZE ||
            input.secret_key.size() != PQCLEAN_MLDSA65_CLEAN_CRYPTO_SECRETKEYBYTES) {
            return fail("PQ CT input has invalid ML-DSA key sizes");
        }
        PqctAddress coin_address;
        if (!ParsePqctScriptPubKey(input.coin.script_pubkey.data(),
                                   input.coin.script_pubkey.size(), coin_address)) {
            return fail("PQ CT input coin has an invalid script");
        }
        Hash256 spend_hash;
        if (!HashPqctSpendKey(
                Span<const unsigned char>{input.public_key.data(),
                                          input.public_key.size()},
                spend_hash) ||
            spend_hash != coin_address.spend_key_hash) {
            return fail("PQ CT input public key does not match coin script");
        }
        if (input_sum > std::numeric_limits<uint64_t>::max() - input.amount.Value()) {
            return fail("PQ CT input amount sum overflows");
        }
        input_sum += input.amount.Value();
    }

    uint64_t output_sum = 0;
    std::vector<std::vector<unsigned char>> nonces;
    nonces.reserve(recipients.size());
    for (const PqctRecipient& recipient : recipients) {
        if (recipient.amount.Value() >= PQCT_MAX_AMOUNT) {
            return fail("PQ CT output amount is out of range");
        }
        if (recipient.transparent) {
            if (!use_v5) {
                return fail("transparent PQ CT output requires v5");
            }
            if (recipient.amount.Value() == 0) {
                return fail("transparent PQ CT output amount must be positive");
            }
            if (recipient.transparent_script.empty() ||
                recipient.transparent_script.size() > PQCT_MAX_TX_SCRIPT_BYTES) {
                return fail("transparent PQ CT output script is invalid");
            }
            if (recipient.blinding.Value() != 0 || !recipient.nonce.empty()) {
                return fail("transparent PQ CT output must use zero blinding and no note nonce");
            }
        } else {
            if (!IsValidPqctAddress(recipient.address)) {
                return fail("PQ CT recipient address is invalid");
            }
            if (recipient.nonce.size() != PQCT_NOTE_NONCE_SIZE) {
                return fail("PQ CT output note nonce has the wrong size");
            }
            nonces.push_back(recipient.nonce);
        }
        if (output_sum > std::numeric_limits<uint64_t>::max() - recipient.amount.Value()) {
            return fail("PQ CT output amount sum overflows");
        }
        output_sum += recipient.amount.Value();
    }
    if (HasDuplicateNonce(nonces)) {
        return fail("PQ CT output notes reuse a nonce");
    }
    if (input_sum < output_sum || input_sum - output_sum != fee) {
        return fail("PQ CT transaction does not balance");
    }

    PqctTransaction candidate;
    candidate.version = use_v5 ? PQCT_V5_TX_VERSION : PQCT_TX_VERSION;
    candidate.lock_time = lock_time;
    candidate.fee = fee;

    PqctStatement statement;
    statement.fee = fee;
    PqctWitness witness;

    for (const PqctSpendInput& input : inputs) {
        PqctTxInput tx_input;
        tx_input.outpoint = input.outpoint;
        tx_input.sequence = input.sequence;
        tx_input.public_key = input.public_key;
        candidate.inputs.push_back(std::move(tx_input));
        statement.inputs.push_back(input.coin.commitment);
        witness.input_amounts.push_back(input.amount);
        witness.input_blindings.push_back(input.blinding);
    }

    for (const PqctRecipient& recipient : recipients) {
        PqctTxOutput tx_output;
        if (recipient.transparent) {
            tx_output.commitment = CommitAmount(recipient.amount, Goldilocks::FromU64(0));
            tx_output.script_pubkey = recipient.transparent_script;
            tx_output.transparent_amount = recipient.amount.Value();
        } else {
            tx_output.commitment = CommitAmount(recipient.amount, recipient.blinding);
            tx_output.script_pubkey = SerializePqctScriptPubKey(recipient.address);
            PqctNote note;
            note.amount = recipient.amount;
            note.blinding = recipient.blinding;
            if (!EncryptPqctNote(
                    Span<const unsigned char>{recipient.address.note_public_key.data(),
                                              recipient.address.note_public_key.size()},
                    tx_output.commitment, note,
                    Span<const unsigned char>{recipient.nonce.data(), recipient.nonce.size()},
                    tx_output.note)) {
                return fail("PQ CT output note encryption failed");
            }
        }
        candidate.outputs.push_back(std::move(tx_output));
        statement.outputs.push_back(candidate.outputs.back().commitment);
        witness.output_amounts.push_back(recipient.amount);
        witness.output_blindings.push_back(recipient.transparent
                                               ? Goldilocks::FromU64(0)
                                               : recipient.blinding);
    }

    const PqctTxContext context = BuildPqctTxContext(candidate, chain_id);
    if (use_v5) {
        PqctStarkProofV5 proof;
        if (!ProvePqctStarkV5(statement, witness, context, proof_seed, proof)) {
            return fail("PQ CT v5 STARK proof generation failed");
        }
        candidate.proof = SerializePqctStarkProofV5(proof);
    } else {
        PqctStarkProof proof;
        if (!ProvePqctStark(statement, witness, context, proof_seed, proof)) {
            return fail("PQ CT STARK proof generation failed");
        }
        candidate.proof = SerializePqctStarkProof(proof);
    }
    if (candidate.proof.empty()) {
        return fail("PQ CT STARK proof serialization failed");
    }

    const Hash256 proof_hash = ComputePqctProofHash(candidate.proof);
    for (size_t i = 0; i < inputs.size(); ++i) {
        if (!pq::SignPqctInputSignature(
                Span<const unsigned char>{inputs[i].secret_key.data(),
                                          inputs[i].secret_key.size()},
                context, proof_hash, static_cast<uint32_t>(i),
                candidate.inputs[i].signature)) {
            return fail("PQ CT input signing failed");
        }
    }

    if (!IsPqctTransactionValidShape(candidate)) {
        return fail("built PQ CT transaction has an invalid shape");
    }
    tx = std::move(candidate);
    return true;
}

} // namespace pqct
