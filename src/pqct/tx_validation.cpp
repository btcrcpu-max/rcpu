// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#include <pqct/tx_validation.h>

#include <pq/mldsa65/mldsa65.h>
#include <pqct/address.h>
#include <pq/pqct_signature.h>
#include <pqct/stark.h>
#include <pqct/stark_serialize.h>

#include <span.h>

#include <utility>

namespace pqct {
namespace {

bool SameOutpoint(const PqctOutPoint& lhs, const PqctOutPoint& rhs)
{
    return lhs.txid == rhs.txid && lhs.vout == rhs.vout;
}

} // namespace

bool ValidatePqctTransaction(const PqctTransaction& tx,
                             const Hash256& chain_id,
                             const std::vector<PqctSpentOutput>& spent_outputs,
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

    if (!IsPqctTransactionValidShape(tx)) {
        return fail("invalid PQ CT transaction shape");
    }
    if (spent_outputs.size() != tx.inputs.size()) {
        return fail("spent output count does not match transaction inputs");
    }
    for (size_t i = 0; i < tx.inputs.size(); ++i) {
        if (!SameOutpoint(tx.inputs[i].outpoint, spent_outputs[i].outpoint)) {
            return fail("spent output outpoint does not match transaction input");
        }
        for (size_t j = 0; j < i; ++j) {
            if (SameOutpoint(tx.inputs[i].outpoint, tx.inputs[j].outpoint)) {
                return fail("duplicate PQ CT transaction input");
            }
        }
        PqctAddress spent_address;
        if (!ParsePqctScriptPubKey(spent_outputs[i].script_pubkey.data(),
                                   spent_outputs[i].script_pubkey.size(),
                                   spent_address)) {
            return fail("invalid PQ CT spent-output script");
        }
        if (tx.inputs[i].public_key.size() != pq::MLDSA65_PUBKEY_SIZE) {
            return fail("missing PQ CT input public key");
        }
        Hash256 input_spend_hash;
        if (!HashPqctSpendKey(
                Span<const unsigned char>{tx.inputs[i].public_key.data(),
                                          tx.inputs[i].public_key.size()},
                input_spend_hash) ||
            input_spend_hash != spent_address.spend_key_hash) {
            return fail("input public key does not match spent output script");
        }
    }
    for (const PqctTxOutput& output : tx.outputs) {
        if (output.transparent_amount.has_value()) {
            if (*output.transparent_amount == 0 ||
                *output.transparent_amount >= PQCT_MAX_AMOUNT) {
                return fail("invalid PQ CT transparent output amount");
            }
            if (output.commitment != CommitAmount(
                    Goldilocks::FromU64(*output.transparent_amount),
                    Goldilocks::FromU64(0))) {
                return fail("PQ CT transparent output commitment mismatch");
            }
            continue;
        }
        PqctAddress output_address;
        if (!ParsePqctScriptPubKey(output.script_pubkey.data(),
                                   output.script_pubkey.size(),
                                   output_address)) {
            return fail("invalid PQ CT output script");
        }
    }

    PqctStatement statement;
    statement.fee = tx.fee;
    statement.inputs.reserve(spent_outputs.size());
    for (const PqctSpentOutput& spent : spent_outputs) {
        statement.inputs.push_back(spent.commitment);
    }
    statement.outputs.reserve(tx.outputs.size());
    for (const PqctTxOutput& output : tx.outputs) {
        statement.outputs.push_back(output.commitment);
    }

    const PqctTxContext context = BuildPqctTxContext(tx, chain_id);
    if (!PqctContextMatchesStatement(context, statement)) {
        return fail("PQ CT context does not match the proof statement");
    }

    if (use_v5) {
        PqctStarkProofV5 proof;
        if (!DeserializePqctStarkProofV5(tx.proof.data(), tx.proof.size(), proof)) {
            return fail("malformed PQ CT v5 STARK proof");
        }
        if (!VerifyPqctStarkV5(statement, context, proof)) {
            return fail("invalid PQ CT v5 STARK proof");
        }
    } else {
        PqctStarkProof proof;
        if (!DeserializePqctStarkProof(tx.proof.data(), tx.proof.size(), proof)) {
            return fail("malformed PQ CT STARK proof");
        }
        if (!VerifyPqctStark(statement, context, proof)) {
            return fail("invalid PQ CT STARK proof");
        }
    }

    const Hash256 proof_hash = ComputePqctProofHash(tx.proof);
    for (size_t i = 0; i < tx.inputs.size(); ++i) {
        if (tx.inputs[i].signature.size() != pq::MLDSA65_SIGNATURE_SIZE) {
            return fail("missing or malformed PQ CT input signature");
        }
        if (!pq::VerifyPqctInputSignature(
                Span<const unsigned char>{tx.inputs[i].public_key.data(),
                                          tx.inputs[i].public_key.size()},
                Span<const unsigned char>{tx.inputs[i].signature.data(),
                                          tx.inputs[i].signature.size()},
                context, proof_hash, static_cast<uint32_t>(i))) {
            return fail("invalid PQ CT input signature");
        }
    }

    return true;
}

} // namespace pqct
