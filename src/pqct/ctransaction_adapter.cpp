// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#include <pqct/ctransaction_adapter.h>

#include <algorithm>
#include <limits>
#include <utility>

namespace pqct {
namespace {

bool SetError(std::string* error, const char* message)
{
    if (error != nullptr) {
        *error = message;
    }
    return false;
}

bool ReadCommitment(const CConfidentialValue& value,
                    Commitment& commitment,
                    std::string* error)
{
    unsigned char bytes[PQCT_COMMITMENT_BYTES] = {};
    if (!value.IsPqctCommitment() || !value.GetPqctCommitment(bytes)) {
        return SetError(error, "PQ CT value is not a commitment");
    }
    if (!Commitment::Deserialize(bytes, sizeof(bytes), commitment)) {
        return SetError(error, "PQ CT commitment is not canonical");
    }
    return true;
}

bool CopyInput(const CTxIn& input, PqctTxInput& out, std::string* error)
{
    if (!input.scriptSig.empty() || !input.nValue.IsNull()) {
        return SetError(error, "PQ CT v4 input has legacy scriptSig or nValue");
    }
    std::copy(input.prevout.hash.ToUint256().begin(),
              input.prevout.hash.ToUint256().end(),
              out.outpoint.txid.begin());
    out.outpoint.vout = input.prevout.n;
    out.sequence = input.nSequence;
    if (input.scriptWitness.stack.empty()) {
        return true;
    }
    if (input.scriptWitness.stack.size() != 2 &&
        input.scriptWitness.stack.size() != 3) {
        return SetError(error, "PQ CT input witness must contain signature and public key");
    }
    out.signature.assign(input.scriptWitness.stack[0].begin(),
                         input.scriptWitness.stack[0].end());
    out.public_key.assign(input.scriptWitness.stack[1].begin(),
                          input.scriptWitness.stack[1].end());
    return true;
}

bool CopyOutput(const CTxOut& output, PqctTxOutput& out, std::string* error)
{
    if (!ReadCommitment(output.nValue, out.commitment, error)) {
        return false;
    }
    if (!output.nNonce.IsNull()) {
        return SetError(error, "PQ CT v4 output must not carry a legacy CT nonce");
    }
    out.script_pubkey.assign(output.scriptPubKey.begin(), output.scriptPubKey.end());
    out.note = output.vchRangeproof;
    return true;
}

} // namespace

bool ConvertPqctTransaction(const CTransaction& tx,
                            PqctTransaction& inner,
                            std::string* error)
{
    if (error != nullptr) {
        error->clear();
    }
    if (!IsPqctVersion(tx.nVersion)) {
        return SetError(error, "transaction is not a PQ CT transaction");
    }
    if (tx.nPqctFee < 0 ||
        static_cast<uint64_t>(tx.nPqctFee) >= PQCT_MAX_FEE) {
        return SetError(error, "PQ CT fee is out of range");
    }

    PqctTransaction result;
    result.version = tx.nVersion == PQCT_V5_VERSION ? PQCT_V5_TX_VERSION : PQCT_TX_VERSION;
    result.lock_time = tx.nLockTime;
    result.fee = static_cast<uint64_t>(tx.nPqctFee);
    if (tx.nVersion == PQCT_V5_VERSION) {
        if (!tx.vchPqctProof.empty() || tx.vin.empty() ||
            tx.vin[0].scriptWitness.stack.size() != 3) {
            return SetError(error, "PQ CT v5 transaction must carry its proof in the first input witness");
        }
        result.proof.assign(tx.vin[0].scriptWitness.stack[2].begin(),
                            tx.vin[0].scriptWitness.stack[2].end());
        for (size_t i = 1; i < tx.vin.size(); ++i) {
            if (tx.vin[i].scriptWitness.stack.size() != 2) {
                return SetError(error, "PQ CT v5 non-first input witness must contain only signature and public key");
            }
        }
    } else {
        result.proof = tx.vchPqctProof;
        for (const CTxIn& input : tx.vin) {
            if (input.scriptWitness.stack.size() == 3) {
                return SetError(error, "PQ CT v4 input witness cannot carry a third proof item");
            }
        }
    }
    result.inputs.reserve(tx.vin.size());
    result.outputs.reserve(tx.vout.size());
    for (const CTxIn& input : tx.vin) {
        PqctTxInput converted;
        if (!CopyInput(input, converted, error)) {
            return false;
        }
        result.inputs.push_back(std::move(converted));
    }
    for (const CTxOut& output : tx.vout) {
        PqctTxOutput converted;
        if (tx.nVersion == PQCT_V5_VERSION && output.nValue.IsExplicit()) {
            if (output.nValue.GetAmount() <= 0 ||
                static_cast<uint64_t>(output.nValue.GetAmount()) >= PQCT_MAX_AMOUNT) {
                return SetError(error, "PQ CT v5 transparent output amount is out of range");
            }
            if (!output.nNonce.IsNull() || !output.vchRangeproof.empty()) {
                return SetError(error, "PQ CT v5 transparent output carries a nonce or note");
            }
            if (output.scriptPubKey.empty()) {
                return SetError(error, "PQ CT v5 transparent output has an empty script");
            }
            const uint64_t amount = static_cast<uint64_t>(output.nValue.GetAmount());
            converted.commitment = CommitAmount(Goldilocks::FromU64(amount),
                                                Goldilocks::FromU64(0));
            converted.script_pubkey.assign(output.scriptPubKey.begin(),
                                           output.scriptPubKey.end());
            converted.transparent_amount = amount;
        } else if (!CopyOutput(output, converted, error)) {
            return false;
        }
        result.outputs.push_back(std::move(converted));
    }
    if (!IsPqctTransactionValidShape(result)) {
        return SetError(error, "PQ CT v4 transaction has an invalid shape");
    }
    inner = std::move(result);
    return true;
}

bool ConvertPqctTransaction(const PqctTransaction& inner,
                            CMutableTransaction& tx,
                            std::string* error)
{
    if (error != nullptr) {
        error->clear();
    }
    if (!IsPqctTransactionValidShape(inner)) {
        return SetError(error, "invalid PQ CT transaction shape");
    }
    if (inner.fee > static_cast<uint64_t>(std::numeric_limits<CAmount>::max())) {
        return SetError(error, "PQ CT fee exceeds CAmount");
    }

    const bool v5 = inner.version == PQCT_V5_TX_VERSION;
    CMutableTransaction result;
    result.nVersion = v5 ? PQCT_V5_VERSION : PQCT_VERSION;
    result.nLockTime = inner.lock_time;
    result.vchPqctProof = v5 ? std::vector<unsigned char>{} : inner.proof;
    result.nPqctFee = static_cast<CAmount>(inner.fee);
    result.vin.reserve(inner.inputs.size());
    result.vout.reserve(inner.outputs.size());

    for (const PqctTxInput& input : inner.inputs) {
        CTxIn converted;
        const uint256 txid_uint{Span<const unsigned char>{
            input.outpoint.txid.data(), input.outpoint.txid.size()}};
        converted.prevout = COutPoint(Txid::FromUint256(txid_uint),
                                      input.outpoint.vout);
        converted.nSequence = input.sequence;
        converted.nValue.SetNull();
        if (!input.signature.empty() || !input.public_key.empty()) {
            converted.scriptWitness.stack.emplace_back(
                input.signature.begin(), input.signature.end());
            converted.scriptWitness.stack.emplace_back(
                input.public_key.begin(), input.public_key.end());
        }
        result.vin.push_back(std::move(converted));
    }
    if (v5) {
        if (result.vin.empty() || result.vin[0].scriptWitness.stack.size() != 2) {
            return SetError(error, "PQ CT v5 first input must contain signature and public key before the proof");
        }
        result.vin[0].scriptWitness.stack.emplace_back(
            inner.proof.begin(), inner.proof.end());
    }

    for (const PqctTxOutput& output : inner.outputs) {
        CTxOut converted;
        if (v5 && output.transparent_amount.has_value()) {
            converted.nValue.SetToAmount(static_cast<CAmount>(*output.transparent_amount));
            converted.nNonce.SetNull();
            converted.vchRangeproof.clear();
        } else {
            const auto commitment_bytes = output.commitment.Serialize();
            if (!converted.nValue.SetToPqctCommitment(
                    commitment_bytes.data(), commitment_bytes.size())) {
                return SetError(error, "cannot encode PQ CT commitment");
            }
            converted.nNonce.SetNull();
            converted.vchRangeproof = output.note;
        }
        converted.scriptPubKey = CScript(output.script_pubkey.begin(),
                                         output.script_pubkey.end());
        result.vout.push_back(std::move(converted));
    }

    tx = std::move(result);
    return true;
}

bool ValidatePqctCTransaction(const CTransaction& tx,
                              const Hash256& chain_id,
                              const std::vector<PqctSpentOutput>& spent_outputs,
                              std::string* error,
                              bool use_v5)
{
    PqctTransaction inner;
    if (!ConvertPqctTransaction(tx, inner, error)) {
        return false;
    }
    return ValidatePqctTransaction(inner, chain_id, spent_outputs, error, use_v5);
}

bool ValidatePqctCTransaction(const CTransaction& tx,
                              const Hash256& chain_id,
                              const std::vector<CTxOut>& spent_outputs,
                              std::string* error,
                              bool use_v5)
{
    if (error != nullptr) {
        error->clear();
    }
    PqctTransaction inner;
    if (!ConvertPqctTransaction(tx, inner, error)) {
        return false;
    }
    if (spent_outputs.size() != inner.inputs.size()) {
        return SetError(error, "spent output count does not match transaction inputs");
    }
    std::vector<PqctSpentOutput> spent;
    spent.reserve(spent_outputs.size());
    for (size_t i = 0; i < spent_outputs.size(); ++i) {
        PqctSpentOutput converted;
        converted.outpoint = inner.inputs[i].outpoint;
        if (spent_outputs[i].nValue.IsExplicit()) {
            // Public deposit output: a v1-v3 transaction may create an explicit
            // output to a v4 PQ CT script. The v4 proof consumes it as a public
            // input with zero blinding; value is bound to the explicit amount.
            if (!spent_outputs[i].vchRangeproof.empty()) {
                return SetError(error, "public PQ CT deposit carries a note");
            }
            const CAmount amount = spent_outputs[i].nValue.GetAmount();
            if (amount <= 0 ||
                static_cast<uint64_t>(amount) >= PQCT_MAX_AMOUNT) {
                return SetError(error, "public PQ CT deposit amount is out of range");
            }
            converted.commitment = CommitAmount(
                Goldilocks::FromU64(static_cast<uint64_t>(amount)),
                Goldilocks::FromU64(0));
        } else if (!ReadCommitment(spent_outputs[i].nValue, converted.commitment, error)) {
            return false;
        }
        if (!spent_outputs[i].nNonce.IsNull()) {
            return SetError(error, "spent PQ CT output carries a legacy CT nonce");
        }
        converted.script_pubkey.assign(spent_outputs[i].scriptPubKey.begin(),
                                       spent_outputs[i].scriptPubKey.end());
        spent.push_back(std::move(converted));
    }
    return ValidatePqctTransaction(inner, chain_id, spent, error, use_v5);
}

bool ValidateAndApplyPqctCTransaction(const CTransaction& tx,
                                      const Hash256& chain_id,
                                      PqctUtxoSet& utxo,
                                      std::string* error,
                                      bool use_v5)
{
    PqctTransaction inner;
    if (!ConvertPqctTransaction(tx, inner, error)) {
        return false;
    }
    return utxo.ValidateAndApply(inner, chain_id, error, use_v5);
}

} // namespace pqct
