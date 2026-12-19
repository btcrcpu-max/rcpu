// Copyright (c) 2017-2021 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/tx_check.h>

#include <consensus/amount.h>
#include <pq/mldsa65/mldsa65.h>
#include <pqct/address.h>
#include <pqct/commitment.h>
#include <pqct/note.h>
#include <pqct/params.h>
#include <primitives/transaction.h>
#include <consensus/validation.h>
#include <tinyformat.h>
#include <util/string.h>

namespace {

bool CheckPqctTransactionShape(const CTransaction& tx, TxValidationState& state)
{
    if (tx.IsCoinBase()) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS,
            "bad-txns-pqct-coinbase", "PQ CT transaction cannot be a coinbase");
    }
    if (tx.vin.empty() || tx.vout.empty() ||
        tx.vin.size() > pqct::PQCT_MAX_INPUTS ||
        tx.vout.size() > pqct::PQCT_MAX_OUTPUTS) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS,
            "bad-txns-pqct-shape", "PQ CT transaction has invalid input/output counts");
    }
    if (tx.nPqctFee < 0 ||
        static_cast<uint64_t>(tx.nPqctFee) >= pqct::PQCT_MAX_FEE ||
        tx.nPqctFee > MAX_MONEY) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS,
            "bad-txns-pqct-fee", "PQ CT fee is out of range");
    }
    if (tx.vchPqctProof.empty() ||
        tx.vchPqctProof.size() > MAX_PQCT_PROOF_BYTES) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS,
            "bad-txns-pqct-proof", "PQ CT proof is missing or too large");
    }

    for (size_t i = 0; i < tx.vin.size(); ++i) {
        const CTxIn& input = tx.vin[i];
        if (!input.scriptSig.empty() || !input.nValue.IsNull()) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS,
                "bad-txns-pqct-input",
                strprintf("PQ CT input %d carries legacy script or value", static_cast<int>(i)));
        }
        if (input.scriptWitness.stack.size() != 2 ||
            input.scriptWitness.stack[0].size() != pq::MLDSA65_SIGNATURE_SIZE ||
            input.scriptWitness.stack[1].size() != pq::MLDSA65_PUBKEY_SIZE) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS,
                "bad-txns-pqct-witness",
                strprintf("PQ CT input %d has an invalid signature/public-key witness", static_cast<int>(i)));
        }
    }

    for (size_t i = 0; i < tx.vout.size(); ++i) {
        const CTxOut& output = tx.vout[i];
        unsigned char commitment[pqct::PQCT_COMMITMENT_BYTES] = {};
        pqct::Commitment parsed_commitment;
        if (!output.nValue.IsPqctCommitment() ||
            !output.nValue.GetPqctCommitment(commitment) ||
            !pqct::Commitment::Deserialize(commitment, sizeof(commitment), parsed_commitment)) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS,
                "bad-txns-pqct-commitment",
                strprintf("PQ CT output %d has an invalid commitment", static_cast<int>(i)));
        }
        if (!output.nNonce.IsNull()) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS,
                "bad-txns-pqct-nonce", "PQ CT output carries a legacy CT nonce");
        }
        if (output.vchRangeproof.size() != pqct::PQCT_NOTE_CIPHERTEXT_SIZE ||
            output.vchRangeproof[0] != pqct::PQCT_NOTE_VERSION) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS,
                "bad-txns-pqct-note", "PQ CT output has an invalid note ciphertext");
        }
        pqct::PqctAddress address;
        if (!pqct::ParsePqctScriptPubKey(output.scriptPubKey.data(),
                                         output.scriptPubKey.size(), address)) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS,
                "bad-txns-pqct-script", "PQ CT output has an invalid v2 script");
        }
    }
    return true;
}

bool CheckPqctV5TransactionShape(const CTransaction& tx, TxValidationState& state)
{
    if (tx.IsCoinBase()) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS,
            "bad-txns-pqct-coinbase", "PQ CT transaction cannot be a coinbase");
    }
    if (tx.vin.empty() || tx.vout.empty() ||
        tx.vin.size() > pqct::PQCT_MAX_INPUTS ||
        tx.vout.size() > pqct::PQCT_MAX_OUTPUTS) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS,
            "bad-txns-pqct-shape", "PQ CT transaction has invalid input/output counts");
    }
    if (tx.nPqctFee < 0 ||
        static_cast<uint64_t>(tx.nPqctFee) >= pqct::PQCT_MAX_FEE ||
        tx.nPqctFee > MAX_MONEY) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS,
            "bad-txns-pqct-fee", "PQ CT fee is out of range");
    }
    if (!tx.vchPqctProof.empty()) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS,
            "bad-txns-pqct-proof", "PQ CT v5 transaction carries a base proof");
    }
    if (tx.vin[0].scriptWitness.stack.size() != 3 ||
        tx.vin[0].scriptWitness.stack[2].empty() ||
        tx.vin[0].scriptWitness.stack[2].size() > MAX_PQCT_PROOF_BYTES) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS,
            "bad-txns-pqct-proof", "PQ CT v5 proof is missing or too large in the first input witness");
    }
    for (size_t i = 0; i < tx.vin.size(); ++i) {
        const CTxIn& input = tx.vin[i];
        if (!input.scriptSig.empty() || !input.nValue.IsNull()) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS,
                "bad-txns-pqct-input",
                strprintf("PQ CT input %d carries legacy script or value", static_cast<int>(i)));
        }
        const size_t expected = i == 0 ? 3 : 2;
        if (input.scriptWitness.stack.size() != expected ||
            input.scriptWitness.stack[0].size() != pq::MLDSA65_SIGNATURE_SIZE ||
            input.scriptWitness.stack[1].size() != pq::MLDSA65_PUBKEY_SIZE) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS,
                "bad-txns-pqct-witness",
                strprintf("PQ CT input %d has an invalid signature/public-key witness", static_cast<int>(i)));
        }
    }
    for (size_t i = 0; i < tx.vout.size(); ++i) {
        const CTxOut& output = tx.vout[i];
        if (output.nValue.IsExplicit()) {
            const CAmount amount = output.nValue.GetAmount();
            if (amount <= 0 ||
                static_cast<uint64_t>(amount) >= pqct::PQCT_MAX_AMOUNT ||
                !output.nNonce.IsNull() || !output.vchRangeproof.empty() ||
                output.scriptPubKey.empty()) {
                return state.Invalid(TxValidationResult::TX_CONSENSUS,
                    "bad-txns-pqct-transparent-output",
                    strprintf("PQ CT output %d has an invalid transparent output", static_cast<int>(i)));
            }
            continue;
        }
        unsigned char commitment[pqct::PQCT_COMMITMENT_BYTES] = {};
        pqct::Commitment parsed_commitment;
        if (!output.nValue.IsPqctCommitment() ||
            !output.nValue.GetPqctCommitment(commitment) ||
            !pqct::Commitment::Deserialize(commitment, sizeof(commitment), parsed_commitment)) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS,
                "bad-txns-pqct-commitment",
                strprintf("PQ CT output %d has an invalid commitment", static_cast<int>(i)));
        }
        if (!output.nNonce.IsNull()) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS,
                "bad-txns-pqct-nonce", "PQ CT output carries a legacy CT nonce");
        }
        if (output.vchRangeproof.size() != pqct::PQCT_NOTE_CIPHERTEXT_SIZE ||
            output.vchRangeproof[0] != pqct::PQCT_NOTE_VERSION) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS,
                "bad-txns-pqct-note", "PQ CT output has an invalid note ciphertext");
        }
        pqct::PqctAddress address;
        if (!pqct::ParsePqctScriptPubKey(output.scriptPubKey.data(),
                                         output.scriptPubKey.size(), address)) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS,
                "bad-txns-pqct-script", "PQ CT output has an invalid v2 script");
        }
    }
    return true;
}

} // namespace

bool CheckTransaction(const CTransaction& tx, TxValidationState& state)
{
    // Basic checks that don't depend on any context

    // RCPU: consensus version whitelist. Versions 1-2 are legacy plaintext,
    // version 3 is legacy CT, version 4 is PQ CT, and version 5 is PQ CT v5
    // with proof-in-witness. Version 4/5 have their own shape checks below and
    // input/UTXO checks in CheckTxInputs; do not let them fall through to
    // legacy or v3 accounting.
    if (tx.nVersion < 1 || tx.nVersion > PQCT_V5_VERSION) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-txns-version",
            strprintf("transaction version %d not allowed", tx.nVersion));
    }

    // RCPU: defense in depth. A legacy (non-CT and non-PQCT) transaction must
    // never carry confidential outputs: commitment outputs would be invisible
    // to the legacy GetValueOut()/GetAmount() accounting.
    if (tx.nVersion != CT_VERSION && !IsPqctVersion(tx.nVersion)) {
        for (const auto& txout : tx.vout) {
            if (txout.nValue.IsCommitment() || !txout.vchRangeproof.empty()) {
                return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-txns-nonct-commitment",
                    "non-CT transaction carries a confidential output");
            }
        }
    }

    if (tx.nVersion == PQCT_VERSION && !CheckPqctTransactionShape(tx, state)) {
        return false;
    }
    if (tx.nVersion == PQCT_V5_VERSION && !CheckPqctV5TransactionShape(tx, state)) {
        return false;
    }
    if (!IsPqctVersion(tx.nVersion)) {
        for (const auto& txout : tx.vout) {
            if (txout.nValue.IsPqctCommitment()) {
                return state.Invalid(TxValidationResult::TX_CONSENSUS,
                    "bad-txns-pqct-value", "non-PQCT transaction carries a PQCT commitment");
            }
        }
    }

    // RCPU hardening (M-2): a confidential transaction must not carry a
    // non-null CTxIn::nValue. The field is part of the CT wire format, but no
    // consensus rule reads it (only the input weight counts it) and no
    // signature hash covers it: legacy SerializeInput, BIP143 and BIP341 all
    // omit it. It is therefore third-party malleable -- rewriting it keeps
    // every signature valid while changing the txid -- so requiring null
    // closes the last unsigned non-witness field of a CT transaction.
    // A full-chain scan of mainnet (blocks 0..20364 at the time of writing)
    // found no transaction with a non-null value, so this is a tightening
    // rule: soft-fork compatible, no historical block becomes invalid.
    if (tx.nVersion == CT_VERSION || IsPqctVersion(tx.nVersion)) {
        for (size_t i = 0; i < tx.vin.size(); ++i) {
            if (!tx.vin[i].nValue.IsNull()) {
                return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-txns-ct-input-value",
                    strprintf("confidential transaction input %d carries a non-null nValue", static_cast<int>(i)));
            }
        }
    }

    if (tx.vin.empty())
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-txns-vin-empty");
    if (tx.vout.empty())
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-txns-vout-empty");
    // Size limits (this doesn't take the witness into account, as that hasn't been checked for malleability)
    if (::GetSerializeSize(TX_NO_WITNESS(tx)) * WITNESS_SCALE_FACTOR > MAX_BLOCK_WEIGHT) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-txns-oversize");
    }

    // Check for negative or overflow output values (see CVE-2010-5139)
    CAmount nValueOut = 0;
    for (const auto& txout : tx.vout)
    {
        // RCPU CT: confidential (committed) outputs are validated by VerifyAmounts,
        // which checks the Pedersen balance and the range proof.
        if (!txout.nValue.IsExplicit())
            continue;
        if (txout.nValue.GetAmount() < 0)
            return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-txns-vout-negative");
        if (txout.nValue.GetAmount() > MAX_MONEY)
            return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-txns-vout-toolarge");
        nValueOut += txout.nValue.GetAmount();
        if (!MoneyRange(nValueOut))
            return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-txns-txouttotal-toolarge");
    }

    // Check for duplicate inputs (see CVE-2018-17144)
    // While Consensus::CheckTxInputs does check if all inputs of a tx are available, and UpdateCoins marks all inputs
    // of a tx as spent, it does not check if the tx has duplicate inputs.
    // Failure to run this check will result in either a crash or an inflation bug, depending on the implementation of
    // the underlying coins database.
    std::set<COutPoint> vInOutPoints;
    for (const auto& txin : tx.vin) {
        if (!vInOutPoints.insert(txin.prevout).second)
            return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-txns-inputs-duplicate");
    }

    if (tx.IsCoinBase())
    {
        if (tx.vin[0].scriptSig.size() < 2 || tx.vin[0].scriptSig.size() > 100)
            return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-cb-length");
    }
    else
    {
        for (const auto& txin : tx.vin)
            if (txin.prevout.IsNull())
                return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-txns-prevout-null");
    }

    return true;
}
