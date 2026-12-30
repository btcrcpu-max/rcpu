// Copyright (c) 2017-2021 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/tx_verify.h>

#include <algorithm>
#include <chain.h>
#include <string>
#include <coins.h>
#include <confidential_validation.h>
#include <consensus/amount.h>
#include <consensus/consensus.h>
#include <consensus/validation.h>
#include <hash.h>
#include <pq/pq_script.h>
#include <pqct/ctransaction_adapter.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/solver.h>
#include <util/check.h>
#include <util/moneystr.h>

namespace {
bool IsPQWitnessSpendLocal(const CTransaction& tx, unsigned int input_index, const CTxOut& prevout)
{
    const auto& stack = tx.vin[input_index].scriptWitness.stack;
    const auto is_pq_witness = [&]() {
        if (stack.empty()) return false;
        const auto& witness_script = stack.back();
        const CScript script(witness_script.begin(), witness_script.end());
        return pq::IsPQWitnessScript(script) || pq::IsPQMultisigWitnessScript(script);
    };

    // Direct P2WSH: OP_0 <32B>. Bind the witness script to the prevout
    // program just as the P2SH branch below binds the redeem script. Full
    // verification repeats this, but input-only callers (CheckTxInputs at the
    // ECDSA sunset) must not classify an arbitrary P2WSH as a PQ spend.
    if (prevout.scriptPubKey.IsPayToWitnessScriptHash()) {
        if (stack.empty() || prevout.scriptPubKey.size() != 34) return false;
        const auto& witness_script = stack.back();
        uint256 witness_hash;
        CSHA256().Write(witness_script.data(), witness_script.size()).Finalize(witness_hash.begin());
        if (!std::equal(witness_hash.begin(), witness_hash.end(), prevout.scriptPubKey.begin() + 2)) {
            return false;
        }
        return is_pq_witness();
    }

    // Nested P2SH-P2WSH: scriptSig is exactly one push of the redeem script,
    // and the redeem script is OP_0 <32B>. This keeps P2SH-wrapped PQ outputs
    // spendable after the ECDSA sunset without allowing arbitrary P2SH.
    if (prevout.scriptPubKey.IsPayToScriptHash()) {
        const CScript& script_sig = tx.vin[input_index].scriptSig;
        CScript::const_iterator pc = script_sig.begin();
        opcodetype opcode;
        std::vector<unsigned char> redeem_bytes;
        if (!script_sig.GetOp(pc, opcode, redeem_bytes) || pc != script_sig.end()) {
            return false;
        }
        const CScript redeem_script(redeem_bytes.begin(), redeem_bytes.end());
        if (!redeem_script.IsPayToWitnessScriptHash()) {
            return false;
        }

        // Bind the redeem script to the P2SH prevout as well. Full block
        // validation repeats this in VerifyScript, but input-only callers must
        // not classify an arbitrary P2SH as a PQ spend.
        if (prevout.scriptPubKey.size() != 23 ||
            prevout.scriptPubKey[0] != OP_HASH160 ||
            prevout.scriptPubKey[22] != OP_EQUAL) {
            return false;
        }
        const uint160 redeem_hash = Hash160(redeem_bytes);
        if (!std::equal(redeem_hash.begin(), redeem_hash.end(),
                        prevout.scriptPubKey.begin() + 2)) {
            return false;
        }

        return is_pq_witness();
    }

    return false;
}
} // namespace

bool Consensus::IsLegacyHighRiskOutput(const CScript& scriptPubKey)
{
    std::vector<std::vector<unsigned char>> solutions;
    const TxoutType type = Solver(scriptPubKey, solutions);
    return type == TxoutType::PUBKEY || type == TxoutType::WITNESS_V1_TAPROOT;
}

bool IsFinalTx(const CTransaction &tx, int nBlockHeight, int64_t nBlockTime)
{
    if (tx.nLockTime == 0)
        return true;
    if ((int64_t)tx.nLockTime < ((int64_t)tx.nLockTime < LOCKTIME_THRESHOLD ? (int64_t)nBlockHeight : nBlockTime))
        return true;

    // Even if tx.nLockTime isn't satisfied by nBlockHeight/nBlockTime, a
    // transaction is still considered final if all inputs' nSequence ==
    // SEQUENCE_FINAL (0xffffffff), in which case nLockTime is ignored.
    //
    // Because of this behavior OP_CHECKLOCKTIMEVERIFY/CheckLockTime() will
    // also check that the spending input's nSequence != SEQUENCE_FINAL,
    // ensuring that an unsatisfied nLockTime value will actually cause
    // IsFinalTx() to return false here:
    for (const auto& txin : tx.vin) {
        if (!(txin.nSequence == CTxIn::SEQUENCE_FINAL))
            return false;
    }
    return true;
}

std::pair<int, int64_t> CalculateSequenceLocks(const CTransaction &tx, int flags, std::vector<int>& prevHeights, const CBlockIndex& block)
{
    assert(prevHeights.size() == tx.vin.size());

    // Will be set to the equivalent height- and time-based nLockTime
    // values that would be necessary to satisfy all relative lock-
    // time constraints given our view of block chain history.
    // The semantics of nLockTime are the last invalid height/time, so
    // use -1 to have the effect of any height or time being valid.
    int nMinHeight = -1;
    int64_t nMinTime = -1;

    // tx.nVersion is signed integer so requires cast to unsigned otherwise
    // we would be doing a signed comparison and half the range of nVersion
    // wouldn't support BIP 68.
    bool fEnforceBIP68 = static_cast<uint32_t>(tx.nVersion) >= 2
                      && flags & LOCKTIME_VERIFY_SEQUENCE;

    // Do not enforce sequence numbers as a relative lock time
    // unless we have been instructed to
    if (!fEnforceBIP68) {
        return std::make_pair(nMinHeight, nMinTime);
    }

    for (size_t txinIndex = 0; txinIndex < tx.vin.size(); txinIndex++) {
        const CTxIn& txin = tx.vin[txinIndex];

        // Sequence numbers with the most significant bit set are not
        // treated as relative lock-times, nor are they given any
        // consensus-enforced meaning at this point.
        if (txin.nSequence & CTxIn::SEQUENCE_LOCKTIME_DISABLE_FLAG) {
            // The height of this input is not relevant for sequence locks
            prevHeights[txinIndex] = 0;
            continue;
        }

        int nCoinHeight = prevHeights[txinIndex];

        if (txin.nSequence & CTxIn::SEQUENCE_LOCKTIME_TYPE_FLAG) {
            const int64_t nCoinTime{Assert(block.GetAncestor(std::max(nCoinHeight - 1, 0)))->GetMedianTimePast()};
            // NOTE: Subtract 1 to maintain nLockTime semantics
            // BIP 68 relative lock times have the semantics of calculating
            // the first block or time at which the transaction would be
            // valid. When calculating the effective block time or height
            // for the entire transaction, we switch to using the
            // semantics of nLockTime which is the last invalid block
            // time or height.  Thus we subtract 1 from the calculated
            // time or height.

            // Time-based relative lock-times are measured from the
            // smallest allowed timestamp of the block containing the
            // txout being spent, which is the median time past of the
            // block prior.
            nMinTime = std::max(nMinTime, nCoinTime + (int64_t)((txin.nSequence & CTxIn::SEQUENCE_LOCKTIME_MASK) << CTxIn::SEQUENCE_LOCKTIME_GRANULARITY) - 1);
        } else {
            nMinHeight = std::max(nMinHeight, nCoinHeight + (int)(txin.nSequence & CTxIn::SEQUENCE_LOCKTIME_MASK) - 1);
        }
    }

    return std::make_pair(nMinHeight, nMinTime);
}

bool EvaluateSequenceLocks(const CBlockIndex& block, std::pair<int, int64_t> lockPair)
{
    assert(block.pprev);
    int64_t nBlockTime = block.pprev->GetMedianTimePast();
    if (lockPair.first >= block.nHeight || lockPair.second >= nBlockTime)
        return false;

    return true;
}

bool SequenceLocks(const CTransaction &tx, int flags, std::vector<int>& prevHeights, const CBlockIndex& block)
{
    return EvaluateSequenceLocks(block, CalculateSequenceLocks(tx, flags, prevHeights, block));
}

unsigned int GetLegacySigOpCount(const CTransaction& tx)
{
    unsigned int nSigOps = 0;
    for (const auto& txin : tx.vin)
    {
        nSigOps += txin.scriptSig.GetSigOpCount(false);
    }
    for (const auto& txout : tx.vout)
    {
        nSigOps += txout.scriptPubKey.GetSigOpCount(false);
    }
    return nSigOps;
}

unsigned int GetP2SHSigOpCount(const CTransaction& tx, const CCoinsViewCache& inputs)
{
    if (tx.IsCoinBase())
        return 0;

    unsigned int nSigOps = 0;
    for (unsigned int i = 0; i < tx.vin.size(); i++)
    {
        const Coin& coin = inputs.AccessCoin(tx.vin[i].prevout);
        assert(!coin.IsSpent());
        const CTxOut &prevout = coin.out;
        if (prevout.scriptPubKey.IsPayToScriptHash())
            nSigOps += prevout.scriptPubKey.GetSigOpCount(tx.vin[i].scriptSig);
    }
    return nSigOps;
}

int64_t GetTransactionSigOpCost(const CTransaction& tx, const CCoinsViewCache& inputs, uint32_t flags)
{
    // PQ CT v4/v5 uses the STARK proof and ML-DSA verification, not Bitcoin
    // script sigops. Its validation cost is charged by the P2P budget.
    if (IsPqctVersion(tx.nVersion)) return 0;

    int64_t nSigOps = GetLegacySigOpCount(tx) * WITNESS_SCALE_FACTOR;

    if (tx.IsCoinBase())
        return nSigOps;

    if (flags & SCRIPT_VERIFY_P2SH) {
        nSigOps += GetP2SHSigOpCount(tx, inputs) * WITNESS_SCALE_FACTOR;
    }

    for (unsigned int i = 0; i < tx.vin.size(); i++)
    {
        const Coin& coin = inputs.AccessCoin(tx.vin[i].prevout);
        assert(!coin.IsSpent());
        const CTxOut &prevout = coin.out;
        nSigOps += CountWitnessSigOps(tx.vin[i].scriptSig, prevout.scriptPubKey, &tx.vin[i].scriptWitness, flags);
    }
    return nSigOps;
}

bool Consensus::CheckTxInputs(const CTransaction& tx, TxValidationState& state, const CCoinsViewCache& inputs, int nSpendHeight, CAmount& txfee, int nCTActivationHeight, int nBanPathAHeight, int nCTStrictRulesHeight, int nCTSunsetHeight, int nPQActivationHeight, int nECDSASunsetHeight, int nPQCTActivationHeight, const uint256& chain_id, int nPQCTV5ActivationHeight)
{
    // RCPU: single predicate for "is this a legacy confidential transaction".
    // PQ CT v4 is a separate transaction family with its own validation branch
    // below; it must never fall through to legacy/v3 accounting.
    const bool fIsCT = tx.nVersion == CT_VERSION;

    // Defense in depth: CheckTransaction() already rejects versions outside
    // [1, PQCT_V5_VERSION] at the consensus layer.
    if (tx.nVersion < 1 || tx.nVersion > PQCT_V5_VERSION) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-txns-version",
            strprintf("transaction version %d not allowed", tx.nVersion));
    }

    // RCPU: reject confidential (v3) transactions before the CT activation height.
    if (fIsCT && nSpendHeight < nCTActivationHeight) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-ct-before-activation",
            strprintf("confidential transaction before activation height %d", nCTActivationHeight));
    }

    // are the actual inputs available?
    if (!inputs.HaveInputs(tx)) {
        return state.Invalid(TxValidationResult::TX_MISSING_INPUTS, "bad-txns-inputs-missingorspent",
                         strprintf("%s: inputs missing/spent", __func__));
    }

    // Collect previous outputs (needed for both CT balance and the maturity check)
    std::vector<CTxOut> prevouts;
    prevouts.reserve(tx.vin.size());
    for (unsigned int i = 0; i < tx.vin.size(); ++i) {
        const COutPoint &prevout = tx.vin[i].prevout;
        const Coin& coin = inputs.AccessCoin(prevout);
        assert(!coin.IsSpent());

        // If prev is coinbase, check that it's matured
        if (coin.IsCoinBase() && nSpendHeight - coin.nHeight < COINBASE_MATURITY) {
            return state.Invalid(TxValidationResult::TX_PREMATURE_SPEND, "bad-txns-premature-spend-of-coinbase",
                strprintf("tried to spend coinbase at depth %d", nSpendHeight - coin.nHeight));
        }

        prevouts.push_back(coin.out);
    }

    // RCPU: PQ CT v4 uses ML-DSA and the standalone STARK validator. Version 5
    // is a new transaction format with the proof in witness and withdraw
    // support. They are independent of legacy CT sunset, legacy PQ-output
    // policy and the later ECDSA sunset.
    if (tx.nVersion == PQCT_VERSION || tx.nVersion == PQCT_V5_VERSION) {
        const bool v5 = tx.nVersion == PQCT_V5_VERSION;
        if (!v5 && nSpendHeight < nPQCTActivationHeight) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS,
                "bad-pqct-before-activation",
                strprintf("PQ CT transaction before activation height %d", nPQCTActivationHeight));
        }
        if (v5 && nSpendHeight < nPQCTV5ActivationHeight) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS,
                "bad-pqct-v5-before-activation",
                strprintf("PQ CT v5 transaction before activation height %d", nPQCTV5ActivationHeight));
        }
        if (!v5 && nSpendHeight >= nPQCTV5ActivationHeight) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS,
                "bad-pqct-v4-after-v5-activation",
                "PQ CT v4 transaction after v5 activation");
        }
        pqct::Hash256 pqct_chain_id{};
        std::copy(chain_id.begin(), chain_id.end(), pqct_chain_id.begin());
        std::string validation_error;
        if (!pqct::ValidatePqctCTransaction(tx, pqct_chain_id, prevouts, &validation_error, v5)) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS,
                "bad-txns-pqct-invalid",
                validation_error.empty() ? "PQ CT proof or signature validation failed" : validation_error);
        }
        if (v5 && nSpendHeight >= nPQActivationHeight) {
            for (const CTxOut& out : tx.vout) {
                if (out.nValue.IsExplicit() && IsLegacyHighRiskOutput(out.scriptPubKey)) {
                    return state.Invalid(TxValidationResult::TX_CONSENSUS,
                        "bad-pq-legacy-output",
                        "legacy P2PK/P2TR output created by a v5 transaction after PQ activation");
                }
            }
        }
        txfee = tx.nPqctFee;
        return true;
    }

    // RCPU PQ migration framework. Every height defaults to INT_MAX, so a
    // chain that does not schedule the migration keeps the old behavior.
    if (nSpendHeight >= nCTSunsetHeight) {
        for (const CTxOut& out : tx.vout) {
            if (out.nValue.IsCommitment()) {
                return state.Invalid(TxValidationResult::TX_CONSENSUS,
                    "bad-ct-sunset-output",
                    "confidential output created at or after the CT sunset height");
            }
        }
        for (unsigned int i = 0; i < tx.vin.size(); ++i) {
            const Coin& coin = inputs.AccessCoin(tx.vin[i].prevout);
            if (coin.nHeight < nCTSunsetHeight && coin.out.nValue.IsCommitment()) {
                return state.Invalid(TxValidationResult::TX_CONSENSUS,
                    "bad-ct-sunset-spend",
                    "old confidential output spent at or after the CT sunset height");
            }
        }
    }

    if (nSpendHeight >= nPQActivationHeight) {
        for (const CTxOut& out : tx.vout) {
            if (IsLegacyHighRiskOutput(out.scriptPubKey)) {
                return state.Invalid(TxValidationResult::TX_CONSENSUS,
                    "bad-pq-legacy-output",
                    "legacy P2PK/P2TR output created after PQ activation");
            }
        }
    }

    if (nSpendHeight >= nECDSASunsetHeight) {
        for (unsigned int i = 0; i < tx.vin.size(); ++i) {
            const Coin& coin = inputs.AccessCoin(tx.vin[i].prevout);
            if (!IsPQWitnessSpendLocal(tx, i, coin.out)) {
                return state.Invalid(TxValidationResult::TX_CONSENSUS,
                    "bad-ecdsa-sunset",
                    "legacy ECDSA output spent after the ECDSA sunset height");
            }
        }
    }

// B2: non-CT version must not spend a confidential commitment.
    if (!fIsCT) {
        for (const CTxOut& prevout : prevouts) {
            if (!prevout.nValue.IsExplicit()) {
                return state.Invalid(TxValidationResult::TX_CONSENSUS,
                    "bad-txns-v2-spend-ct",
                    "non-CT transaction spends a confidential output");
            }
        }
        // Defense in depth mirroring CheckTransaction(): a non-CT transaction
        // must not create a confidential (commitment) output either, or the
        // legacy plaintext accounting would ignore it and mint value.
        for (const CTxOut& out : tx.vout) {
            if (!out.nValue.IsExplicit()) {
                return state.Invalid(TxValidationResult::TX_CONSENSUS,
                    "bad-txns-nonct-commitment",
                    "non-CT transaction creates a confidential output");
            }
        }
    }

    // RCPU: defense in depth. If we reach here with a v3 transaction but
    // g_con_elementsmode is disabled, reject the transaction rather than
    // crashing on GetAmount() for confidential inputs.
if (fIsCT && !g_con_elementsmode) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-txns-ct-mode-disabled",
            "confidential transaction received but CT mode is not enabled");
    }

if (g_con_elementsmode && fIsCT) {
        // A2: reject oversized range proofs before balance verification
        for (const CTxOut& out : tx.vout) {
            if (out.vchRangeproof.size() > MAX_RANGEPROOF_SIZE) {
                return state.Invalid(TxValidationResult::TX_CONSENSUS,
                    "bad-txns-rangeproof-too-large",
                    strprintf("rangeproof too large (%d > %d)", out.vchRangeproof.size(), MAX_RANGEPROOF_SIZE));
            }
            // RCPU hardening (P1-2) - two stages, gated by two heights:
            //   - from nBanPathAHeight: any non-null nonce must have the
            //     0x03/0x04 + 33-byte shape, so legacy Path-A encodings are
            //     rejected;
            //   - from nCTStrictRulesHeight: a commitment output must carry a
            //     non-null, on-curve nonce (0x03 compressed or 0x04 x-only).
            //     Explicit/fee outputs may keep a null nonce; a non-null one
            //     still falls under the shape rule above.
            //
            // Rationale: a null nonce, or a 0x03/0x04 prefix over an off-curve
            // X, passed the shape-only rule but UnblindConfidentialOutput()
            // cannot rewind it: the recipient's wallet reports zero while the
            // payer, who knows the blind factor, can reclaim the output. That is
            // a payment-forgery primitive; reject it at the consensus layer.
            const bool fStrictRules = nSpendHeight >= nCTStrictRulesHeight;
            if (fStrictRules && out.nValue.IsCommitment()) {
                const auto& nc = out.nNonce.vchCommitment;
                if (out.nNonce.IsNull()) {
                    return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-ct-nonce-missing",
                        "confidential output has a null nonce");
                }
                if (!IsValidConfidentialNonce(out.nNonce)) {
                    return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-ct-nonce-point",
                        strprintf("confidential output nonce is not a valid curve point (prefix=0x%02x)",
                            nc.empty() ? 0 : nc[0]));
                }
            } else if (nSpendHeight >= nBanPathAHeight && !out.nNonce.IsNull()) {
                // Legacy shape-only rule (path-A/ban height). The stricter
                // on-curve/null checks above apply from nCTStrictRulesHeight.
                const auto& nc = out.nNonce.vchCommitment;
                if (nc.size() != 33 || (nc[0] != 0x03 && nc[0] != 0x04)) {
                    return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-ct-legacy-nonce",
                        strprintf("confidential output nonce has invalid shape (size=%u, prefix=0x%02x)",
                            nc.size(), nc.empty() ? 0 : nc[0]));
                }
            }
        }

        // RCPU hardening (M-2), defense in depth: CheckTransaction() already
        // rejects a non-null CTxIn::nValue, but a caller that skips it must
        // not be able to relay a CT transaction whose txid can be mutated by a
        // third party without invalidating any signature. See tx_check.cpp for
        // the full rationale and the chain-scan evidence.
        for (const CTxIn& txin : tx.vin) {
            if (!txin.nValue.IsNull()) {
                return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-txns-ct-input-value",
                    "confidential input carries a non-null nValue");
            }
        }

        // CT mode: confidential value balance + range proof verification.
        // M-2 is a relaxation; only allow explicit zero from the scheduled
        // strict-rules height onward. The rangeproof max-value rule is a
        // separate height gate (N-14) and is passed independently.
        const bool allow_zero_explicit = nSpendHeight >= nCTStrictRulesHeight;
        const bool enforce_rangeproof_max = nSpendHeight >= nCTStrictRulesHeight;
        if (!VerifyAmounts(prevouts, tx, txfee, allow_zero_explicit, enforce_rangeproof_max)) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-txns-ct-balance",
                "confidential value balance or range proof failed");
        }
        return true;
    }

    CAmount nValueIn = 0;
    for (const CTxOut& prevout : prevouts) {
        // Check for negative or overflow input values
        nValueIn += prevout.nValue.GetAmount();
        if (!MoneyRange(prevout.nValue.GetAmount()) || !MoneyRange(nValueIn)) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-txns-inputvalues-outofrange");
        }
    }

    const CAmount value_out = tx.GetValueOut();
    if (nValueIn < value_out) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-txns-in-belowout",
            strprintf("value in (%s) < value out (%s)", FormatMoney(nValueIn), FormatMoney(value_out)));
    }

    // Tally transaction fees
    const CAmount txfee_aux = nValueIn - value_out;
    if (!MoneyRange(txfee_aux)) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-txns-fee-outofrange");
    }

    txfee = txfee_aux;
    return true;
}

bool IsPQWitnessSpend(const CTransaction& tx, unsigned int input_index, const CTxOut& prevout)
{
    return IsPQWitnessSpendLocal(tx, input_index, prevout);
}
