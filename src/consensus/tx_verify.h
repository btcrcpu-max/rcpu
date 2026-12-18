// Copyright (c) 2017-2021 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CONSENSUS_TX_VERIFY_H
#define BITCOIN_CONSENSUS_TX_VERIFY_H

#include <consensus/amount.h>
#include <uint256.h>

#include <limits>
#include <stdint.h>
#include <vector>

class CBlockIndex;
class CCoinsViewCache;
class CTransaction;
class CScript;
class CTxOut;
class TxValidationState;

/** Transaction validation functions */

namespace Consensus {
/**
 * Check whether all inputs of this transaction are valid (no double spends and amounts)
 * This does not modify the UTXO set. This does not check scripts and sigs.
 * @param[out] txfee Set to the transaction fee if successful.
 * @param[in] nBanPathAHeight RCPU: from this spend height onward reject CT
 *   outputs carrying the legacy path-A plaintext-nonce encoding (33-byte
 *   nonce with 0x02 prefix); path A leaks the rewind nonce on-chain.
 * @param[in] nCTStrictRulesHeight RCPU: from this spend height onward enforce
 *   the strict CT nonce rule (M-1) and allow explicit zero values (M-2).
 * Preconditions: tx.IsCoinBase() is false.
 */
[[nodiscard]] bool CheckTxInputs(const CTransaction& tx, TxValidationState& state, const CCoinsViewCache& inputs, int nSpendHeight, CAmount& txfee, int nCTActivationHeight = 0, int nBanPathAHeight = std::numeric_limits<int>::max(), int nCTStrictRulesHeight = std::numeric_limits<int>::max(), int nCTSunsetHeight = std::numeric_limits<int>::max(), int nPQActivationHeight = std::numeric_limits<int>::max(), int nECDSASunsetHeight = std::numeric_limits<int>::max(), int nPQCTActivationHeight = std::numeric_limits<int>::max(), const uint256& chain_id = uint256{}, int nPQCTV5ActivationHeight = std::numeric_limits<int>::max());

/** True for P2PK or P2TR outputs whose public key is exposed at creation. */
bool IsLegacyHighRiskOutput(const CScript& scriptPubKey);
} // namespace Consensus

/**
 * RCPU: true if input `input_index` is a direct P2WSH (or bound P2SH) PQ
 * witness spend for `prevout`. Used by mempool policy to bound expensive
 * ML-DSA-65 verifications.
 */
bool IsPQWitnessSpend(const CTransaction& tx, unsigned int input_index, const CTxOut& prevout);

/** Auxiliary functions for transaction validation (ideally should not be exposed) */

/**
 * Count ECDSA signature operations the old-fashioned (pre-0.6) way
 * @return number of sigops this transaction's outputs will produce when spent
 * @see CTransaction::FetchInputs
 */
unsigned int GetLegacySigOpCount(const CTransaction& tx);

/**
 * Count ECDSA signature operations in pay-to-script-hash inputs.
 *
 * @param[in] mapInputs Map of previous transactions that have outputs we're spending
 * @return maximum number of sigops required to validate this transaction's inputs
 * @see CTransaction::FetchInputs
 */
unsigned int GetP2SHSigOpCount(const CTransaction& tx, const CCoinsViewCache& mapInputs);

/**
 * Compute total signature operation cost of a transaction.
 * @param[in] tx     Transaction for which we are computing the cost
 * @param[in] inputs Map of previous transactions that have outputs we're spending
 * @param[in] flags Script verification flags
 * @return Total signature operation cost of tx
 */
int64_t GetTransactionSigOpCost(const CTransaction& tx, const CCoinsViewCache& inputs, uint32_t flags);

/**
 * Check if transaction is final and can be included in a block with the
 * specified height and time. Consensus critical.
 */
bool IsFinalTx(const CTransaction &tx, int nBlockHeight, int64_t nBlockTime);

/**
 * Calculates the block height and previous block's median time past at
 * which the transaction will be considered final in the context of BIP 68.
 * For each input that is not sequence locked, the corresponding entries in
 * prevHeights are set to 0 as they do not affect the calculation.
 */
std::pair<int, int64_t> CalculateSequenceLocks(const CTransaction &tx, int flags, std::vector<int>& prevHeights, const CBlockIndex& block);

bool EvaluateSequenceLocks(const CBlockIndex& block, std::pair<int, int64_t> lockPair);
/**
 * Check if transaction is final per BIP 68 sequence numbers and can be included in a block.
 * Consensus critical. Takes as input a list of heights at which tx's inputs (in order) confirmed.
 */
bool SequenceLocks(const CTransaction &tx, int flags, std::vector<int>& prevHeights, const CBlockIndex& block);

#endif // BITCOIN_CONSENSUS_TX_VERIFY_H
