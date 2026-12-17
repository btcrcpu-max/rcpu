// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CONFIDENTIAL_VALIDATION_H
#define BITCOIN_CONFIDENTIAL_VALIDATION_H

#include <consensus/amount.h>
#include <primitives/transaction.h>

#include <vector>

/**
 * Verify a transaction's confidential value balance and range proofs.
 *
 * Checks (in CT mode only) that:
 *   1. every confidential (committed) output has a valid range proof, and
 *   2. the Pedersen commitment tally balances:
 *        sum(input commitments) = sum(output commitments)
 *      The explicit fee output is part of tx.vout and is therefore already in
 *      the output tally; do not add fee*H separately.
 *      fee = explicit_input_sum - explicit_output_sum (>= 0), reported through
 *      txfee_out for the caller's accounting.
 *
 * This enforces the no-inflation and no-negative-value guarantees of
 * Confidential Transactions.
 *
 * @param inputs the previous outputs being spent (size == tx.vin.size())
 * @param tx     the transaction being validated (not a coinbase)
 * @param[out] txfee_out the explicit fee (explicit_in_sum - explicit_out_sum)
 * @param allow_zero_explicit from nCTStrictRulesHeight onward, explicit zero
 *        inputs/outputs are accepted as the Pedersen identity (M-2). Before
 *        that height they keep the historical reject behavior.
 * @param enforce_max_value from nCTStrictRulesHeight onward, a rangeproof's
 *        claimed max_value must be at most MAX_MONEY. Kept separate from
 *        allow_zero_explicit so the two height-gated rules can evolve
 *        independently.
 * @return true if the value balance and all range proofs are valid
 */
bool VerifyAmounts(const std::vector<CTxOut>& inputs, const CTransaction& tx, CAmount& txfee_out,
                   bool allow_zero_explicit = false, bool enforce_max_value = false);

/**
 * Validate the nonce commitment of a confidential output.
 *
 * Accepted shapes (from nBanPathAHeight onward, see CheckTxInputs):
 *   - 0x03 || X: a compressed ephemeral public key; X must be on the curve.
 *   - 0x04 || X: an x-only ephemeral key (Path C); either 02||X or 03||X must
 *     parse as a compressed public key.
 *
 * A null nonce, 0x02 (legacy Path A plaintext nonce), or an off-curve X is
 * rejected.  The point is not required to belong to the recipient: binding a
 * nonce to a script is a wallet/payment-protocol concern; consensus only
 * enforces that the encoding can be unblinded at all.
 */
bool IsValidConfidentialNonce(const CConfidentialNonce& nonce);

#endif // BITCOIN_CONFIDENTIAL_VALIDATION_H
