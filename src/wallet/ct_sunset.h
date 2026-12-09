// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_WALLET_CT_SUNSET_H
#define BITCOIN_WALLET_CT_SUNSET_H

namespace wallet {

//! Wallet policy: stop building confidential spends this many blocks before
//! the consensus CT sunset, so a sweep still has time to confirm. This is not
//! a consensus constant and changing it does not require a fork.
static constexpr int CT_SUNSET_MARGIN{1440}; // 5 days at 5-minute blocks
static constexpr int CT_SUNSET_MARGIN_REGTEST{12};
static constexpr int CT_SUNSET_WARN_MARGIN{8640}; // 30 days

/** First height at which CT sends/migration are blocked. */
inline int CTStopHeight(int sunset_height)
{
    return sunset_height - (sunset_height <= 1000 ? CT_SUNSET_MARGIN_REGTEST : CT_SUNSET_MARGIN);
}

} // namespace wallet

#endif // BITCOIN_WALLET_CT_SUNSET_H
