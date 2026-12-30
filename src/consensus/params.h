// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2022 The Bitcoin Core developers
// Copyright (c) 2024 The RCPU developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CONSENSUS_PARAMS_H
#define BITCOIN_CONSENSUS_PARAMS_H

#include <uint256.h>

#include <chrono>
#include <limits>
#include <map>
#include <stdexcept>
#include <string>
#include <vector>

// !RCPU
#include <optional>
// !RCPU END

namespace Consensus {

/**
 * A buried deployment is one where the height of the activation has been hardcoded into
 * the client implementation long after the consensus change has activated. See BIP 90.
 */
enum BuriedDeployment : int16_t {
    // buried deployments get negative values to avoid overlap with DeploymentPos
    DEPLOYMENT_HEIGHTINCB = std::numeric_limits<int16_t>::min(),
    DEPLOYMENT_CLTV,
    DEPLOYMENT_DERSIG,
    DEPLOYMENT_CSV,
    DEPLOYMENT_SEGWIT,
};
constexpr bool ValidDeployment(BuriedDeployment dep) { return dep <= DEPLOYMENT_SEGWIT; }

enum DeploymentPos : uint16_t {
    DEPLOYMENT_TESTDUMMY,
    DEPLOYMENT_TAPROOT, // Deployment of Schnorr/Taproot (BIPs 340-342)
    // NOTE: Also add new deployments to VersionBitsDeploymentInfo in deploymentinfo.cpp
    MAX_VERSION_BITS_DEPLOYMENTS
};
constexpr bool ValidDeployment(DeploymentPos dep) { return dep < MAX_VERSION_BITS_DEPLOYMENTS; }

/**
 * Struct for each individual consensus rule change using BIP9.
 */
struct BIP9Deployment {
    /** Bit position to select the particular bit in nVersion. */
    int bit{28};
    /** Start MedianTime for version bits miner confirmation. Can be a date in the past */
    int64_t nStartTime{NEVER_ACTIVE};
    /** Timeout/expiry MedianTime for the deployment attempt. */
    int64_t nTimeout{NEVER_ACTIVE};
    /** If lock in occurs, delay activation until at least this block
     *  height.  Note that activation will only occur on a retarget
     *  boundary.
     */
    int min_activation_height{0};

    /** Constant for nTimeout very far in the future. */
    static constexpr int64_t NO_TIMEOUT = std::numeric_limits<int64_t>::max();

    /** Special value for nStartTime indicating that the deployment is always active.
     *  This is useful for testing, as it means tests don't need to deal with the activation
     *  process (which takes at least 3 BIP9 intervals). Only tests that specifically test the
     *  behaviour during activation cannot use this. */
    static constexpr int64_t ALWAYS_ACTIVE = -1;

    /** Special value for nStartTime indicating that the deployment is never active.
     *  This is useful for integrating the code changes for a new feature
     *  prior to deploying it on some or all networks. */
    static constexpr int64_t NEVER_ACTIVE = -2;
};

/**
 * Parameters that influence chain consensus.
 */
struct Params {
    uint256 hashGenesisBlock;
    int nSubsidyHalvingInterval;
    /**
     * Hashes of blocks that
     * - are known to be consensus valid, and
     * - buried in the chain, and
     * - fail if the default script verify flags are applied.
     */
    std::map<uint256, uint32_t> script_flag_exceptions;
    /** Block height and hash at which BIP34 becomes active */
    int BIP34Height;
    uint256 BIP34Hash;
    /** Block height at which BIP65 becomes active */
    int BIP65Height;
    /** Block height at which BIP66 becomes active */
    int BIP66Height;
    /** Block height at which CSV (BIP68, BIP112 and BIP113) becomes active */
    int CSVHeight;
    /** Block height at which Segwit (BIP141, BIP143 and BIP147) becomes active.
     * Note that segwit v0 script rules are enforced on all blocks except the
     * BIP 16 exception blocks. */
    int SegwitHeight;
    /** Don't warn about unknown BIP 9 activations below this height.
     * This prevents us from warning about the CSV and segwit activations. */
    int MinBIP9WarningHeight;
    /**
     * Minimum blocks including miner confirmation of the total of 2016 blocks in a retargeting period,
     * (nPowTargetTimespan / nPowTargetSpacing) which is also used for BIP9 deployments.
     * Examples: 1916 for 95%, 1512 for testchains.
     */
    uint32_t nRuleChangeActivationThreshold;
    uint32_t nMinerConfirmationWindow;
    BIP9Deployment vDeployments[MAX_VERSION_BITS_DEPLOYMENTS];
    /** Proof of work parameters */
    uint256 powLimit;
    bool fPowAllowMinDifficultyBlocks;
    bool fPowNoRetargeting;
    int64_t nPowTargetSpacing;
    int64_t nPowTargetTimespan;
    std::chrono::seconds PowTargetSpacing() const
    {
        return std::chrono::seconds{nPowTargetSpacing};
    }
    int64_t DifficultyAdjustmentInterval() const { return nPowTargetTimespan / nPowTargetSpacing; }
    /** The best chain should have at least this much work */
    uint256 nMinimumChainWork;
    /** By default assume that the signatures in ancestors of this block are valid */
    uint256 defaultAssumeValid;

    /**
     * If true, witness commitments contain a payload equal to a Bitcoin Script solution
     * to the signet challenge. See BIP325.
     */
    bool signet_blocks{false};
    std::vector<uint8_t> signet_challenge;

    int DeploymentHeight(BuriedDeployment dep) const
    {
        switch (dep) {
        case DEPLOYMENT_HEIGHTINCB:
            return BIP34Height;
        case DEPLOYMENT_CLTV:
            return BIP65Height;
        case DEPLOYMENT_DERSIG:
            return BIP66Height;
        case DEPLOYMENT_CSV:
            return CSVHeight;
        case DEPLOYMENT_SEGWIT:
            return SegwitHeight;
        } // no default case, so the compiler can warn about missing cases
        return std::numeric_limits<int>::max();
    }

// !RCPU
    bool fPowRandomX{false};
    // P-03: default-initialized so that a chainparams entry that forgets to
    // set it fails loudly (epoch 0) instead of reading uninitialized memory.
    uint32_t nRandomXEpochDuration{0};

    // !RCPU (dual-algo)
    // Height at which dual-algo free competition (RandomX + Etchash)
    // activates. Blocks at height >= this value may set BLOCK_VERSION_QHASH
    // (bit 30) in nVersion and are then verified with Etchash against its
    // difficulty state; blocks without the bit are verified with RandomX
    // against the RandomX difficulty state. At height < this value the bit is
    // completely ignored (RandomX-only rules, identical to the pre-fork code
    // paths). The default (INT_MAX) means "never active" for chains that do
    // not opt in.
    int nDualAlgoActivationHeight{std::numeric_limits<int>::max()};

    // Post-activation target spacing for EACH algorithm (seconds). Both
    // algorithms adjust their difficulty independently (per-algo ASERT
    // anchored at the activation height) so each converges to one block per
    // this interval and the combined chain runs at roughly half of it.
    int64_t nDualAlgoTargetSpacing{10 * 60};

    // !RCPU (H-1 lateness fix)
    // Height at which the per-algorithm ASERT re-anchor rule activates.
    // Before it, the original absolute-anchor formula is used unchanged.
    // INT_MAX = never (non-RCPU chains and pre-fix replay).
    int nDualAlgoLatenessFixHeight{std::numeric_limits<int>::max()};

    // If the time since the last block of the algorithm being evaluated
    // exceeds this many seconds, that algorithm's ASERT is re-anchored to its
    // next block: the banked lateness is discarded and the target may drop by
    // at most nDualAlgoMaxDrop in one step. This prevents an idle algorithm
    // from accumulating an unbounded powLimit-difficulty "credit".
    int64_t nDualAlgoReanchorGap{12 * 60 * 60};

    // Maximum one-time target increase (easier) at a re-anchor, as an integer
    // multiplier. 1 means no increase; 8 means at most 8x easier in one step.
    uint32_t nDualAlgoMaxDrop{8};

    // !RCPU (POW-02 never-mined resume)
    // Height at which the never-mined resume rule activates.
    //
    // An algorithm that has produced no block since nDualAlgoActivationHeight
    // has no last-same block, so it never re-anchors: every block re-enters
    // ASERT with the full lateness measured from the activation anchor and the
    // target stays pinned at powLimit. From this height on, the first block of
    // such an algorithm is subject to the same one-time nDualAlgoMaxDrop cap
    // and becomes its own anchor, exactly like the H-1 re-anchor.
    //
    // INT_MAX = never (chains that have not opted in). This is a consensus
    // change: set it to a future height in the release that ships it, and
    // never move nDualAlgoLatenessFixHeight (29909) again.
    int nDualAlgoNeverMinedFixHeight{std::numeric_limits<int>::max()};
    // !RCPU (POW-02 never-mined resume) END
    // !RCPU (H-1 lateness fix) END

    // Blocks per etchash epoch. epoch = (height - nDualAlgoActivationHeight)
    // / nEtchashEpochLength; the seed is keccak256^epoch(32 zero bytes) and
    // the light-verification cache is derived from that seed. Mining pools
    // MUST take the epoch/seedhash from getblocktemplate and never recompute
    // them locally from an assumed activation height.
    int nEtchashEpochLength{30000};

    // RCPU P2-7: Etchash result byte order. Before this height the historical
    // RCPU implementation interpreted the 32-byte hashimoto result as a
    // little-endian number; standard geth/ethminer treat it as big-endian.
    // Mainnet/testnet set this to nDualAlgoActivationHeight (Etchash is not
    // active before it), so external Etchash miners interoperate from the
    // first Etchash block. std::numeric_limits<int>::max() keeps the legacy
    // behavior (used by unit tests that do not opt in).
    int nEtchashBigEndianHeight{std::numeric_limits<int>::max()};
    // !RCPU (dual-algo) END

/** RCPU: block height at which confidential transactions (tx version == CT_VERSION) activate. */
    int nCTActivationHeight{0};

    /**
     * RCPU: block height at which the legacy (path A, plaintext-nonce) CT
     * nonce encoding is banned. From this height onward, any confidential
     * output whose nonce field is a 33-byte commitment starting with 0x02 is
     * rejected with "bad-ct-legacy-nonce". Path A stores the rewind nonce
     * on-chain, so it leaks both amount and blinding factor; only path B
     * (0x03 || compressed pubkey) is confidential. Set to
     * std::numeric_limits<int>::max() (= never) on networks that must keep
     * path A (e.g. regtest).
     */
    int nBanPathAHeight{std::numeric_limits<int>::max()};

    /**
     * RCPU: block height at which the stricter CT rules activate:
     *   - M-1: commitment outputs require a non-null, on-curve 0x03/0x04 nonce;
     *   - M-2: explicit zero-value inputs/outputs are accepted as the Pedersen
     *     identity instead of being rejected by ExplicitCommit(0).
     *
     * This is a consensus change (M-1 is a tightening, M-2 is a relaxation),
     * so it must not be activated before the network has upgraded. Default is
     * "never"; networks that ship the change set a concrete height.
     */
    int nCTStrictRulesHeight{std::numeric_limits<int>::max()};

    /**
     * RCPU PQ migration (inactive by default): height at which CT is retired,
     * PQ transparent outputs become valid, and legacy high-risk outputs stop
     * being created. INT_MAX means "not scheduled".
     */
    int nPQActivationHeight{std::numeric_limits<int>::max()};

    /** Height at which the OP_CHECKPQMULTISIG script opcode activates. */
    int nPQMultisigHeight{std::numeric_limits<int>::max()};

    /** Height at which old CT commitments can no longer be spent or created. */
    int nCTSunsetHeight{std::numeric_limits<int>::max()};

    /** Height at which legacy ECDSA outputs can no longer be spent. */
    int nECDSASunsetHeight{std::numeric_limits<int>::max()};

    /**
     * RCPU: height at which PQ CT version-4 transactions activate. This is a
     * coordinated hard fork: older nodes cannot parse version 4. INT_MAX means
     * "not scheduled".
     */
    int nPQCTActivationHeight{std::numeric_limits<int>::max()};

    /**
     * RCPU: height from which PQ CT transactions must use the v5 proof format
     * (two independent STARK/FRI instances, PQCTSTK5). Before this height v4
     * proof-format transactions are accepted where PQ CT is active. INT_MAX
     * means "not scheduled". v5 keeps transaction version 4, addresses and
     * commitments, so existing PQ CT outputs can be spent with v5 proofs.
     */
    int nPQCTV5ActivationHeight{std::numeric_limits<int>::max()};

    /**
     * RCPU: block height from which the canonical 112-byte hash domain
     * (serialized header including hashRandomX) is used for RandomX inputs and
     * block-header hashing. The canonical serialization is byte-identical to
     * the legacy raw-memory layout (asserted in primitives/block.h), so the
     * activation does not change any hash value on already-live chains; this
     * parameter is the versioning guard if the header layout ever grows
     */
    /** Used by the ASERT DAA */
    int nASERTActivationHeight{0}; // Block height at which ASERT DAA becomes active, if asertAnchorParams is set.
    int64_t nASERTHalfLife{0};
    struct ASERTAnchor {
        int nHeight;
        uint32_t nBits;
        int64_t nPrevBlockTime;
    };
    std::optional<ASERTAnchor> asertAnchorParams;

    // !RCPU (dual-algo): reject parameter combinations that would make
    // GetDualAlgoWorkRequired() divide by zero or fall back to powLimit (no
    // difficulty at all). Called once per chain when its parameters are built,
    // so a misconfigured chain fails at startup instead of silently accepting
    // minimum-difficulty blocks. A chain that does not opt in (activation
    // height INT_MAX) is always valid.
    void CheckDualAlgoConsistency() const
    {
        if (nDualAlgoActivationHeight == std::numeric_limits<int>::max()) return;

        const auto fail = [](const char* what) {
            throw std::runtime_error(std::string("Invalid dual-algo consensus parameter: ") + what);
        };
        if (nDualAlgoActivationHeight <= 0) {
            fail("nDualAlgoActivationHeight must be > 0 (INT_MAX means disabled)");
        }
        // 0 means "active from the first dual-algo block" and INT_MAX means
        // "never"; a negative height is a configuration bug.
        if (nDualAlgoLatenessFixHeight < 0) fail("nDualAlgoLatenessFixHeight must not be negative");
        if (nDualAlgoNeverMinedFixHeight < 0) fail("nDualAlgoNeverMinedFixHeight must not be negative");
        // Epoch length is consumed by GetEtchashEpoch() on every dual-algo
        // chain, including fPowNoRetargeting chains; a zero/negative value
        // would make every Etchash epoch invalid at runtime.
        if (nEtchashEpochLength <= 0) fail("nEtchashEpochLength must be > 0");
        // The legacy pre-big-endian Etchash branch compares a stored uint256 in
        // little-endian order. It must be unreachable on every dual-algo chain:
        // Etchash blocks start at nDualAlgoActivationHeight, so the big-endian
        // rule must activate no later than that height.
        if (nEtchashBigEndianHeight > nDualAlgoActivationHeight) {
            fail("nEtchashBigEndianHeight must be <= nDualAlgoActivationHeight");
        }
        // The dual-algo difficulty path anchors on the activation block and
        // per-algorithm anchor heights; it does not consume
        // asertAnchorParams (the optional single-algo ASERT anchor), so that
        // field is intentionally not required here.
        // With fPowNoRetargeting (regtest) GetDualAlgoWorkRequired() returns the
        // reference target before it reaches ASERT or the re-anchor logic, so
        // those parameters are legitimately unused there.
        if (fPowNoRetargeting) return;

        if (nDualAlgoTargetSpacing <= 0) fail("nDualAlgoTargetSpacing must be > 0");
        if (nASERTHalfLife <= 0) fail("nASERTHalfLife must be > 0");
        if (nDualAlgoReanchorGap <= 0) fail("nDualAlgoReanchorGap must be > 0");
        if (nDualAlgoMaxDrop < 1) fail("nDualAlgoMaxDrop must be >= 1");
    }

    // !RCPU END
};

} // namespace Consensus

#endif // BITCOIN_CONSENSUS_PARAMS_H
