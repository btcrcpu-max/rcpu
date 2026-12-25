// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2022 The Bitcoin Core developers
// Copyright (c) 2024 The RCPU developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_POW_H
#define BITCOIN_POW_H

#include <consensus/params.h>

#include <stdint.h>

#include <optional>

#include <randomx.h>

#include <streams.h>

class CBlockHeader;
class CBlockIndex;
class uint256;

unsigned int GetNextWorkRequired(const CBlockIndex* pindexLast, const CBlockHeader *pblock, const Consensus::Params&);
unsigned int CalculateNextWorkRequired(const CBlockIndex* pindexLast, int64_t nFirstBlockTime, const Consensus::Params&);

/** Check whether a block hash satisfies the proof-of-work requirement specified by nBits */
bool CheckProofOfWork(uint256 hash, unsigned int nBits, const Consensus::Params&);

/**
 * Return false if the proof-of-work requirement specified by new_nbits at a
 * given height is not possible, given the proof-of-work on the prior block as
 * specified by old_nbits.
 *
 * This function only checks that the new value is within a factor of 4 of the
 * old value for blocks at the difficulty adjustment interval, and otherwise
 * requires the values to be the same.
 *
 * Always returns true on networks where min difficulty blocks are allowed,
 * such as regtest/testnet.
 */
bool PermittedDifficultyTransition(const Consensus::Params& params, int64_t height, uint32_t old_nbits, uint32_t new_nbits);

// !RCPU

typedef enum POWVerifyMode_t
{
    POW_VERIFY_FULL = 0,
    // TARGET_CLAIM_ONLY: verifies only the cheap claimed-target/commitment
    // fields, not a full PoW hash. Do not treat a true result as proof of work.
    POW_VERIFY_COMMITMENT_ONLY,
    POW_VERIFY_MINING
} POWVerifyMode;

/** BlockValidationState reject reason for a deferred Etchash cache miss. */
inline constexpr const char* ETCHASH_CACHE_UNAVAILABLE{"etchash-cache-unavailable"};

/** Faster RandomX computation but requires more memory */
static constexpr bool DEFAULT_RANDOMX_FAST_MODE = false;

/** Number of epochs to cache. There is one VM per epoch. Minimum is 1.*/
static constexpr int DEFAULT_RANDOMX_VM_CACHE_SIZE = 2;

/** Calculate epoch from timestamp */
uint32_t GetEpoch(uint32_t nTime, uint32_t nDuration);

/** Calculate RandomX key for a given epoch */
uint256 GetSeedHash(uint32_t nEpoch);

/** Join and clear background RandomX fast-VM creation threads. Safe to call at shutdown. */
void StopRandomXThreads();

/**
 * Check if RandomX commitment of block satisfies the proof-of-work requirement specified by nBits.
 * @param[in] prevBlockTime Timestamp of the previous block (0 = unknown). When non-zero, the
 *            epoch is computed from min(block.nTime, prevBlockTime + MAX_FUTURE_BLOCK_TIME) so a
 *            miner cannot force honest nodes to build a dataset for an arbitrarily far-future epoch
 *            by setting an extreme nTime (network wallet warning N-5).
 */
bool CheckProofOfWorkRandomX(const CBlockHeader& block, const Consensus::Params& params, POWVerifyMode mode = POW_VERIFY_FULL, uint256 *outHash = nullptr, uint32_t prevBlockTime = 0);

/**
 * RCPU dual-algo etchash: verify an Etchash (ECIP-1099, light) block. The
 * block must carry, in its hashRandomX field, the etchash result
 * (keccak256(seed64 || digest)) of the canonical 112-byte header
 * (hashRandomX nulled) and that result must satisfy the block's nBits target.
 *
 * nHeight is required: the etchash epoch is height-driven
 * (epoch = (nHeight - nDualAlgoActivationHeight) / nEtchashEpochLength), so
 * verification is impossible without height context. Callers without height
 * context must not attempt etchash verification.
 *
 * POW_VERIFY_COMMITMENT_ONLY is the cheap context-free pre-check: it verifies
 * only that the claimed result satisfies the target (respecting the
 * nEtchashBigEndianHeight byte-order rule) and skips hashimoto entirely. Full
 * verification in P2P header processing runs outside cs_main before the
 * locked header-acceptance pass; direct full-block callers keep their path.
 *
 * Semantics mirror CheckProofOfWorkRandomX: in POW_VERIFY_MINING mode the
 * computed result is returned via outHash even when it misses the target, so
 * pool software can validate shares.
 */
bool CheckProofOfWorkEtchash(const CBlockHeader& block, int64_t nHeight, const Consensus::Params& params, POWVerifyMode mode = POW_VERIFY_FULL, uint256 *outHash = nullptr, bool* out_cache_unavailable = nullptr);

/**
 * RCPU dual-algo: the proof-of-work algorithm a header at `nHeight` must
 * satisfy.
 */
enum class PowAlgo : uint8_t {
    RandomX, //!< default algorithm (all pre-activation blocks, bit-30 clear)
    Etchash, //!< bit-30 block at/after activation
};

/**
 * RCPU dual-algo: single source of truth for the height-aware PoW dispatch.
 * Mirrors the rules enforced by CheckBlockHeader/CheckBlock:
 *  - bit-30 clear                              -> RandomX
 *  - nHeight < 0 (unknown, bit-30 set)         -> std::nullopt, cannot judge
 *  - nHeight <  nDualAlgoActivationHeight      -> RandomX (the bit is ignored)
 *  - nHeight >= nDualAlgoActivationHeight      -> Etchash
 *
 * `std::nullopt` means the caller lacks the height needed to derive the
 * Etchash epoch; such callers must defer the verdict to the authoritative
 * height-aware check (AcceptBlockHeader) instead of guessing an algorithm.
 */
std::optional<PowAlgo> GetPowAlgoForHeader(int64_t nHeight, int32_t nVersion, const Consensus::Params& params);

/**
 * RCPU dual-algo etchash: return the epoch seed for a given height
 * (seed_e = keccak256^epoch(32 zero bytes)). Exposed for getblocktemplate:
 * mining pools MUST take the seed hash from here instead of recomputing it
 * from an assumed activation height.
 */
uint256 GetEtchashSeedHash(int64_t nHeight, const Consensus::Params& params);

/** RCPU dual-algo etchash: epoch for a given height (-1 if pre-activation). */
int64_t GetEtchashEpoch(int64_t nHeight, const Consensus::Params& params);

/**
 * RCPU dual-algo etchash (H-1): keep the light-verification caches for the
 * current and the next epoch warm in the background.
 *
 * Etchash light verification needs a ~16 MiB per-epoch cache. Building it is
 * expensive (hundreds of milliseconds of CPU plus a 16 MiB allocation), so it
 * must never happen synchronously on a verification path that holds cs_main or
 * that is driven by untrusted input. This schedules a detached worker (tracked
 * and joined at shutdown) for the tip epoch when it is not resident yet, and
 * for the next epoch once the tip is within PREFETCH_DISTANCE blocks of the
 * epoch boundary. It never blocks and never changes a verification verdict.
 *
 * Safe to call on every connected block.
 */
void MaybePrefetchEtchashCache(int64_t nHeight, const Consensus::Params& params);

// --- H-1 test hooks. Never used by consensus code. -------------------------
/** Drop every in-memory epoch cache so the next verification runs cold. */
void ClearEtchashCacheForTest();
/** Reset the build/disk-load counters. */
void ResetEtchashCacheStatsForTest();
/** How many epoch caches were actually *generated* (not served from disk or
 *  from memory) since the last reset. */
uint64_t EtchashCacheBuildCountForTest();
/** How many epoch caches were served from the on-disk cache. */
uint64_t EtchashCacheDiskLoadCountForTest();
/** Set the active-chain tip epoch used by the H-1 entry gate (tests only). */
void SetEtchashTipEpochForTest(int64_t epoch);

/**
 * Serialize the canonical 112-byte RandomX hash-domain input for a header
 * (P1-1): fields in canonical order with hashRandomX nulled. Byte-identical
 * to the legacy raw-memory layout pinned by the static_asserts in
 * primitives/block.h. Exposed so consensus (pow.cpp) and tests exercise the
 * exact same production input bytes instead of raw header memory.
 */
DataStream SerializeRandomXHeader(const CBlockHeader& hdr);

/** Calculate RandomX commitment of block */
uint256 GetRandomXCommitment(const CBlockHeader& block, uint256 *inHash = nullptr);

/**
 * Verify that the linked RandomX library was built with the RCPU
 * configuration (RANDOMX_ARGON_SALT "RandomX-RCPU\x01").
 *
 * A stock librandomx has the same ABI and symbols, so configure/AC_CHECK_LIB
 * cannot distinguish it; a node using a stock library computes different PoW
 * hashes and splits from the network. This routine replays the fixed vectors
 * from contrib/devtools/rx_parity_gate.cpp against the linked library. It is
 * called once during startup and is also available to unit tests.
 */
bool RandomXParityCheck();

/**
 * Bitcoin cash's difficulty adjustment mechanism.
 */
class arith_uint256;
arith_uint256 CalculateASERT(const arith_uint256 &refTarget,
                             const int64_t nPowTargetSpacing,
                             const int64_t nTimeDiff,
                             const int64_t nHeightDiff,
                             const arith_uint256 &powLimit,
                             const int64_t nHalfLife) noexcept;

uint32_t GetNextASERTWorkRequired(const CBlockIndex *pindexPrev,
                                  const CBlockHeader *pblock,
                                  const Consensus::Params &params,
                                  const CBlockIndex *pindexAnchorBlock) noexcept;

/**
 * RCPU dual-algo count cache: cumulative number of second-algorithm
 * (BLOCK_VERSION_QHASH / bit-30) blocks from nDualAlgoActivationHeight up to
 * and including `index`, using the cached count of `index.pprev`.
 *
 * Returns 0 for pre-activation blocks and -1 when the parent's count is not
 * available (index built outside BlockManager, e.g. unit tests): the caller
 * then falls back to walking the chain, so cached and uncached indices always
 * produce identical difficulty.
 */
int64_t ComputeSecondAlgoCount(const CBlockIndex& index, int nDualAlgoActivationHeight);

/**
 * RCPU dual-algo H-1: cumulative number of blocks of one algorithm from
 * nDualAlgoActivationHeight up to and including `index` (0 before activation).
 * Uses nSecondAlgoCount for the bit-30 count and derives the RandomX count
 * from the total number of post-activation blocks. Falls back to a chain walk
 * when nSecondAlgoCount is not available (-1).
 */
int64_t CumulativeAlgoCount(const CBlockIndex& index, bool fQhash, int nDualAlgoActivationHeight);

/**
 * RCPU dual-algo H-1: update the per-algorithm last-block heights and ASERT
 * anchors for a newly indexed block. Called from BlockManager::AddToBlockIndex
 * and rebuilt by BlockManager::LoadBlockIndex, exactly like nSecondAlgoCount.
 *
 * Before nDualAlgoLatenessFixHeight the anchor stays at the activation block
 * (nDualAlgoActivationHeight - 1). At/after it, if the gap since the last block
 * of this algorithm exceeds nDualAlgoReanchorGap, the block itself becomes the
 * new anchor, discarding the banked lateness.
 *
 * POW-02: an algorithm that has never produced a block has no last block, so
 * the rule above cannot fire for it. From nDualAlgoNeverMinedFixHeight on, the
 * same test is applied against the activation anchor instead: if more than
 * nDualAlgoReanchorGap has elapsed since activation, the block becomes the new
 * anchor. Without this the anchor would stay at activation forever and the
 * target would remain pinned at powLimit.
 */
void UpdateDualAlgoState(CBlockIndex& index, const Consensus::Params& params);

// !RCPU END

#endif // BITCOIN_POW_H
