// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2022 The Bitcoin Core developers
// Copyright (c) 2024 The RCPU developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pow.h>

#include <algorithm>
#include <atomic>
#include <arith_uint256.h>
#include <chain.h>
#include <primitives/block.h>
#include <streams.h>
#include <uint256.h>

// !RCPU
#include <common/args.h>
#include <crypto/etchash.h>
#include <crypto/keccak.h>
#include <crypto/sha256.h>
#include <util/strencodings.h>
#include <util/fs.h>
#include <limits>
#include <randomx.h>
#include <logging.h>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <list>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <system_error>
#include <thread>
#include <vector>

// !RCPU
// RCPU canonical RandomX input domain (P1-1): the 112-byte header including
// hashRandomX, serialized canonically (not raw memory). hashRandomX is always
// nulled for hashing inputs, matching legacy behavior. The canonical bytes are
// identical to the legacy raw-memory layout (see static_asserts in
// primitives/block.h), so this is not a consensus change; it removes the
// reliance on in-memory object layout for consensus-critical input bytes.
DataStream SerializeRandomXHeader(const CBlockHeader& hdr_in)
{
    CBlockHeader hdr{};
    hdr.nVersion        = hdr_in.nVersion;
    hdr.hashPrevBlock   = hdr_in.hashPrevBlock;
    hdr.hashMerkleRoot  = hdr_in.hashMerkleRoot;
    hdr.nTime           = hdr_in.nTime;
    hdr.nBits           = hdr_in.nBits;
    hdr.nNonce          = hdr_in.nNonce;
    // hashRandomX intentionally left null: set to null when hashing

    DataStream ss{};
    ss << hdr.nVersion << hdr.hashPrevBlock << hdr.hashMerkleRoot << hdr.nTime << hdr.nBits << hdr.nNonce << hdr.hashRandomX;
    return ss;
}
// !RCPU END

static Mutex rx_caches_mutex;

typedef struct RandomXCacheWrapper {
    randomx_cache *cache = nullptr;
    RandomXCacheWrapper(randomx_cache *inCache) : cache(inCache) {}
    ~RandomXCacheWrapper() {
        if (cache) randomx_release_cache(cache);
    }
} RandomXCacheWrapper;

typedef struct RandomXDatasetWrapper {
    randomx_dataset *dataset = nullptr;
    RandomXDatasetWrapper(randomx_dataset *inDataset) : dataset(inDataset) {}
    ~RandomXDatasetWrapper() {
        if (dataset) randomx_release_dataset(dataset);
    }
} RandomXDatasetWrapper;

using RandomXDatasetRef = std::shared_ptr<RandomXDatasetWrapper>;
using RandomXCacheRef = std::shared_ptr<RandomXCacheWrapper>;

typedef struct RandomXVMWrapper
{
    randomx_vm *vm = nullptr;
    RandomXCacheRef cache = nullptr;
    RandomXDatasetRef dataset = nullptr;
    mutable Mutex m_hashing_mutex;
    RandomXVMWrapper(randomx_vm *inVm, RandomXCacheRef inCacheRef, RandomXDatasetRef inDatasetRef) : vm(inVm), cache(inCacheRef), dataset(inDatasetRef) {}
    ~RandomXVMWrapper() {
        if (vm) {
            randomx_destroy_vm(vm);
            cache = nullptr;
            dataset = nullptr;
        }
    }
} RandomXVMWrapper;

using RandomXVMRef = std::shared_ptr<RandomXVMWrapper>;

// Minimal thread-safe LRU cache. Replaces boost::compute::detail::lru_cache,
// which is an unstable internal API that can change between Boost versions.
template <typename Key, typename Value>
class LRUCache
{
public:
    explicit LRUCache(size_t capacity) : m_capacity(capacity ? capacity : 1) {}

    bool contains(const Key& key) const
    {
        LOCK(m_mutex);
        return m_map.find(key) != m_map.end();
    }

    void insert(const Key& key, const Value& value)
    {
        LOCK(m_mutex);
        auto it = m_map.find(key);
        if (it != m_map.end()) {
            m_list.splice(m_list.begin(), m_list, it->second.second);
            it->second.first = value;
            return;
        }
        m_list.push_front(key);
        m_map.emplace(key, std::make_pair(value, m_list.begin()));
        if (m_map.size() > m_capacity) {
            // N-06: take a value copy before pop_back(). A reference to
            // m_list.back() is dangling after pop_back(), and passing it to
            // m_map.erase() would be undefined behavior.
            const Key evict = m_list.back();
            m_list.pop_back();
            m_map.erase(evict);
        }
    }

    Value get(const Key& key)
    {
        LOCK(m_mutex);
        auto it = m_map.find(key);
        if (it == m_map.end()) {
            throw std::out_of_range("LRUCache: key not present");
        }
        m_list.splice(m_list.begin(), m_list, it->second.second);
        return it->second.first;
    }

    // Atomically check for the key and retrieve it, avoiding the
    // contains()+get() TOCTOU race. Returns false if the key is absent.
    bool try_get(const Key& key, Value& value)
    {
        LOCK(m_mutex);
        auto it = m_map.find(key);
        if (it == m_map.end()) {
            return false;
        }
        m_list.splice(m_list.begin(), m_list, it->second.second);
        value = it->second.first;
        return true;
    }

    void clear()
    {
        LOCK(m_mutex);
        m_map.clear();
        m_list.clear();
    }

    size_t size() const
    {
        LOCK(m_mutex);
        return m_map.size();
    }

private:
    mutable Mutex m_mutex;
    size_t m_capacity;
    std::list<Key> m_list;
    std::map<Key, std::pair<Value, typename std::list<Key>::iterator>> m_map;
};

using LRURandomXCacheRef = std::shared_ptr<LRUCache<int32_t, RandomXCacheRef>>;
using LRURandomXVMRef = std::shared_ptr<LRUCache<int32_t, RandomXVMRef>>;
using LRURandomXDatasetRef = std::shared_ptr<LRUCache<int32_t, RandomXDatasetRef>>;

static LRURandomXCacheRef cache_rx_cache;
static LRURandomXVMRef cache_rx_vm_light;
static LRURandomXVMRef cache_rx_vm_fast;
static LRURandomXDatasetRef cache_rx_dataset;

// Background RandomX fast-VM creation threads. Tracked so Shutdown() can join
// them before the static caches above are destroyed (avoids use-after-free).
static Mutex g_rx_threads_mutex;
static std::vector<std::thread> g_rx_threads;

void StopRandomXThreads()
{
    std::vector<std::thread> threads;
    {
        LOCK(g_rx_threads_mutex);
        threads.swap(g_rx_threads);
    }
    for (auto& t : threads) {
        if (t.joinable()) t.join();
    }
}

// !RCPU END


// !BITCOINCASH

/**
 * ASERT Difficulty Adjustment Algorithm (aserti3-2d)
 * https://reference.cash/protocol/forks/2020-11-15-asert
 * Source code:
 * https://gitlab.com/bitcoin-cash-node/bitcoin-cash-node/-/blob/4ee1083307d2aaac92dd7c409cc9d6f2eb52be78/src/pow.cpp
 *
 * Any changes to the Bitcoin Cash code because RCPU has a different powlimit are marked with RCPU guards.
 */

/**
 * Compute the next required proof of work using an absolutely scheduled
 * exponentially weighted target (ASERT).
 *
 * With ASERT, we define an ideal schedule for block issuance (e.g. 1 block every 600 seconds), and we calculate the
 * difficulty based on how far the most recent block's timestamp is ahead of or behind that schedule.
 * We set our targets (difficulty) exponentially. For every [nHalfLife] seconds ahead of or behind schedule we get, we
 * double or halve the difficulty.
 */
static uint32_t GetNextASERTWorkRequired(const CBlockIndex *pindexPrev,
                                         const CBlockHeader *pblock,
                                         const Consensus::Params &params,
                                         const Consensus::Params::ASERTAnchor &anchorParams) noexcept {
    // This cannot handle the genesis block and early blocks in general.
    assert(pindexPrev != nullptr);

    // We make no further assumptions other than the height of the prev block must be >= that of the anchor block.
    assert(pindexPrev->nHeight >= anchorParams.nHeight);

    // Special difficulty rule for testnet
    // If the new block's timestamp is more than 2 * 10 minutes then allow
    // mining of a min-difficulty block.
    if (params.fPowAllowMinDifficultyBlocks &&
        (pblock->GetBlockTime() >
         pindexPrev->GetBlockTime() + 2 * params.nPowTargetSpacing)) {
        return UintToArith256(params.powLimit).GetCompact();
    }

    const arith_uint256 powLimit = UintToArith256(params.powLimit);

    // For nTimeDiff calculation, the timestamp of the parent to the anchor block is used,
    // as per the absolute formulation of ASERT.
    // This is somewhat counterintuitive since it is referred to as the anchor timestamp, but
    // as per the formula the timestamp of block M-1 must be used if the anchor is M.
    // Note: when anchor is genesis (height 0), pindexPrev->pprev may be nullptr for the
    // first block after genesis, but nTimeDiff uses anchorParams.nPrevBlockTime which is
    // already set correctly, so no need to access pindexPrev->pprev here.

    const arith_uint256 refBlockTarget = arith_uint256().SetCompact(anchorParams.nBits);

    // Time difference is from anchor block's parent block's timestamp
    const int64_t nTimeDiff = pindexPrev->GetBlockTime() - anchorParams.nPrevBlockTime;
    // Height difference is from current block to anchor block
    const int nHeightDiff = pindexPrev->nHeight - anchorParams.nHeight;

    // Do the actual target adaptation calculation in separate
    // CalculateASERT() function
    arith_uint256 nextTarget = CalculateASERT(refBlockTarget,
                                              params.nPowTargetSpacing,
                                              nTimeDiff,
                                              nHeightDiff,
                                              powLimit,
                                              params.nASERTHalfLife);

    // CalculateASERT() already clamps to powLimit.
    return nextTarget.GetCompact();
}

uint32_t GetNextASERTWorkRequired(const CBlockIndex *pindexPrev,
                                  const CBlockHeader *pblock,
                                  const Consensus::Params &params,
                                  const CBlockIndex *pindexAnchorBlock) noexcept {

    // If hard-coded params exist for this chain, we use those
    if (params.asertAnchorParams) {
        return GetNextASERTWorkRequired(pindexPrev, pblock, params, *params.asertAnchorParams);
    }

    // Otherwise, caller should have specified the anchor block (chain where it has not yet
    // activated such as ScaleNet).
    //
    // Anchor block is the block on which all ASERT scheduling calculations are based.
    // It too must exist, and it must have a valid parent.
    assert(pindexAnchorBlock != nullptr);


    // Note: time difference is to parent of anchor block (or to anchor block itself iff anchor is genesis).
    //       (according to absolute formulation of ASERT)
    const auto anchorTime = pindexAnchorBlock->pprev
                                    ? pindexAnchorBlock->pprev->GetBlockTime()
                                    : pindexAnchorBlock->GetBlockTime();

    const Consensus::Params::ASERTAnchor anchorParams{
        pindexAnchorBlock->nHeight,
        pindexAnchorBlock->nBits,
        anchorTime
    };

    // Call the overloaded function that does the actual calculation using anchorParams
    return GetNextASERTWorkRequired(pindexPrev, pblock, params, anchorParams);
}


// ASERT calculation function.
// Clamps to powLimit.
arith_uint256 CalculateASERT(const arith_uint256 &refTarget,
                             const int64_t nPowTargetSpacing,
                             const int64_t nTimeDiff,
                             const int64_t nHeightDiff,
                             const arith_uint256 &powLimit,
                             const int64_t nHalfLife) noexcept {

    // Input target must never be zero nor exceed powLimit.
    assert(refTarget > 0 && refTarget <= powLimit);

    // We need some leading zero bits in powLimit in order to have room to handle
    // overflows easily. 32 leading zero bits is more than enough.

    // !RCPU
    // RCPU has a higher powLimits and uses uint512 internally, so this check is disabled
    // assert((powLimit >> 224) == 0);
    // !RCPU END

    // Height diff should NOT be negative.
    assert(nHeightDiff >= 0);

    // It will be helpful when reading what follows, to remember that
    // nextTarget is adapted from anchor block target value.

    // Ultimately, we want to approximate the following ASERT formula, using only integer (fixed-point) math:
    //     new_target = old_target * 2^((blocks_time - IDEAL_BLOCK_TIME * (height_diff + 1)) / nHalfLife)

// First, we'll calculate the exponent.
    // Protect the signed multiply (time_delta * 65536) from overflow; the
    // historical assert() is debug-only and does not bound `shifts`.
    const int64_t max_mul = std::numeric_limits<int64_t>::max() / 65536;
    bool overflow_high = false;
    bool overflow_low = false;
    int64_t time_delta = 0;
    {
        const int64_t spacing = nPowTargetSpacing;
        const int64_t h1 = nHeightDiff + 1;
        if (spacing > 0 && h1 > 0 && spacing > std::numeric_limits<int64_t>::max() / h1) {
            overflow_low = true; // ideal time overflows -> treat as far behind schedule
        } else {
            const int64_t ideal = spacing * h1;
            if (nTimeDiff >= 0 && ideal >= 0 && nTimeDiff > std::numeric_limits<int64_t>::max() - ideal) {
                overflow_high = true;
            } else if (nTimeDiff < 0 && ideal > 0 && nTimeDiff < std::numeric_limits<int64_t>::min() + ideal) {
                overflow_low = true;
            } else {
                time_delta = nTimeDiff - ideal;
            }
        }
    }

    arith_uint512 powLimit512 = arith_uint512::from(powLimit);
    arith_uint512 nextTarget512 = arith_uint512::from(refTarget);

    if (overflow_high || time_delta > max_mul) {
        nextTarget512 = powLimit512;
    } else if (overflow_low || time_delta < -max_mul) {
        nextTarget512 = arith_uint512(1);
    } else {
        const int64_t exponent = (time_delta * 65536) / nHalfLife;
        static_assert(int64_t(-1) >> 1 == int64_t(-1),
                      "ASERT algorithm needs arithmetic shift support");
        int64_t shifts = exponent >> 16;
        const auto frac = uint16_t(exponent);
        assert(exponent == (shifts * 65536) + frac);

        const uint32_t factor = 65536 + ((
            + 195766423245049ull * frac
            + 971821376ull * frac * frac
            + 5127ull * frac * frac * frac
            + (1ull << 47)
            ) >> 48);

        nextTarget512 = arith_uint512::from(refTarget) * factor;
        shifts -= 16;

        if (shifts > 512) {
            nextTarget512 = powLimit512;
        } else if (shifts < -512) {
            nextTarget512 = arith_uint512(1);
        } else if (shifts <= 0) {
            nextTarget512 >>= -shifts;
        } else {
            const auto nextTarget512Shifted = nextTarget512 << shifts;
            if ((nextTarget512Shifted >> shifts) != nextTarget512) {
                nextTarget512 = powLimit512;
            } else {
                nextTarget512 = nextTarget512Shifted;
            }
        }
    }

    if (nextTarget512 > powLimit512) {
        nextTarget512 = powLimit512;
    }
    arith_uint256 nextTarget = arith_uint256::from(nextTarget512);
    // !RCPU END

    if (nextTarget == 0) {
        // 0 is not a valid target, but 1 is.
        nextTarget = arith_uint256(1);
    } else if (nextTarget > powLimit) {
        nextTarget = powLimit;
    }

    // we return from only 1 place for copy elision
    return nextTarget;
}

// !BITCOINCASH END


// !RCPU
int64_t ComputeSecondAlgoCount(const CBlockIndex& index, int nDualAlgoActivationHeight)
{
    if (index.nHeight < nDualAlgoActivationHeight) {
        return 0;
    }
    const int64_t prev = index.pprev ? index.pprev->nSecondAlgoCount : 0;
    if (prev < 0) {
        // Parent count not available (index built outside BlockManager). Signal
        // "unknown" so the difficulty code falls back to walking the chain.
        return -1;
    }
    return prev + ((index.nVersion & BLOCK_VERSION_QHASH) ? 1 : 0);
}

int64_t CumulativeAlgoCount(const CBlockIndex& index, bool fQhash, int nDualAlgoActivationHeight)
{
    if (nDualAlgoActivationHeight <= 0 || index.nHeight < nDualAlgoActivationHeight) {
        return 0;
    }
    int64_t nSecondAlgo = index.nSecondAlgoCount;
    if (nSecondAlgo < 0) {
        // Index built outside BlockManager: reproduce the cached value by
        // walking back to activation (same result as ComputeSecondAlgoCount).
        nSecondAlgo = 0;
        for (const CBlockIndex* p = &index; p != nullptr && p->nHeight >= nDualAlgoActivationHeight; p = p->pprev) {
            if (p->nVersion & BLOCK_VERSION_QHASH) ++nSecondAlgo;
        }
    }
    const int64_t nTotal = index.nHeight - (nDualAlgoActivationHeight - 1);
    return fQhash ? nSecondAlgo : nTotal - nSecondAlgo;
}

void UpdateDualAlgoState(CBlockIndex& index, const Consensus::Params& params)
{
    const int nActHeight = params.nDualAlgoActivationHeight;
    if (nActHeight <= 0 || index.nHeight < nActHeight) {
        // Pre-activation: no algorithm has a block yet; the activation anchor
        // is the last pre-activation block.
        index.nLastRandomXHeight = -1;
        index.nLastEtchashHeight = -1;
        index.nAsertAnchorRandomXHeight = nActHeight > 0 ? nActHeight - 1 : 0;
        index.nAsertAnchorEtchashHeight = nActHeight > 0 ? nActHeight - 1 : 0;
        return;
    }

    const bool fQhash = (index.nVersion & BLOCK_VERSION_QHASH) != 0;
    const CBlockIndex* pprev = index.pprev;
    if (index.nHeight == nActHeight || pprev == nullptr) {
        // First dual-algo block (or a defensive fallback for an unlinked
        // index): it is the last block of its own algorithm, and the ASERT
        // anchor remains the activation block.
        index.nLastRandomXHeight = fQhash ? -1 : index.nHeight;
        index.nLastEtchashHeight = fQhash ? index.nHeight : -1;
        index.nAsertAnchorRandomXHeight = nActHeight - 1;
        index.nAsertAnchorEtchashHeight = nActHeight - 1;
        return;
    }

    // Inherit the parent's per-algorithm state.
    index.nLastRandomXHeight = pprev->nLastRandomXHeight;
    index.nLastEtchashHeight = pprev->nLastEtchashHeight;
    index.nAsertAnchorRandomXHeight = pprev->nAsertAnchorRandomXHeight;
    index.nAsertAnchorEtchashHeight = pprev->nAsertAnchorEtchashHeight;

    const int32_t nLastSameHeight = fQhash ? index.nLastEtchashHeight : index.nLastRandomXHeight;
    if (!params.fPowNoRetargeting && index.nHeight >= params.nDualAlgoLatenessFixHeight && nLastSameHeight >= 0) {
        const CBlockIndex* pLastSame = pprev->GetAncestor(nLastSameHeight);
        if (pLastSame != nullptr) {
            const int64_t nGap = pprev->GetBlockTime() - pLastSame->GetBlockTime();
            if (nGap > params.nDualAlgoReanchorGap) {
                // This block is the resume block: it becomes the new anchor,
                // so the next block no longer sees the old lateness.
                if (fQhash) {
                    index.nAsertAnchorEtchashHeight = index.nHeight;
                } else {
                    index.nAsertAnchorRandomXHeight = index.nHeight;
                }
            }
        }
    }

    // POW-02: an algorithm that has produced no block since activation has no
    // last-same block, so the rule above never ran for it and its anchor would
    // stay at the activation block forever: every block would re-enter ASERT
    // with the full activation lateness and the target would stay pinned at
    // powLimit. Mirror the re-anchor so its first block becomes the anchor.
    // This runs for heights above nActHeight only (the branch above returns
    // earlier), so the gap is always positive and an immediate first block
    // simply keeps the activation anchor, exactly like the H-1 rule.
    if (!params.fPowNoRetargeting && index.nHeight >= params.nDualAlgoNeverMinedFixHeight && nLastSameHeight < 0) {
        const CBlockIndex* pActivationAnchor = pprev->GetAncestor(nActHeight - 1);
        if (pActivationAnchor != nullptr &&
            pprev->GetBlockTime() - pActivationAnchor->GetBlockTime() > params.nDualAlgoReanchorGap) {
            if (fQhash) {
                index.nAsertAnchorEtchashHeight = index.nHeight;
            } else {
                index.nAsertAnchorRandomXHeight = index.nHeight;
            }
        }
    }

    if (fQhash) {
        index.nLastEtchashHeight = index.nHeight;
    } else {
        index.nLastRandomXHeight = index.nHeight;
    }
}

// ---------------------------------------------------------------------------
// Dual-algo (RandomX + Etchash) difficulty, active from
// nDualAlgoActivationHeight.
//
// Each algorithm runs its own ASERT instance anchored at the activation
// height: the anchor target is the last pre-activation target made twice as
// hard (both algorithms must produce one block per nDualAlgoTargetSpacing so
// the combined cadence matches the pre-fork rhythm), and the schedule only
// counts blocks of the SAME algorithm. The result is that each algorithm's
// difficulty converges to a point where it emits one block per
// nDualAlgoTargetSpacing regardless of what the other algorithm does — free
// competition with independent difficulty, long-run share ~50:50.
//
// The "second algorithm" is selected by the BLOCK_VERSION_QHASH bit (bit 30):
// such blocks are verified with Etchash (ECIP-1099-style light verification).
// The fQhash parameter below is named after the version bit that selects this
// second algorithm; the name is historical.
// ---------------------------------------------------------------------------
static uint32_t GetDualAlgoWorkRequired(const CBlockIndex* pindexLast,
                                        const CBlockHeader* pblock,
                                        const Consensus::Params& params,
                                        bool fQhash) noexcept
{
    assert(pindexLast != nullptr);
    const int nActHeight = params.nDualAlgoActivationHeight;
    const arith_uint256 powLimit = UintToArith256(params.powLimit);

    // Activation anchor: the last pre-activation block. Unreachable when
    // missing because the caller only dispatches here for next height >= act.
    // The `nActHeight > 0` guard below is defensive: if someone reconfigures
    // nDualAlgoActivationHeight = 0 then GetAncestor(-1) returns nullptr and
    // we would silently fall back to powLimit (no difficulty). We assert here
    // so such misconfiguration fails at startup rather than at runtime.
    assert(nActHeight > 0);
    const CBlockIndex* pindexActivationAnchor = pindexLast->GetAncestor(nActHeight - 1);
    if (pindexActivationAnchor == nullptr) {
        return powLimit.GetCompact();
    }

    // H-1: from nDualAlgoLatenessFixHeight on, a gap since the last block of
    // the algorithm being evaluated re-anchors its ASERT to that block. The
    // gap only decides the one-time drop for the resume block; it is not
    // carried into later blocks, so no powLimit "credit" can be banked.
    const int32_t nLastSameHeight = fQhash ? pindexLast->nLastEtchashHeight
                                           : pindexLast->nLastRandomXHeight;
    const CBlockIndex* pindexLastSame = nullptr;
    if (nLastSameHeight >= 0 && nLastSameHeight <= pindexLast->nHeight) {
        pindexLastSame = pindexLast->GetAncestor(nLastSameHeight);
    }
    const int64_t nNextHeight = pindexLast->nHeight + 1;
    const bool fFixActive = !params.fPowNoRetargeting &&
                            nNextHeight >= params.nDualAlgoLatenessFixHeight;

    int64_t nGap = 0;
    bool fReanchor = false;
    if (fFixActive && pindexLastSame != nullptr) {
        nGap = pindexLast->GetBlockTime() - pindexLastSame->GetBlockTime();
        fReanchor = nGap > params.nDualAlgoReanchorGap;
    }

    const CBlockIndex* pindexAnchor = pindexActivationAnchor;
    arith_uint256 refTarget;
    int64_t nHeightDiff = 0;
    int64_t nTimeDiff = 0;

    if (fReanchor) {
        pindexAnchor = pindexLastSame;
        refTarget.SetCompact(pindexLastSame->nBits);
        if (refTarget == 0) refTarget = arith_uint256(1);
        if (refTarget > powLimit) refTarget = powLimit;
        nHeightDiff = 0;
        nTimeDiff = nGap;
    } else {
        const int32_t nAnchorHeight = fQhash ? pindexLast->nAsertAnchorEtchashHeight
                                             : pindexLast->nAsertAnchorRandomXHeight;
        if (nAnchorHeight >= 0 && nAnchorHeight <= pindexLast->nHeight) {
            pindexAnchor = pindexLast->GetAncestor(nAnchorHeight);
        }
        if (pindexAnchor == nullptr) {
            return powLimit.GetCompact();
        }
        refTarget.SetCompact(pindexAnchor->nBits);
        if (pindexAnchor->nHeight == nActHeight - 1) {
            // Both algorithms start at twice the pre-activation difficulty.
            refTarget >>= 1;
        }
        if (refTarget == 0) refTarget = arith_uint256(1);
        if (refTarget > powLimit) refTarget = powLimit;
        nHeightDiff = CumulativeAlgoCount(*pindexLast, fQhash, nActHeight) -
                      CumulativeAlgoCount(*pindexAnchor, fQhash, nActHeight);
        if (nHeightDiff < 0) nHeightDiff = 0; // defensive; counts are monotonic
        nTimeDiff = pindexLast->GetBlockTime() - pindexAnchor->GetBlockTime();
    }

    if (params.fPowNoRetargeting) {
        return refTarget.GetCompact();
    }

    // L-4: a misconfigured chain must not divide by zero in CalculateASERT.
    if (params.nASERTHalfLife <= 0 || params.nDualAlgoTargetSpacing <= 0) {
        return powLimit.GetCompact();
    }

    // Special difficulty rule for testnet (mirrors the single-algo ASERT path).
    // Deliberately keeps nPowTargetSpacing (not nDualAlgoTargetSpacing): this
    // branch is a consensus rule on the chains where fPowAllowMinDifficultyBlocks
    // is set (RCPU testnet/regtest), so changing the constant would make v1.3.8
    // and later nodes disagree on the target for any block arriving between
    // 2*nPowTargetSpacing and 2*nDualAlgoTargetSpacing after its parent. Do not
    // "tidy" this into the dual-algo constant without a network-wide upgrade.
    if (params.fPowAllowMinDifficultyBlocks && pblock &&
        (pblock->GetBlockTime() >
         pindexLast->GetBlockTime() + 2 * params.nPowTargetSpacing)) {
        return powLimit.GetCompact();
    }

    arith_uint256 nextTarget = CalculateASERT(refTarget,
                                              params.nDualAlgoTargetSpacing,
                                              nTimeDiff,
                                              nHeightDiff,
                                              powLimit,
                                              params.nASERTHalfLife);
    // POW-02: an algorithm that never produced a block keeps the activation
    // anchor, so the branch above already feeds the FULL activation lateness
    // into ASERT with nHeightDiff == 0. What is missing is only the one-time
    // cap: without it the next block recomputes the same lateness from the same
    // anchor and the target stays pinned at powLimit forever. With a gap below
    // nDualAlgoReanchorGap, ASERT cannot exceed the cap anyway, so gating here
    // loses nothing and keeps this rule identical to the H-1 re-anchor.
    const bool fNeverMinedResume = !params.fPowNoRetargeting &&
                                   nNextHeight >= params.nDualAlgoNeverMinedFixHeight &&
                                   nLastSameHeight < 0 &&
                                   nTimeDiff > params.nDualAlgoReanchorGap;
    if (fReanchor || fNeverMinedResume) {
        // One-time maximum drop, relative to the reference target used above.
        // For a re-anchor that is the last-same block's own target; for a
        // never-mined resume it is the activation target already halved, so the
        // effective bound is nDualAlgoMaxDrop / 2 times the pre-activation
        // target. Anything larger requires subsequent blocks (anchored on this
        // resume block) to keep coming slowly.
        const uint32_t nMaxDrop = std::max<uint32_t>(1, params.nDualAlgoMaxDrop);
        const arith_uint256 maxDrop{nMaxDrop};
        arith_uint256 maxTarget = refTarget;
        if (powLimit / maxDrop < refTarget) {
            maxTarget = powLimit;
        } else {
            maxTarget *= maxDrop;
        }
        if (nextTarget > maxTarget) {
            nextTarget = maxTarget;
        }
    }
    return nextTarget.GetCompact();
}
// !RCPU END

unsigned int GetNextWorkRequired(const CBlockIndex* pindexLast, const CBlockHeader *pblock, const Consensus::Params& params)
{
    assert(pindexLast != nullptr);

    // !RCPU (dual-algo)
    // From the activation height the algorithm is chosen by the header's
    // BLOCK_VERSION_QHASH bit (bit 30: Etchash) and each algorithm uses its
    // own ASERT instance.
    // Below the activation height this branch is dead code and the legacy
    // logic below is bit-for-bit unchanged.
    if (pindexLast->nHeight + 1 >= params.nDualAlgoActivationHeight) {
        const bool fQhash = pblock != nullptr && (pblock->nVersion & BLOCK_VERSION_QHASH);
        return GetDualAlgoWorkRequired(pindexLast, pblock, params, fQhash);
    }
    // !RCPU END

    unsigned int nProofOfWorkLimit = UintToArith256(params.powLimit).GetCompact();

    // !RCPU
    // Use ASERT DAA if activated, otherwise use legacy Bitcoin DAA
    if (params.asertAnchorParams) {
        if (pindexLast->nHeight + 1 >= params.nASERTActivationHeight) {
            return GetNextASERTWorkRequired(pindexLast, pblock, params, *params.asertAnchorParams);
        }
    }
    // !RCPU END

    // Only change once per difficulty adjustment interval
    if ((pindexLast->nHeight+1) % params.DifficultyAdjustmentInterval() != 0)
    {
        if (params.fPowAllowMinDifficultyBlocks)
        {
            // Special difficulty rule for testnet:
            // If the new block's timestamp is more than 2* 10 minutes
            // then allow mining of a min-difficulty block.
            if (pblock->GetBlockTime() > pindexLast->GetBlockTime() + params.nPowTargetSpacing*2)
                return nProofOfWorkLimit;
            else
            {
                // Return the last non-special-min-difficulty-rules-block
                const CBlockIndex* pindex = pindexLast;
                while (pindex->pprev && pindex->nHeight % params.DifficultyAdjustmentInterval() != 0 && pindex->nBits == nProofOfWorkLimit)
                    pindex = pindex->pprev;
                return pindex->nBits;
            }
        }
        return pindexLast->nBits;
    }

    // Go back by what we want to be 14 days worth of blocks

    // !RCPU
    // Fix legacy Bitcoin off-by-one retargeting bug to prevent a time warp attack.
    // Difficulty is now correctly calculated over block intervals which overlap.
    int nHeightFirst = (g_isRandomX) ? std::max(0, pindexLast->nHeight - (int)params.DifficultyAdjustmentInterval()) :
                                       pindexLast->nHeight - (params.DifficultyAdjustmentInterval() - 1);
    // !RCPU END

    assert(nHeightFirst >= 0);
    const CBlockIndex* pindexFirst = pindexLast->GetAncestor(nHeightFirst);
    assert(pindexFirst);

    return CalculateNextWorkRequired(pindexLast, pindexFirst->GetBlockTime(), params);
}

unsigned int CalculateNextWorkRequired(const CBlockIndex* pindexLast, int64_t nFirstBlockTime, const Consensus::Params& params)
{
    if (params.fPowNoRetargeting)
        return pindexLast->nBits;

    // Limit adjustment step
    int64_t nActualTimespan = pindexLast->GetBlockTime() - nFirstBlockTime;
    if (nActualTimespan < params.nPowTargetTimespan/4)
        nActualTimespan = params.nPowTargetTimespan/4;
    if (nActualTimespan > params.nPowTargetTimespan*4)
        nActualTimespan = params.nPowTargetTimespan*4;

    // Retarget
    const arith_uint256 bnPowLimit = UintToArith256(params.powLimit);
    arith_uint256 bnNew;
    bnNew.SetCompact(pindexLast->nBits);

    // !RCPU
    // Intermediate computation uses 512 bit integers to avoid potential overflow from chain parameters.
    // No overflow with default Bitcoin chain parameters so behaviour remains the same.
    arith_uint512 bnNew512 = arith_uint512::from(bnNew);
    bnNew512 *= nActualTimespan;
    bnNew512 /= params.nPowTargetTimespan;
    if (bnNew512 > arith_uint512::from(bnPowLimit)) {
        bnNew = bnPowLimit; 
    } else {
        bnNew = arith_uint256::from(bnNew512);
    }
    // !RCPU END

    return bnNew.GetCompact();
}

// Check that on difficulty adjustments, the new difficulty does not increase
// or decrease beyond the permitted limits.
bool PermittedDifficultyTransition(const Consensus::Params& params, int64_t height, uint32_t old_nbits, uint32_t new_nbits)
{
    if (params.fPowAllowMinDifficultyBlocks) return true;

    // !RCPU
    // With ASERT the target for each block is derived independently from the
    // ASERT formula (clamped to powLimit), so consecutive blocks are expected
    // to have different nBits. The "difficulty must not grow too fast" presync
    // heuristic below only makes sense for the legacy retarget DAA. The exact
    // nBits of every block is still enforced against the formula at block
    // validation time (GetNextWorkRequired), so relaxing this presync-only
    // check does not loosen consensus rules. Presync anti-DoS note: this
    // deliberately removes one difficulty-transition heuristic; the remaining
    // bounds are the commitment limit and the final GetNextWorkRequired check.
    if (params.asertAnchorParams && height >= params.nASERTActivationHeight) {
        return true;
    }
    // !RCPU END

    if (height % params.DifficultyAdjustmentInterval() == 0) {
        int64_t smallest_timespan = params.nPowTargetTimespan/4;
        int64_t largest_timespan = params.nPowTargetTimespan*4;

        const arith_uint256 pow_limit = UintToArith256(params.powLimit);
        arith_uint256 observed_new_target;
        observed_new_target.SetCompact(new_nbits);

        // Calculate the largest difficulty value possible:
        arith_uint256 largest_difficulty_target;
        largest_difficulty_target.SetCompact(old_nbits);

        // !RCPU
        // Intermediate computation uses 512 bit integers to avoid potential overflow from chain parameters.
        // No overflow with default Bitcoin chain parameters so behaviour remains the same.
        arith_uint512 tmp = arith_uint512::from(largest_difficulty_target);
        tmp *= largest_timespan;
        tmp /= params.nPowTargetTimespan;
        if (tmp > arith_uint512::from(pow_limit)) {
            largest_difficulty_target = pow_limit; 
        } else {
            largest_difficulty_target = arith_uint256::from(tmp);
        }
        // !RCPU END

        // Round and then compare this new calculated value to what is
        // observed.
        arith_uint256 maximum_new_target;
        maximum_new_target.SetCompact(largest_difficulty_target.GetCompact());
        if (maximum_new_target < observed_new_target) return false;

        // Calculate the smallest difficulty value possible:
        arith_uint256 smallest_difficulty_target;
        smallest_difficulty_target.SetCompact(old_nbits);
        smallest_difficulty_target *= smallest_timespan;
        smallest_difficulty_target /= params.nPowTargetTimespan;

        if (smallest_difficulty_target > pow_limit) {
            smallest_difficulty_target = pow_limit;
        }

        // Round and then compare this new calculated value to what is
        // observed.
        arith_uint256 minimum_new_target;
        minimum_new_target.SetCompact(smallest_difficulty_target.GetCompact());
        if (minimum_new_target > observed_new_target) return false;
    } else if (old_nbits != new_nbits) {
        return false;
    }
    return true;
}

bool CheckProofOfWork(uint256 hash, unsigned int nBits, const Consensus::Params& params)
{
    bool fNegative;
    bool fOverflow;
    arith_uint256 bnTarget;

    bnTarget.SetCompact(nBits, &fNegative, &fOverflow);

    // Check range
    if (fNegative || bnTarget == 0 || fOverflow || bnTarget > UintToArith256(params.powLimit))
        return false;

    // Check proof of work matches claimed amount
    if (UintToArith256(hash) > bnTarget)
        return false;

    return true;
}

// !RCPU

// Seed string contains an epoch integer and is sha256d hashed to derive the seed hash (RandomX key).
static const char *RANDOMX_EPOCH_SEED_STRING = "RCPU/RandomX/Epoch/%d";

// Epoch is Unix time stamp in seconds divided by epoch duration in seconds.
uint32_t GetEpoch(uint32_t nTimestamp, uint32_t nDuration) {
    // Non-RandomX chains leave nRandomXEpochDuration at 0. Returning 0 is
    // safer than dividing by zero (getblocktemplate used to SIGFPE on
    // signet/Bitcoin-testnet before it was guarded as well).
    if (nDuration == 0) return 0;
    return nTimestamp / nDuration;
}

// Compute seed hash (the RandomX key) for an epoch. Applies sha256d to the seed string.
uint256 GetSeedHash(uint32_t nEpoch)
{
    std::string s = strprintf(RANDOMX_EPOCH_SEED_STRING, nEpoch);
    uint256 h1, h2;
    CSHA256().Write((const unsigned char*)s.data(), s.size()).Finalize(h1.begin());
    CSHA256().Write(h1.begin(), 32).Finalize(h2.begin());
    return h2;
}

// Create a VM in fast mode. Run this in a background thread as it can take a long time.
// Can be optimized by using multiple threads to init the dataset.
static void CreateFastVM(uint32_t nEpoch, RandomXCacheRef myCache)
{
    randomx_flags flags = randomx_get_flags();
    flags |= RANDOMX_FLAG_FULL_MEM;

    RandomXDatasetRef myDataset = nullptr;
    if (!cache_rx_dataset->try_get(nEpoch, myDataset)) {
        randomx_dataset* pDataset = randomx_alloc_dataset(flags);
        if (pDataset == nullptr) {
            LogPrintf("Error: randomx_alloc_dataset() failed\n");
            return;
        }

        const auto start{SteadyClock::now()};

        randomx_init_dataset(pDataset, myCache->cache, 0, randomx_dataset_item_count());
        RandomXDatasetRef newDataset = std::make_shared<RandomXDatasetWrapper>(pDataset);
        {
            LOCK(rx_caches_mutex);
            // Double-checked locking: another dataset builder thread may have
            // completed while we were initializing; reuse it and release ours.
            RandomXDatasetRef existing;
            if (cache_rx_dataset->try_get(nEpoch, existing)) {
                myDataset = existing;
            } else {
                cache_rx_dataset->insert(nEpoch, newDataset);
                myDataset = newDataset;
            }
        }

        LogPrintf("Created RandomX dataset: %.2fs\n", Ticks<SecondsDouble>(SteadyClock::now() - start));
    }

    if (!myDataset) {
        // Paranoia: never dereference a null dataset (defensive, P2 C-4).
        LogPrintf("Error: no RandomX dataset available for epoch %d\n", nEpoch);
        return;
    }

    randomx_vm* myVM = nullptr;
    myVM = randomx_create_vm(flags, NULL, myDataset->dataset);
    if (!myVM) {
        LogPrintf("Error: randomx_create_vm() failed\n");
        return;
    }

    {
        LOCK(rx_caches_mutex);
        // Double-checked locking: another fast VM builder may have won the race.
        RandomXVMRef existing;
        if (cache_rx_vm_fast->try_get(nEpoch, existing)) {
            randomx_destroy_vm(myVM); // drop the duplicate we just built
            return;
        }
        cache_rx_vm_fast->insert(nEpoch, std::make_shared<RandomXVMWrapper>(myVM, nullptr, myDataset));
    }
}

// Get VM for a given epoch, creating and caching if necessary.
static std::optional<RandomXVMRef> GetVM(int32_t nEpoch)
{
    // Initialize caches once with desired size
    static std::once_flag flag;
    std::call_once(flag, []() {
        int n = gArgs.GetIntArg("-randomxvmcachesize", DEFAULT_RANDOMX_VM_CACHE_SIZE);
        cache_rx_cache = std::make_shared<LRUCache<int32_t, RandomXCacheRef>>(n);
        cache_rx_vm_light = std::make_shared<LRUCache<int32_t, RandomXVMRef>>(n);
        cache_rx_vm_fast = std::make_shared<LRUCache<int32_t, RandomXVMRef>>(n);
        cache_rx_dataset = std::make_shared<LRUCache<int32_t, RandomXDatasetRef>>(n);
        LogPrintf("Created RandomX caches of size %d\n", n);
    });

    uint256 seedHash = GetSeedHash(nEpoch);

    // When IBD has finished, if fastmode is enabled, clear the light mode caches to trigger building fast mode vms.
    if (g_isIBDFinished) {
        static std::once_flag allowFlag;
        std::call_once(allowFlag, []() {
            if (gArgs.GetBoolArg("-randomxfastmode", DEFAULT_RANDOMX_FAST_MODE)) {
                LOCK(rx_caches_mutex);
                cache_rx_vm_light->clear();
                LogPrintf("RandomX fast mode enabled\n");
            }
        });
    }


    // If VM in fast mode is cached, return it first, due to faster performance than light mode
    RandomXVMRef vm;
    if (cache_rx_vm_fast->try_get(nEpoch, vm)) {
        return vm;
    } else if (cache_rx_vm_light->try_get(nEpoch, vm)) {
        return vm;
    }

    // No VM exists, so create light mode VM first and create fast mode VM in background thread.
    randomx_flags flags = randomx_get_flags();

    // Create randomx cache if required. The expensive cache init happens
    // OUTSIDE the global lock (P2 C-4); the lock only guards lookup and
    // insertion, using double-checked locking to avoid duplicate work.
    RandomXCacheRef myCache = nullptr;
    if (!cache_rx_cache->try_get(nEpoch, myCache)) {
        randomx_cache* pCache = randomx_alloc_cache(flags);
        if (!pCache) {
            LogPrintf("Error: randomx_alloc_cache() failed\n");
            return std::nullopt;
        }
        randomx_init_cache(pCache, seedHash.data(), seedHash.size());
        RandomXCacheRef newCache = std::make_shared<RandomXCacheWrapper>(pCache);
        {
            LOCK(rx_caches_mutex);
            // Double-checked locking: another thread may have inserted one while
            // we were initializing; reuse it and let ours be released.
            RandomXCacheRef existing;
            if (cache_rx_cache->try_get(nEpoch, existing)) {
                myCache = existing;
            } else {
                cache_rx_cache->insert(nEpoch, newCache); // store in LRU cache
                myCache = newCache;
            }
        }
    }

    // Create light VM using randomx cache. VM creation itself is not guarded by
    // the cache mutex (randomx_create_vm does not touch the caches); only the
    // insert takes the lock, again with double-checked locking.
    randomx_vm* myVM = randomx_create_vm(flags, myCache->cache, NULL);
    if (!myVM) {
        LogPrintf("Error: randomx_create_vm() failed\n");
        return std::nullopt;
    }

    RandomXVMRef vmRef = std::make_shared<RandomXVMWrapper>(myVM, myCache, nullptr);
    {
        LOCK(rx_caches_mutex);
        // Double-checked locking: another thread may have inserted a light VM
        // for this epoch while we were creating it; reuse that one.
        RandomXVMRef existing;
        if (cache_rx_vm_light->try_get(nEpoch, existing)) {
            return existing;
        }
        cache_rx_vm_light->insert(nEpoch, vmRef);
    }

    // When IBD has finished, allow background thread to create fast mode VM (can be disabled to reduce memory usage)
    if (g_isIBDFinished && gArgs.GetBoolArg("-randomxfastmode", DEFAULT_RANDOMX_FAST_MODE)) {
        try {
            std::thread t(CreateFastVM, nEpoch, myCache);
            LOCK(g_rx_threads_mutex);
            g_rx_threads.push_back(std::move(t));
        } catch (const std::system_error& e) {
            // Thread creation can fail under resource exhaustion. The light VM
            // above is already usable, so keep validating and just log it.
            LogPrintf("Error: could not start RandomX fast-VM thread for epoch %d: %s\n", nEpoch, e.what());
        }
    }

    return vmRef;
}

// Compute randomx commitment from block header. If inHash parameter is not provided, use hash from block header.
uint256 GetRandomXCommitment(const CBlockHeader& block, uint256 *inHash) {
uint256 rx_hash = inHash==nullptr ? block.hashRandomX : *inHash;
    char rx_cm[RANDOMX_HASH_SIZE];
    // RCPU: canonical serialization input (P1-1); hashRandomX nulled inside.
    const DataStream rx_input = SerializeRandomXHeader(block);
    randomx_calculate_commitment(rx_input.data(), rx_input.size(), rx_hash.data(), rx_cm);
    return uint256(std::vector<unsigned char>(rx_cm, rx_cm + sizeof(rx_cm)));
}

// RCPU M-6: replay the A2000 vector from contrib/devtools/rx_parity_gate.cpp
// against the linked RandomX library. The RCPU build is distinguished from a
// stock librandomx only by RANDOMX_ARGON_SALT in its custom_configuration.patch,
// which configure's AC_CHECK_LIB cannot detect. A mismatch means this node's
// PoW domain differs from the network, so fail at startup instead of silently
// rejecting every RandomX block.
bool RandomXParityCheck()
{
    const std::vector<unsigned char> input = ParseHex(
        "000000209cfcc00fb7cd9edcf11b731c2861a49265d5a72aebb3d97e98773c361a633a127e0b913e4dcf88c76686c72ea3f645e95971b1eaabff26f67b34117aa1a115a5d2fb9c6affd7081e60022b870000000000000000000000000000000000000000000000000000000000000000");
    const std::vector<unsigned char> seed = ParseHex(
        "169a4b98b46cdc27a8cb04d1c6049c535bce5c198472e646c2eaa3f47c53d583");
    if (input.size() != 112 || seed.size() != 32) return false;

    const uint256 expected_hash = uint256S("1a351ad5985948097a918c0a334420d20b3220d212d9dc2091f0eb57c739dd9b");
    const uint256 expected_commit = uint256S("000004fc216d42ca09da5c98fbd10d43ccb0c6911dfa2b8df22c5dabb9d02b90");

    randomx_flags flags = randomx_get_flags();
    randomx_cache* cache = randomx_alloc_cache(flags);
    if (cache == nullptr) {
        LogPrintf("RandomX parity: randomx_alloc_cache failed\n");
        return false;
    }
    randomx_init_cache(cache, seed.data(), seed.size());
    randomx_vm* vm = randomx_create_vm(flags, cache, nullptr);
    if (vm == nullptr) {
        randomx_release_cache(cache);
        LogPrintf("RandomX parity: randomx_create_vm failed\n");
        return false;
    }

    unsigned char hash[RANDOMX_HASH_SIZE];
    unsigned char commit[RANDOMX_HASH_SIZE];
    randomx_calculate_hash(vm, input.data(), input.size(), hash);
    randomx_calculate_commitment(input.data(), input.size(), expected_hash.begin(), commit);

    const bool ok = std::memcmp(hash, expected_hash.begin(), RANDOMX_HASH_SIZE) == 0 &&
                    std::memcmp(commit, expected_commit.begin(), RANDOMX_HASH_SIZE) == 0;

    randomx_destroy_vm(vm);
    randomx_release_cache(cache);
    return ok;
}


/**
 * Check the RandomX commitment value, derived from the block header, meets the desired target.
 *
 * @param[in] block The block header to verify or block header template to mine.
 * @param[in] params Consensus parameters
 * @param[in] verifyMode
 *            POW_VERIFY_COMMITMENT is 'light' verification. Only checks RandomX commitment meets target.
 *            POW_VERIFY_FULL is 'full' verification. Checks both RandomX hash and commitment values.
 *            POW_VERIFY_MINING calculates both RandomX hash and commitment values from block header template.
 * @param[out] outHash If the block is valid, return RandomX hash for the block. Optional, but required for POW_VERIFY_MINING.
 * @param[in] prevBlockTime Timestamp of the previous block, or 0 if unknown. When non-zero, the
 *            epoch is computed from min(block.nTime, prevBlockTime + MAX_FUTURE_BLOCK_TIME) so a
 *            miner cannot jump to an arbitrarily far-future epoch by setting an extreme nTime
 *            (which would force the node to build an extra RandomX dataset) -- P2 N-5.
 * @return True if the RandomX commitment value meets target. Set outHash parameter to RandomX hash value.
 */
bool CheckProofOfWorkRandomX(const CBlockHeader& block, const Consensus::Params& params, POWVerifyMode verifyMode, uint256 *outHash, uint32_t prevBlockTime)
{
    // Legacy chains continue to use original sha256d PoW
    if (!params.fPowRandomX) {
        return CheckProofOfWork(block.GetHash(), block.nBits, params);
    }

    // Genesis block: skip RandomX verification (hash was computed with different algorithm)
    if (block.hashPrevBlock.IsNull()) {
        if (outHash) *outHash = block.hashRandomX;
        return true;
    }

    unsigned int nBits = block.nBits;

    bool fNegative;
    bool fOverflow;
    arith_uint256 bnTarget;

    bnTarget.SetCompact(nBits, &fNegative, &fOverflow);

    // Check range
    if (fNegative || bnTarget == 0 || fOverflow || bnTarget > UintToArith256(params.powLimit)) {
        LogPrintf("Error: high-hash, proof of work failed: block=%s, hashRandomX=%s, nBits=0x%08x, target=%s, verifyMode=%d (target out of range)\n",
                  block.GetHash().GetHex(),
                  block.hashRandomX.GetHex(),
                  block.nBits,
                  bnTarget.GetHex(),
                  static_cast<int>(verifyMode));
        return false;
    }

    uint256 hashRandomX;
    bool fHashVerified = false;
    bool fCommitmentVerified = false;

    if (outHash == nullptr && verifyMode == POW_VERIFY_MINING) {
        throw std::runtime_error("mining requires outHash parameter");
    }

    // Do cheaper commitment verification first
    if (verifyMode != POW_VERIFY_MINING ) {
        if (block.hashRandomX.IsNull()) {
            LogPrintf("Error: high-hash, proof of work failed: block=%s, hashRandomX=<null>, nBits=0x%08x, target=%s, verifyMode=%d (missing commitment field; if this is an RCPU block the header was reconstructed without hashRandomX)\n",
                      block.GetHash().GetHex(),
                      block.nBits,
                      bnTarget.GetHex(),
                      static_cast<int>(verifyMode));
            return false;
        }
        if (UintToArith256(GetRandomXCommitment(block)) > bnTarget) {
            LogPrintf("Error: high-hash, proof of work failed: block=%s, hashRandomX=%s, commitment=%s, nBits=0x%08x, target=%s, verifyMode=%d, prevBlockTime=%u\n",
                      block.GetHash().GetHex(),
                      block.hashRandomX.GetHex(),
                      GetRandomXCommitment(block).GetHex(),
                      block.nBits,
                      bnTarget.GetHex(),
                      static_cast<int>(verifyMode),
                      prevBlockTime);
            return false;
        }
        hashRandomX = block.hashRandomX;
        fCommitmentVerified = true;
    }

    // Compute RandomX hash if necessary
    if (verifyMode == POW_VERIFY_FULL || verifyMode == POW_VERIFY_MINING) {
        // P2 N-5: clamp the timestamp used for epoch selection to
        // min(block.nTime, prevBlockTime + MAX_FUTURE_BLOCK_TIME) so a miner
        // cannot force the node to build a RandomX cache/dataset for an
        // arbitrarily far-future epoch by setting an extreme nTime (each minted
        // epoch triggers an expensive dataset initialization).
        uint32_t nEpochTime = block.nTime;
        if (prevBlockTime != 0) {
            nEpochTime = std::min<uint32_t>(block.nTime, prevBlockTime + static_cast<uint32_t>(MAX_FUTURE_BLOCK_TIME));
        }
        int32_t nEpoch = GetEpoch(nEpochTime, params.nRandomXEpochDuration);
        std::optional<RandomXVMRef> vmRef = GetVM(nEpoch);
        if (!vmRef) {
            LogPrintf("Error: Could not obtain VM for RandomX\n");
            return false;
        }

char rx_hash[RANDOMX_HASH_SIZE];

        // RCPU: canonical serialization input (P1-1); hashRandomX nulled inside.
        const DataStream rx_input = SerializeRandomXHeader(block);

        {
            AssertLockNotHeld((*vmRef)->m_hashing_mutex);
            LOCK((*vmRef)->m_hashing_mutex);
            randomx_calculate_hash((*vmRef)->vm, rx_input.data(), rx_input.size(), rx_hash);
        }

        // If not mining, compare hash in block header with our computed value
        if (verifyMode != POW_VERIFY_MINING) {
            if (memcmp(rx_hash, block.hashRandomX.begin(), RANDOMX_HASH_SIZE) != 0) {
                LogPrintf("Error: Possible spam. RandomX hash value in block [%s] != computed hash value [%s], target=%s, verifyMode=%d\n",
                    block.hashRandomX.GetHex(), uint256(std::vector<unsigned char>(rx_hash, rx_hash + RANDOMX_HASH_SIZE)).GetHex(),
                    bnTarget.GetHex(), static_cast<int>(verifyMode));
                return false;
            }
        }
        else {
            // If mining, randomx hash generated, so now check if commitment meets target
            hashRandomX = uint256(std::vector<unsigned char>(rx_hash, rx_hash + RANDOMX_HASH_SIZE));
            // !RCPU: In mining mode, always set the outHash even if commitment does not meet target.
            // Pool software needs the hash to verify share difficulty. The commitment check is done
            // by the caller (pool.js) using the returned commitment value.
            if (outHash != nullptr) {
                *outHash = hashRandomX;
            }
            if (UintToArith256(GetRandomXCommitment(block, &hashRandomX)) > bnTarget) {
                // Return false but outHash is already set above
                return false;
            }
            fCommitmentVerified = true;
        }
        fHashVerified = true;
    }

    // Sanity check logic. Never abort consensus validation on an invariant
    // violation: a malformed block (or a bug) must be rejected, not crash the
    // node, otherwise it becomes a remote denial-of-service vector.
    if (!((fHashVerified && fCommitmentVerified) ||
          (verifyMode == POW_VERIFY_COMMITMENT_ONLY && !fHashVerified && fCommitmentVerified))) {
        LogPrintf("Error: RandomX verification invariant violated (mode=%d, hash=%d, commitment=%d)\n",
                  static_cast<int>(verifyMode), fHashVerified, fCommitmentVerified);
        return false;
    }

    if (outHash != NULL) {
        *outHash = hashRandomX;
    }

    return true;
}

// !RCPU (dual-algo etchash)

std::optional<PowAlgo> GetPowAlgoForHeader(int64_t nHeight, int32_t nVersion, const Consensus::Params& params)
{
    if ((nVersion & BLOCK_VERSION_QHASH) == 0) {
        return PowAlgo::RandomX;
    }
    if (nHeight < 0) {
        // Height unknown: Etchash derives its epoch from the height, so the
        // verdict cannot be reached here.
        return std::nullopt;
    }
    if (nHeight < params.nDualAlgoActivationHeight) {
        // Below activation the bit is consensus-irrelevant: the block is a
        // RandomX block that happens to carry bit 30.
        return PowAlgo::RandomX;
    }
    return PowAlgo::Etchash;
}

int64_t GetEtchashEpoch(int64_t nHeight, const Consensus::Params& params)
{
    if (nHeight < 0 || nHeight < params.nDualAlgoActivationHeight) {
        return -1;
    }
    if (params.nEtchashEpochLength <= 0) {
        return -1;
    }
    return (nHeight - params.nDualAlgoActivationHeight) / params.nEtchashEpochLength;
}

uint256 GetEtchashSeedHash(int64_t nHeight, const Consensus::Params& params)
{
    const int64_t epoch = GetEtchashEpoch(nHeight, params);
    if (epoch < 0) {
        return uint256(); // pre-activation: no etchash seed
    }
    return etchash::SeedForEpoch(uint64_t(epoch));
}

namespace {

struct EtchashCacheEntry {
    uint64_t size{0};
    std::vector<uint32_t> words;
};

/** Shared light-verification caches, keyed by epoch. Capacity 4 covers the
 *  active epoch plus a few historical/reorg epochs. */
LRUCache<int64_t, std::shared_ptr<EtchashCacheEntry>> g_etchash_caches{4};

/** H-1: epoch -> generation state machine.
 *
 *  This mutex is deliberately NOT held while GenerateCache() runs. The previous
 *  implementation serialized every cache user (including callers asking for a
 *  completely different epoch) behind one global lock for the whole duration of
 *  a 16 MiB epoch build, so a single forged header for a cold epoch could stall
 *  all Etchash work, and the stall happened inside cs_main when the request came
 *  from block validation.
 *
 *  Lock order: this mutex may be held while taking the LRU's internal mutex
 *  (via try_get/insert), never the other way round.
 */
std::mutex g_etchash_cache_state_mutex;
std::condition_variable g_etchash_cache_state_cv;
/** Epochs some thread is currently building (single-flight). */
std::set<int64_t> g_etchash_cache_building;
/** Epochs a background prefetch worker has already been started for. */
std::set<int64_t> g_etchash_cache_prefetching;

/** H-1 instrumentation. Only ever read by the test hooks below; the build count
 *  is the quantity the anti-DoS property is stated in ("bounded by the number of
 *  distinct epochs, never by the number of verification requests"). */
std::atomic<uint64_t> g_etchash_cache_builds{0};
std::atomic<uint64_t> g_etchash_cache_disk_loads{0};
/** Active-chain tip epoch, updated by ConnectTip/IBD latch. -1 means unknown. */
std::atomic<int64_t> g_etchash_tip_epoch{-1};
/** Last epoch for which the on-disk cache directory was pruned. */
std::atomic<int64_t> g_etchash_last_pruned_epoch{-1};

/** H-1 entry gate: after IBD, only epochs near the active tip may populate the
 *  cache. A forged header/block for a distant historical or future epoch must
 *  not turn verification into a 16 MiB cache-build request. */
bool EtchashEpochOutsideTipWindow(int64_t epoch)
{
    if (!g_isIBDFinished.load(std::memory_order_relaxed)) return false;
    const int64_t tip_epoch = g_etchash_tip_epoch.load(std::memory_order_relaxed);
    if (tip_epoch < 0) return false;
    return epoch < tip_epoch - 1 || epoch > tip_epoch + 2;
}

/** Fixed on-disk format: magic, SHA-256 of the payload, payload. The checksum
 *  exists so a truncated or corrupted cache file is rebuilt instead of being
 *  trusted: a wrong cache would produce a wrong etchash verdict, i.e. a silent
 *  consensus split. */
constexpr char ETCHASH_CACHE_MAGIC[8] = {'R', 'C', 'P', 'U', 'E', 'C', '0', '2'};
constexpr size_t ETCHASH_CACHE_HEADER_SIZE = sizeof(ETCHASH_CACHE_MAGIC) + 32;

/** On-disk cache directory, or an empty path when the node has no datadir (unit
 *  tests, tools), in which case the cache is memory-only. */
fs::path EtchashCacheDir()
{
    const fs::path datadir = gArgs.GetDataDirNet();
    if (datadir.empty()) return {};
    return datadir / "etchash_cache";
}

fs::path EtchashCacheFile(int64_t epoch, const fs::path& cache_dir)
{
    if (cache_dir.empty()) return {};
    return cache_dir / fs::PathFromString(std::to_string(epoch) + ".bin");
}

/** Bound the on-disk cache set: keep current-1 .. current+2 epochs and remove
 *  older/future attacker-created epoch files. */
void PruneEtchashCacheDir(int64_t current_epoch, const fs::path& cache_dir)
{
    if (cache_dir.empty()) return;
    std::error_code ec;
    for (std::filesystem::directory_iterator it(cache_dir, ec), end; !ec && it != end; it.increment(ec)) {
        if (!it->is_regular_file(ec) || ec) {
            ec.clear();
            continue;
        }
        const std::string name = it->path().filename().string();
        if (name.size() <= 4 || name.compare(name.size() - 4, 4, ".bin") != 0) continue;
        const std::string stem = name.substr(0, name.size() - 4);
        char* endptr = nullptr;
        const long long parsed = std::strtoll(stem.c_str(), &endptr, 10);
        if (endptr == nullptr || *endptr != '\0') continue;
        if (parsed < current_epoch - 1 || parsed > current_epoch + 2) {
            fs::remove(it->path(), ec);
            ec.clear();
        }
    }
}

/** Load a persisted epoch cache. Any problem (missing, wrong size, bad magic,
 *  checksum mismatch, short read) returns false and the caller regenerates. */
bool LoadEtchashCacheFromDisk(int64_t epoch, uint64_t expected_size, std::vector<uint32_t>& words, const fs::path& cache_dir)
{
    const fs::path path = EtchashCacheFile(epoch, cache_dir);
    if (path.empty()) return false;
    std::error_code ec;
    if (!fs::exists(path)) return false;
    const uintmax_t on_disk = fs::file_size(path, ec);
    if (ec || on_disk != expected_size + ETCHASH_CACHE_HEADER_SIZE) return false;

    std::vector<unsigned char> raw(expected_size + ETCHASH_CACHE_HEADER_SIZE);
    FILE* file = fsbridge::fopen(path, "rb");
    if (file == nullptr) return false;
    const size_t nread = std::fread(raw.data(), 1, raw.size(), file);
    std::fclose(file);
    if (nread != raw.size()) return false;
    if (std::memcmp(raw.data(), ETCHASH_CACHE_MAGIC, sizeof(ETCHASH_CACHE_MAGIC)) != 0) return false;

    unsigned char epoch_le[8];
    WriteLE64(epoch_le, static_cast<uint64_t>(epoch));
    unsigned char digest[CSHA256::OUTPUT_SIZE];
    CSHA256().Write(reinterpret_cast<const unsigned char*>(ETCHASH_CACHE_MAGIC), sizeof(ETCHASH_CACHE_MAGIC))
        .Write(epoch_le, sizeof(epoch_le))
        .Write(raw.data() + ETCHASH_CACHE_HEADER_SIZE, expected_size)
        .Finalize(digest);
    if (std::memcmp(digest, raw.data() + sizeof(ETCHASH_CACHE_MAGIC), sizeof(digest)) != 0) return false;

    words.resize(expected_size / sizeof(uint32_t));
    std::memcpy(words.data(), raw.data() + ETCHASH_CACHE_HEADER_SIZE, expected_size);
    return true;
}

/** Persist an epoch cache. Best effort: a failure only costs a rebuild later.
 *  Called at most once per epoch (epochs are immutable), so the disk write is
 *  never repeated for the same data. */
void SaveEtchashCacheToDisk(int64_t epoch, const std::vector<uint32_t>& words, const fs::path& cache_dir)
{
    const fs::path path = EtchashCacheFile(epoch, cache_dir);
    if (path.empty()) return;
    std::error_code ec;
    fs::create_directories(path.parent_path());

    const size_t payload = words.size() * sizeof(uint32_t);
    std::vector<unsigned char> raw(ETCHASH_CACHE_HEADER_SIZE + payload);
    std::memcpy(raw.data(), ETCHASH_CACHE_MAGIC, sizeof(ETCHASH_CACHE_MAGIC));
    unsigned char epoch_le[8];
    WriteLE64(epoch_le, static_cast<uint64_t>(epoch));
    CSHA256().Write(reinterpret_cast<const unsigned char*>(ETCHASH_CACHE_MAGIC), sizeof(ETCHASH_CACHE_MAGIC))
        .Write(epoch_le, sizeof(epoch_le))
        .Write(reinterpret_cast<const unsigned char*>(words.data()), payload)
        .Finalize(raw.data() + sizeof(ETCHASH_CACHE_MAGIC));
    std::memcpy(raw.data() + ETCHASH_CACHE_HEADER_SIZE, words.data(), payload);

    fs::path tmp = path;
    tmp += ".tmp";
    FILE* file = fsbridge::fopen(tmp, "wb");
    if (file == nullptr) return;
    const size_t written = std::fwrite(raw.data(), 1, raw.size(), file);
    const bool flushed = std::fflush(file) == 0;
    const bool closed = std::fclose(file) == 0;
    if (!flushed || !closed || written != raw.size()) {
        fs::remove(tmp, ec);
        return;
    }
    fs::rename(tmp, path, ec);
    if (ec) fs::remove(tmp, ec);
}

std::shared_ptr<EtchashCacheEntry> GetEtchashCache(int64_t epoch, const uint256& seed, const fs::path& cache_dir)
{
    // Fast path: resident epoch, no state-machine involvement.
    {
        std::shared_ptr<EtchashCacheEntry> hit;
        if (g_etchash_caches.try_get(epoch, hit)) return hit;
    }

    {
        std::unique_lock<std::mutex> lock(g_etchash_cache_state_mutex);
        for (;;) {
            std::shared_ptr<EtchashCacheEntry> hit;
            if (g_etchash_caches.try_get(epoch, hit)) return hit;
            if (EtchashEpochOutsideTipWindow(epoch)) return nullptr;
            // Single-flight: exactly one thread builds an epoch; the rest wait
            // instead of duplicating a 16 MiB allocation and the CPU work.
            if (g_etchash_cache_building.insert(epoch).second) break;
            g_etchash_cache_state_cv.wait(lock);
        }
    }

    std::shared_ptr<EtchashCacheEntry> entry;
    try {
        entry = std::make_shared<EtchashCacheEntry>();
        entry->size = etchash::CalcCacheSize(uint64_t(epoch));
        if (LoadEtchashCacheFromDisk(epoch, entry->size, entry->words, cache_dir)) {
            g_etchash_cache_disk_loads.fetch_add(1, std::memory_order_relaxed);
        } else {
            const auto start{SteadyClock::now()};
            LogDebug(BCLog::VALIDATION, "etchash: generating verification cache for epoch %d (%u bytes)...\n",
                     epoch, entry->size);
            entry->words = etchash::GenerateCache(entry->size, seed);
            g_etchash_cache_builds.fetch_add(1, std::memory_order_relaxed);
            LogDebug(BCLog::VALIDATION, "etchash: epoch %d cache generated in %dms\n",
                     epoch, Ticks<std::chrono::milliseconds>(SteadyClock::now() - start));
            SaveEtchashCacheToDisk(epoch, entry->words, cache_dir);
        }
    } catch (...) {
        std::lock_guard<std::mutex> lock(g_etchash_cache_state_mutex);
        g_etchash_cache_building.erase(epoch);
        g_etchash_cache_state_cv.notify_all();
        return nullptr;
    }

    {
        std::lock_guard<std::mutex> lock(g_etchash_cache_state_mutex);
        g_etchash_caches.insert(epoch, entry);
        g_etchash_cache_building.erase(epoch);
    }
    g_etchash_cache_state_cv.notify_all();
    return entry;
}

bool EtchashCacheIsResident(int64_t epoch)
{
    std::shared_ptr<EtchashCacheEntry> hit;
    return g_etchash_caches.try_get(epoch, hit);
}

/** Start one background build for `epoch` unless it is already resident or a
 *  worker (build or prefetch) already covers it. */
void StartEtchashCachePrefetch(int64_t epoch, const uint256& seed, const fs::path& cache_dir)
{
    {
        std::lock_guard<std::mutex> lock(g_etchash_cache_state_mutex);
        if (g_etchash_cache_building.count(epoch) != 0) return;
        if (g_etchash_cache_prefetching.count(epoch) != 0) return;
        std::shared_ptr<EtchashCacheEntry> hit;
        if (g_etchash_caches.try_get(epoch, hit)) return;
        g_etchash_cache_prefetching.insert(epoch);
    }

    // Reuse the RandomX background-thread vector so Shutdown() joins this worker
    // too, before the static caches it touches are destroyed.
    try {
        LOCK(g_rx_threads_mutex);
        g_rx_threads.emplace_back([epoch, seed, cache_dir]() {
            try {
                GetEtchashCache(epoch, seed, cache_dir);
            } catch (...) {
                // Never let a background cache failure terminate the process.
                std::lock_guard<std::mutex> lock(g_etchash_cache_state_mutex);
                g_etchash_cache_building.erase(epoch);
                g_etchash_cache_state_cv.notify_all();
            }
            std::lock_guard<std::mutex> lock(g_etchash_cache_state_mutex);
            g_etchash_cache_prefetching.erase(epoch);
        });
    } catch (...) {
        std::lock_guard<std::mutex> lock(g_etchash_cache_state_mutex);
        g_etchash_cache_prefetching.erase(epoch);
        g_etchash_cache_state_cv.notify_all();
        LogPrintf("Error: could not start Etchash cache prefetch thread for epoch %d\n", epoch);
    }
}

} // namespace

void MaybePrefetchEtchashCache(int64_t nHeight, const Consensus::Params& params)
{
    const int64_t epoch = GetEtchashEpoch(nHeight, params);
    if (epoch < 0) return;
    g_etchash_tip_epoch.store(epoch, std::memory_order_relaxed);
    const fs::path cache_dir = EtchashCacheDir();
    if (g_etchash_last_pruned_epoch.exchange(epoch, std::memory_order_relaxed) != epoch) {
        PruneEtchashCacheDir(epoch, cache_dir);
    }

    // The tip epoch is what the next block will be verified against. After a
    // restart it is cold; build it in the background now so the next block does
    // not have to generate it inside cs_main.
    if (!EtchashCacheIsResident(epoch)) {
        StartEtchashCachePrefetch(epoch, etchash::SeedForEpoch(uint64_t(epoch)), cache_dir);
    }

    // Pre-build the next epoch before the boundary so the hand-over never runs
    // on the verification path.
    constexpr int64_t PREFETCH_DISTANCE{500};
    if (params.nEtchashEpochLength <= 0) return;
    const int64_t offset = (nHeight - params.nDualAlgoActivationHeight) % params.nEtchashEpochLength;
    if (params.nEtchashEpochLength - offset > PREFETCH_DISTANCE) return;
    const int64_t next_epoch = epoch + 1;
    if (EtchashCacheIsResident(next_epoch)) return;
    StartEtchashCachePrefetch(next_epoch, etchash::SeedForEpoch(uint64_t(next_epoch)), cache_dir);
}

void ClearEtchashCacheForTest()
{
    {
        std::lock_guard<std::mutex> lock(g_etchash_cache_state_mutex);
        g_etchash_caches.clear();
        g_etchash_cache_building.clear();
        g_etchash_cache_prefetching.clear();
    }
    g_etchash_cache_state_cv.notify_all();
}

void ResetEtchashCacheStatsForTest()
{
    g_etchash_cache_builds.store(0, std::memory_order_relaxed);
    g_etchash_cache_disk_loads.store(0, std::memory_order_relaxed);
}

uint64_t EtchashCacheBuildCountForTest()
{
    return g_etchash_cache_builds.load(std::memory_order_relaxed);
}

uint64_t EtchashCacheDiskLoadCountForTest()
{
    return g_etchash_cache_disk_loads.load(std::memory_order_relaxed);
}

void SetEtchashTipEpochForTest(int64_t epoch)
{
    g_etchash_tip_epoch.store(epoch, std::memory_order_relaxed);
}

/**
 * RCPU dual-algo: verify an Etchash (ECIP-1099, light verification) block.
 *
 * Input domain: the same canonical 112-byte header serialization used for
 * RandomX (SerializeRandomXHeader, hashRandomX nulled). header_hash is
 * Keccak256 of those bytes (original Keccak, not SHA3). The 64-bit nonce is
 * the block's 32-bit nNonce zero-extended (4B LE || 4B zero). The etchash
 * result (keccak256(seed64 || digest)) is stored in the header's hashRandomX
 * field, reused from the other algorithms (the nVersion BLOCK_VERSION_QHASH
 * bit selects this verifier).
 *
 * The epoch is height-driven: epoch = (nHeight - nDualAlgoActivationHeight) /
 * nEtchashEpochLength. Light verification walks the shared per-epoch cache
 * via generateDatasetItem; no full DAG is materialized.
 */
bool CheckProofOfWorkEtchash(const CBlockHeader& block, int64_t nHeight, const Consensus::Params& params, POWVerifyMode verifyMode, uint256 *outHash, bool* out_cache_unavailable)
{
    if (out_cache_unavailable) *out_cache_unavailable = false;

    // Genesis block: skip verification (mirrors the RandomX path).
    if (block.hashPrevBlock.IsNull()) {
        if (outHash) *outHash = block.hashRandomX;
        return true;
    }

    bool fNegative;
    bool fOverflow;
    arith_uint256 bnTarget;

    bnTarget.SetCompact(block.nBits, &fNegative, &fOverflow);

    // Check range
    if (fNegative || bnTarget == 0 || fOverflow || bnTarget > UintToArith256(params.powLimit)) {
        LogPrintf("Error: high-hash, proof of work failed: block=%s, nBits=0x%08x (target out of range)\n",
                  block.GetHash().GetHex(), block.nBits);
        return false;
    }

    const int64_t epoch = GetEtchashEpoch(nHeight, params);
    if (epoch < 0) {
        // Pre-activation (or unknown height): etchash verification is not
        // defined. Dispatch layers must not route such blocks here.
        LogPrintf("Error: etchash verification requested for block=%s at height %d before activation height %d\n",
                  block.GetHash().GetHex(), nHeight, params.nDualAlgoActivationHeight);
        return false;
    }

    if (verifyMode == POW_VERIFY_COMMITMENT_ONLY) {
        // Cheap context-free pre-check (the analogue of the RandomX commitment
        // check): only verify that the claimed result satisfies the target.
        // Etchash has no separate commitment, so the expensive hashimoto-light
        // recomputation is skipped here. P2P headers instead run FULL once in
        // HasValidProofOfWork and once in ProcessNewBlockHeaders; both calls
        // are outside cs_main. Other callers choose the mode appropriate to
        // their context and must not treat this target-only check as PoW.
        if (block.hashRandomX.IsNull()) {
            LogPrintf("Error: proof of work failed: etchash block=%s has null hashRandomX field\n",
                      block.GetHash().GetHex());
            return false;
        }
        if (nHeight >= params.nEtchashBigEndianHeight) {
            // P2-7: the claim is compared big-endian, matching the full path.
            uint256 big_endian_claim;
            std::reverse_copy(block.hashRandomX.begin(), block.hashRandomX.end(), big_endian_claim.begin());
            return UintToArith256(big_endian_claim) <= bnTarget;
        }
        return UintToArith256(block.hashRandomX) <= bnTarget;
    }

    // The claimed result can be checked against the target before allocating
    // or generating the epoch cache. Reject an obviously over-target claim
    // without paying the cache-generation cost.
    if (verifyMode == POW_VERIFY_FULL) {
        if (block.hashRandomX.IsNull()) {
            return false;
        }
        if (nHeight >= params.nEtchashBigEndianHeight) {
            uint256 big_endian_claim;
            std::reverse_copy(block.hashRandomX.begin(), block.hashRandomX.end(), big_endian_claim.begin());
            if (UintToArith256(big_endian_claim) > bnTarget) {
                return false;
            }
        } else if (UintToArith256(block.hashRandomX) > bnTarget) {
            return false;
        }
    }

    const uint256 seed = etchash::SeedForEpoch(uint64_t(epoch));
    std::shared_ptr<EtchashCacheEntry> cache = GetEtchashCache(epoch, seed, EtchashCacheDir());
    if (!cache) {
        if (out_cache_unavailable) *out_cache_unavailable = true;
        return false;
    }

    // hashimotoLight's row count is derived from the full-DAG size, not the
    // cache size (see etchash::CalcDatasetSize). Passing cache->size here
    // would make `rows` far too small and break consensus.
    const uint64_t dataset_size = etchash::CalcDatasetSize(uint64_t(epoch));

    // Etchash hash domain (standard Ethash semantics, pre-activation change):
    // the 32-byte header hash MUST NOT depend on the nonce. The nonce is passed
    // to hashimoto separately as nonce8 = nNonce (4B LE) || 4 zero bytes, so
    // off-the-shelf GPU miners (ethminer / lolMiner / T-Rex via an eth-proxy)
    // can keep their header hash constant while varying the nonce.
    //
    // Before this change the nonce was part of the serialized header, which
    // made header_hash change for every nonce and made every stock Ethash
    // kernel unusable. No Etchash block exists yet on any chain, so this is a
    // pre-activation rule change, not a fork.
    CBlockHeader etchash_header = block;
    etchash_header.nNonce = 0;
    const DataStream input = SerializeRandomXHeader(etchash_header);
    unsigned char header_hash[32];
    Keccak256((const unsigned char*)input.data(), input.size(), header_hash);

    // nonce8 = nNonce (4B LE) || 4 zero bytes -> zero-extended uint64
    const uint64_t nonce = uint64_t(block.nNonce);

    unsigned char digest[32], result[32];
    etchash::HashimotoLight(dataset_size, cache->words, header_hash, nonce, digest, result);
    uint256 result256;
    std::memcpy(result256.begin(), result, 32);

    // Mining mode: always expose the computed result (pool share validation),
    // mirroring CheckProofOfWorkRandomX semantics.
    if (outHash != nullptr) {
        *outHash = result256;
    }

    if (verifyMode != POW_VERIFY_MINING) {
        if (block.hashRandomX.IsNull()) {
            LogPrintf("Error: proof of work failed: etchash block=%s has null hashRandomX field\n",
                      block.GetHash().GetHex());
            return false;
        }
        if (result256 != block.hashRandomX) {
            LogPrintf("Error: Possible spam. etchash value in block [%s] != computed [%s]\n",
                      block.hashRandomX.GetHex(), result256.GetHex());
            return false;
        }
    }

    if (nHeight >= params.nEtchashBigEndianHeight) {
        // P2-7: standard Etchash (geth/ethminer) treats the 32-byte hashimoto
        // result as a big-endian 256-bit number. uint256 stores bytes in the
        // reverse order, so reverse once into a temporary before converting.
        uint256 big_endian_result;
        std::reverse_copy(result, result + 32, big_endian_result.begin());
        if (UintToArith256(big_endian_result) > bnTarget) {
            return false;
        }
    } else if (UintToArith256(result256) > bnTarget) {
        return false;
    }

    return true;
}

namespace {
/** Unit-test and tool processes do not call Shutdown(); join any Etchash
 *  prefetch workers before the static caches they use are destroyed. */
struct EtchashPrefetchThreadJoinGuard {
    ~EtchashPrefetchThreadJoinGuard() { StopRandomXThreads(); }
};
EtchashPrefetchThreadJoinGuard g_etchash_prefetch_thread_join_guard;
} // namespace

// !RCPU END
