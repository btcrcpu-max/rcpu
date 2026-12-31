// Copyright (c) 2010 Satoshi Nakamoto
// Copyright (c) 2009-2021 The Bitcoin Core developers
// Copyright (c) 2024-2026 The RCPU developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <kernel/chainparams.h>

#include <chainparamsseeds.h>
#include <consensus/amount.h>
#include <consensus/merkle.h>
#include <consensus/params.h>
#include <hash.h>
#include <kernel/messagestartchars.h>
#include <logging.h>
#include <primitives/block.h>
#include <primitives/confidential.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <streams.h>
#include <uint256.h>
#include <util/chaintype.h>
#include <util/strencodings.h>

#include <algorithm>
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <limits>
#include <type_traits>

static CBlock CreateGenesisBlock(const char* pszTimestamp, const CScript& genesisOutputScript, uint32_t nTime, uint32_t nNonce, uint32_t nBits, int32_t nVersion, const CAmount& genesisReward)
{
    CMutableTransaction txNew;
    txNew.nVersion = 1;
    txNew.vin.resize(1);
    txNew.vout.resize(1);
    txNew.vin[0].scriptSig = CScript() << 486604799 << CScriptNum(4) << std::vector<unsigned char>((const unsigned char*)pszTimestamp, (const unsigned char*)pszTimestamp + strlen(pszTimestamp));
    txNew.vout[0].nValue = genesisReward;
    txNew.vout[0].scriptPubKey = genesisOutputScript;

    CBlock genesis;
    genesis.nTime    = nTime;
    genesis.nBits    = nBits;
    genesis.nNonce   = nNonce;
    genesis.nVersion = nVersion;
    genesis.vtx.push_back(MakeTransactionRef(std::move(txNew)));
    genesis.hashPrevBlock.SetNull();
    genesis.hashMerkleRoot = BlockMerkleRoot(genesis);
    return genesis;
}

/**
 * Build the genesis block. Note that the output of its generation
 * transaction cannot be spent since it did not originally exist in the
 * database.
 *
 * CBlock(hash=000000000019d6, ver=1, hashPrevBlock=00000000000000, hashMerkleRoot=4a5e1e, nTime=1231006505, nBits=1d00ffff, nNonce=2083236893, vtx=1)
 *   CTransaction(hash=4a5e1e, ver=1, vin.size=1, vout.size=1, nLockTime=0)
 *     CTxIn(COutPoint(000000, -1), coinbase 04ffff001d0104455468652054696d65732030332f4a616e2f32303039204368616e63656c6c6f72206f6e206272696e6b206f66207365636f6e64206261696c6f757420666f722062616e6b73)
 *     CTxOut(nValue=50.00000000, scriptPubKey=0x5F1DF16B2B704C8A578D0B)
 *   vMerkleTree: 4a5e1e
 */
static CBlock CreateGenesisBlock(uint32_t nTime, uint32_t nNonce, uint32_t nBits, int32_t nVersion, const CAmount& genesisReward)
{
    const char* pszTimestamp = "The Times 03/Jan/2009 Chancellor on brink of second bailout for banks";
    const CScript genesisOutputScript = CScript() << ParseHex("04678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5f") << OP_CHECKSIG;
    return CreateGenesisBlock(pszTimestamp, genesisOutputScript, nTime, nNonce, nBits, nVersion, genesisReward);
}

/**
 * Signet: test network with an additional consensus parameter (see BIP325).
 */
class SigNetParams : public CChainParams {
public:
    explicit SigNetParams(const SigNetOptions& options)
    {
        std::vector<uint8_t> bin;
        vSeeds.clear();

        if (!options.challenge) {
            bin = ParseHex("512103ad5e0edad18cb1f0fc0d28a3d4f1f3e445640337489abb10404f2d1e086be430210359ef5021964fe22d6f8e05b2463c9540ce96883fe3b278760f048f5189f2e6c452ae");

            consensus.nMinimumChainWork = uint256S("0x00000000000000000000000000000000000000000000000000000206e86f08e8");
            consensus.defaultAssumeValid = uint256S("0x0000000870f15246ba23c16e370a7ffb1fc8a3dcf8cb4492882ed4b0e3d4cd26"); // 180000
            m_assumed_blockchain_size = 1;
            m_assumed_chain_state_size = 0;
            chainTxData = ChainTxData{
                // Data from RPC: getchaintxstats 4096 0000000870f15246ba23c16e370a7ffb1fc8a3dcf8cb4492882ed4b0e3d4cd26
                .nTime    = 1706331472,
                .nTxCount = 2425380,
                .dTxRate  = 0.008277759863833788,
            };
        } else {
            bin = *options.challenge;
            consensus.nMinimumChainWork = uint256{};
            consensus.defaultAssumeValid = uint256{};
            m_assumed_blockchain_size = 0;
            m_assumed_chain_state_size = 0;
            chainTxData = ChainTxData{
                0,
                0,
                0,
            };
            LogPrintf("Signet with challenge %s\n", HexStr(bin));
        }

        if (options.seeds) {
            vSeeds = *options.seeds;
        }

        m_chain_type = ChainType::SIGNET;
        consensus.signet_blocks = true;
        consensus.signet_challenge.assign(bin.begin(), bin.end());
        consensus.nSubsidyHalvingInterval = 210000; // RCPU: 2 years with 5min blocks
        consensus.BIP34Height = 1;
        consensus.BIP34Hash = uint256{};
        consensus.BIP65Height = 1;
        consensus.BIP66Height = 1;
        consensus.CSVHeight = 1;
        consensus.SegwitHeight = 1;
        consensus.nPowTargetTimespan = 14 * 24 * 60 * 60; // two weeks
        consensus.nPowTargetSpacing = 5 * 60; // RCPU: 5 minutes
        consensus.fPowAllowMinDifficultyBlocks = false;
        consensus.fPowNoRetargeting = false;
        consensus.nRuleChangeActivationThreshold = 3629; // 90% of 4032 (ceil, >= 90%)
        consensus.nMinerConfirmationWindow = 4032; // nPowTargetTimespan / nPowTargetSpacing (5 min blocks)
        consensus.MinBIP9WarningHeight = 0;
        consensus.powLimit = uint256S("00000377ae000000000000000000000000000000000000000000000000000000");
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].bit = 28;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nStartTime = Consensus::BIP9Deployment::NEVER_ACTIVE;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].min_activation_height = 0; // No activation delay

        // Activation of Taproot (BIPs 340-342)
        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].bit = 2;
        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].nStartTime = Consensus::BIP9Deployment::ALWAYS_ACTIVE;
        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;
        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].min_activation_height = 0; // No activation delay

        // message start is defined as the first 4 bytes of the sha256d of the block script
        HashWriter h{};
        h << consensus.signet_challenge;
        uint256 hash = h.GetHash();
        std::copy_n(hash.begin(), 4, pchMessageStart.begin());

        nDefaultPort = 39965;
        nPruneAfterHeight = 1000;

        g_isRandomX = false; // !RCPU: layout of THIS chain before hashing genesis
        genesis = CreateGenesisBlock(1598918400, 52613770, 0x1e0377ae, 1, 50 * COIN);
        consensus.hashGenesisBlock = genesis.GetHash();
        assert(consensus.hashGenesisBlock == uint256S("0x00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6"));
        assert(genesis.hashMerkleRoot == uint256S("0x4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b"));

        vFixedSeeds.clear();

        m_assumeutxo_data = {
            {
                .height = 160'000,
                .hash_serialized = AssumeutxoHash{uint256S("0xfe0a44309b74d6b5883d246cb419c6221bcccf0b308c9b59b7d70783dbdf928a")},
                .nChainTx = 2289496,
                .blockhash = uint256S("0x0000003ca3c99aff040f2563c2ad8f8ec88bd0fd6b8f0895cfaf1ef90353a62c")
            }
        };

        base58Prefixes[PUBKEY_ADDRESS] = std::vector<unsigned char>(1,111);
        base58Prefixes[SCRIPT_ADDRESS] = std::vector<unsigned char>(1,196);
        base58Prefixes[SECRET_KEY] =     std::vector<unsigned char>(1,239);
        base58Prefixes[EXT_PUBLIC_KEY] = {0x04, 0x35, 0x87, 0xCF};
        base58Prefixes[EXT_SECRET_KEY] = {0x04, 0x35, 0x83, 0x94};

        bech32_hrp = "tb";

        fDefaultConsistencyChecks = false;
        m_is_mockable_chain = false;
    }
};

std::unique_ptr<const CChainParams> CChainParams::SigNet(const SigNetOptions& options)
{
    return std::make_unique<const SigNetParams>(options);
}

// !RCPU

// Compute block hash over entire header (including RandomX fields) even if global flag is not set
static uint256 GetHashOfRcpuGenesisBlock(const CBlock& genesis) {
    // RCPU (P1-1): canonical 112-byte serialization domain. Byte-identical to
    // the legacy raw-memory header layout (see static_asserts in
    // primitives/block.h), so genesis hashes are unchanged.
    const CBlockHeader& hdr = genesis;
    DataStream ss{};
    ss << hdr.nVersion << hdr.hashPrevBlock << hdr.hashMerkleRoot << hdr.nTime << hdr.nBits << hdr.nNonce << hdr.hashRandomX;
    unsigned char hash[32];
    CHash256().Write({UCharCast(ss.data()), ss.size()}).Finalize(hash);
    return uint256(hash);
}

static CBlock CreateRcpuGenesisBlock(uint32_t nTime, uint32_t nNonce, uint32_t nBits, int32_t nVersion, const CAmount& genesisReward, const char* pszTimestampMsg = nullptr)
{
    // Frozen mainnet coinbase string. Do not edit.
    // Launch date is nTime (1788566400), not this text.
    const char* pszTimestamp = pszTimestampMsg ? pszTimestampMsg : "22/Feb/2024 S&P 5087.03 @elonmusk 1760819426688115087 Congrats";
    const CScript genesisOutputScript = CScript() << ParseHex("04678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5f") << OP_CHECKSIG;
    return CreateGenesisBlock(pszTimestamp, genesisOutputScript, nTime, nNonce, nBits, nVersion, genesisReward);
}

/**
 * Main network on which people trade goods and services.
 */
class CRcpuMainParams : public CChainParams {
public:
    CRcpuMainParams() {
        m_chain_type = ChainType::RCPUMAIN;
        consensus.signet_blocks = false;
        consensus.signet_challenge.clear();
        consensus.nSubsidyHalvingInterval = 210000; // RCPU: 2 years with 5min blocks
        consensus.BIP34Height = 1; // Always active unless overridden
        consensus.BIP34Hash = uint256();
        consensus.BIP65Height = 1;  // Always active unless overridden
        consensus.BIP66Height = 1;  // Always active unless overridden
        consensus.CSVHeight = 1;    // Always active unless overridden
        consensus.SegwitHeight = 0; // Always active unless overridden
        consensus.MinBIP9WarningHeight = 0;
        consensus.powLimit = uint256S("00003ffffc000000000000000000000000000000000000000000000000000000");
        consensus.nPowTargetTimespan = 14 * 24 * 60 * 60; // two weeks
        consensus.nPowTargetSpacing = 5 * 60; // RCPU: 5 minutes
        consensus.fPowAllowMinDifficultyBlocks = false;
        consensus.fPowNoRetargeting = false;
        consensus.nRuleChangeActivationThreshold = 3629; // 90% of 4032 (ceil, >= 90%)
        consensus.nMinerConfirmationWindow = 4032; // nPowTargetTimespan / nPowTargetSpacing (5 min blocks)
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].bit = 28;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nStartTime = Consensus::BIP9Deployment::NEVER_ACTIVE;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].min_activation_height = 0; // No activation delay

        // Deployment of Taproot (BIPs 340-342)
        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].bit = 2;
        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].nStartTime = Consensus::BIP9Deployment::ALWAYS_ACTIVE;
        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;
        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].min_activation_height = 0; // No activation delay

        consensus.nMinimumChainWork = uint256S("00000000000000000000000000000000000000000000000000016e29b399f1fe");  // height 32316 (2026-12-01)
        consensus.defaultAssumeValid = uint256S("7875c770f1b6cf3582304ade02f589dce5d49f89c01d9a3cea1cd844cbf5e8fe");  // height 32316

        // The half life for the ASERT DAA. For every (nASERTHalfLife) seconds behind schedule the blockchain gets,
        // difficulty is cut in half. Doubled if blocks are ahead of schedule.
        // Two days
        consensus.nASERTHalfLife = 2 * 24 * 60 * 60;  // Two days
        consensus.nASERTActivationHeight = 0;  // RCPU: activate ASERT from genesis
        consensus.asertAnchorParams = Consensus::Params::ASERTAnchor{
            0,            // anchor block height (genesis)
            0x1e3ffffc,   // anchor block nBits
            1788566400,   // anchor block prev timestamp (2026-09-05)
        };

        /**
         * The message start string is designed to be unlikely to occur in normal data.
         * The characters are rarely used upper ASCII, not valid as UTF-8, and produce
         * a large 32-bit integer with any alignment.
         */
        pchMessageStart[0] = 0x52;  // R
        pchMessageStart[1] = 0x43;  // C
        pchMessageStart[2] = 0x50;  // P
        pchMessageStart[3] = 0x55;  // U
        nDefaultPort = 7227;
        nPruneAfterHeight = 100000;
        m_assumed_blockchain_size = 0;
        m_assumed_chain_state_size = 0;

consensus.fPowRandomX = true;
        consensus.nRandomXEpochDuration = 7 * 24 * 60 * 60;     // one week
        // !RCPU (dual-algo): free competition (RandomX + second algorithm) from height 21000.
        // Each algorithm independently targets a 10-minute spacing; with both
        // active the combined cadence stays close to the current 5 minutes.
        consensus.nDualAlgoActivationHeight = 21000;
        consensus.nDualAlgoTargetSpacing = 10 * 60;
        // H-1: re-anchor an algorithm whose last block is older than 12h,
        // discarding banked lateness and allowing at most an 8x one-step drop.
        // Activates at height 29909 (tip 27893 + 2016; ~2026-11-22 at the
        // combined ~5-minute cadence). This is a
        // hard fork: all nodes/pools must upgrade before this height.
        consensus.nDualAlgoLatenessFixHeight = 29909;
        consensus.nDualAlgoReanchorGap = 12 * 60 * 60;
        consensus.nDualAlgoMaxDrop = 8;
        // POW-02: scheduled at 31939 (tip 29923 on 2026-11-24 + 2016 blocks,
        // ~2026-12-01 at the ~5-minute cadence, earlier if the recent ~2-minute
        // cadence holds). The rule is active from this height, so every
        // node/pool must upgrade before it. Do not move this height once the
        // release ships; pick a new one for a later release instead.
        consensus.nDualAlgoNeverMinedFixHeight = 31939;
        // !RCPU (dual-algo etchash): the bit-30 algorithm is Etchash (ECIP-1099
        // light verification). Epoch length 6000 blocks: with both algorithms
        // mining, ~20.8 days per epoch at the combined ~5-minute cadence
        // (6000 × 5 min); a single algorithm alone would take ~41.7 days.
        consensus.nEtchashEpochLength = 6000;
        // P2-7: Etchash activates at 21000; use standard big-endian result
        // comparison from the first Etchash block so external geth/ethminer
        // miners interoperate.
        consensus.nEtchashBigEndianHeight = 21000;
        consensus.nCTActivationHeight = 0;  // RCPU: Confidential Transactions active from genesis
        // RCPU hardening (P1-2): soft-fork ban of legacy path-A (plaintext-nonce)
        // CT nonce encoding. Only outputs in blocks at or above this height are
        // rejected; already-mined path-A UTXOs remain spendable.
        // Computed at 2026-10-01 from live tip (10732) + 2016 ≈ 7 days notice.
        // Recompute on release day if tip has moved: H = TIP + 2016.
        consensus.nBanPathAHeight = 12748;
        // RCPU audit 2026-11-08: M-1 (strict CT nonce) and M-2 (explicit zero)
        // are consensus changes. Frozen at 25,310 + 2016 = 27,326; the later
        // observed tip 25,385 leaves ~1,941 blocks (~6.7 days, indicative
        // activation 2026-11-15). Recompute on release day if tip moves:
        // H = final_tip + 2016.
        consensus.nCTStrictRulesHeight = 27326;
        // PQ schedule: H=40000 (tip at schedule time was 33177; about 24 days
        // at the current ~5-minute block cadence). CT freezes at H; ECDSA gets
        // a 105120-block window (about 365 days at 5-minute spacing, not two
        // years), so ECDSA freezes at 145120.
        // This is a hard deadline: if the ML-DSA audit or wallet work is not
        // ready, move H forward before the chain reaches it.
        consensus.nPQActivationHeight = 40000;
        // Transparent PQ M-of-N script activation; initial planning target.
        consensus.nPQMultisigHeight = 90000;
        consensus.nCTSunsetHeight = 40000;
        consensus.nECDSASunsetHeight = 145120;
        // PQ CT version 4 is not scheduled on mainnet. Its STARK/FRI soundness
        // is capped by the 64-bit Goldilocks field, so mainnet will not
        // activate this proof system. Keep the transparent ML-DSA-65 path at
        // 40000; v4 remains available on testnet/regtest for history and
        // research. A future 128-bit proof system (v5) requires its own
        // consensus rules, review and activation height. Every node must
        // upgrade before 40000 because v2.0.10 and earlier still activate v4.
        consensus.nPQCTActivationHeight = std::numeric_limits<int>::max();
        // Mainnet v5 activates at 100000 under the Route A conditional
        // internal GO recorded 2026-12-31. This is not a formal proof or an
        // external audit: the random-oracle model, dual-proof independence,
        // AIR/FRI analysis and ZK residual risk are explicitly accepted in
        // doc/pqct-v5-h2-conditional-go-2026-12-31.md. Testnet v5 remains at
        // 40000. Every node running v2.5.1 or older still activates v5 at
        // 60000 and must upgrade before that height.
        consensus.nPQCTV5ActivationHeight = 100000;
        // RCPU (P1-1): canonical hash domain is byte-identical to the live
        // raw-memory domain (static_asserts in primitives/block.h), so no
        // consensus change occurs at this height; it is the versioning guard
        // for future header-layout changes. NOT WIRED: nothing consumes this
        // value today (see consensus/params.h), changing it has no effect.
        // RCPU mainnet only. Consensus values below are frozen for this
        // release; change them only with a versioned hardening PR.
        // Genesis coinbase text is a frozen artifact (2024 news string).
        // Canonical launch timestamp is genesis.nTime = 1788566400.
        g_isRandomX = true; // !RCPU: 112-byte RCPU header from genesis on
        // M-10: confidential transactions are a consensus rule on this chain.
        // Set here as well as in CreateChainParams() so direct constructors
        // (standalone tools, tests, kernel users) never default to CT-off.
        g_con_elementsmode = true;
        genesis = CreateRcpuGenesisBlock(1788566400, 20076863, 0x1e3ffffc, 1, 50 * COIN);
        genesis.hashRandomX = uint256S("33c450e0152826e3a8948b01464cf9182344a1544b3ddcf6153dd04b62938d01");
        consensus.hashGenesisBlock = GetHashOfRcpuGenesisBlock(genesis);
        assert(consensus.hashGenesisBlock == uint256S("8f8128ffccc36d188eabd7846dea187d23cba18cbb45cc16d62ec9b8ac2af8e8"));
        assert(genesis.hashMerkleRoot == uint256S("2f7b90fafd8247ee73d213d49699fcfe12a37c608f1d9d1c06f10e43cb6426c6"));

        vFixedSeeds.assign(std::begin(chainparams_seed_main), std::end(chainparams_seed_main));  // Hardcoded mainnet seed IPs

        vSeeds.emplace_back("seed1.rcpu.top");        // s3 38.55.199.177
        vSeeds.emplace_back("seed2.rcpu.top");        // s1 207.57.129.188
        vSeeds.emplace_back("seed3.rcpu.top");        // s2 38.147.171.29
        // vSeeds are DNS hints, not consensus.

        base58Prefixes[PUBKEY_ADDRESS] = std::vector<unsigned char>(1,0);
        base58Prefixes[SCRIPT_ADDRESS] = std::vector<unsigned char>(1,5);
        base58Prefixes[SECRET_KEY] =     std::vector<unsigned char>(1,128);
        base58Prefixes[EXT_PUBLIC_KEY] = {0x04, 0x88, 0xB2, 0x1E};
        base58Prefixes[EXT_SECRET_KEY] = {0x04, 0x88, 0xAD, 0xE4};
        // Base58 prefixes are inherited from the Bitcoin template for
        // encoder compatibility. Mainnet rejects legacy addresses;
        // only bech32 HRP "rcpu" is valid.

bech32_hrp = "rcpu";
        confidential_bech32_hrp = "rcpux";

        fDefaultConsistencyChecks = false;
        m_is_mockable_chain = false;

        checkpointData = {
            {
                {    0, uint256S("8f8128ffccc36d188eabd7846dea187d23cba18cbb45cc16d62ec9b8ac2af8e8")},
            }
        };

        m_assumeutxo_data = {
        };

// genesis placeholder, NOT used for consensus. Fill from a synced
        // node with: getchaintxstats 4096 <checkpoint_or_tip_hash>. Do not
        // invent values.
        chainTxData = ChainTxData{
            // Data from RPC: getchaintxstats 4096 ab9e930cdac3c43d437e9a74adfb0b967e785cf11ac334bb8516cfaa6b7437ac
            // (block 21000, 2026-11-02, dual-algo activation block).
            .nTime    = 1793589823,
            .nTxCount = 28604,
            .dTxRate  = 0.004603644006385125,
        };
    }
};

/**
 * Testnet: public test network which is reset from time to time.
 */
class CRcpuTestNetParams : public CChainParams {
public:
    CRcpuTestNetParams() {
        m_chain_type = ChainType::RCPUTESTNET;
        consensus.signet_blocks = false;
        consensus.signet_challenge.clear();
        consensus.nSubsidyHalvingInterval = 210000; // RCPU: 2 years with 5min blocks
        consensus.BIP34Height = 1; // Always active unless overridden
        consensus.BIP34Hash = uint256();
        consensus.BIP65Height = 1;  // Always active unless overridden
        consensus.BIP66Height = 1;  // Always active unless overridden
        consensus.CSVHeight = 1;    // Always active unless overridden
        consensus.SegwitHeight = 0; // Always active unless overridden
        consensus.MinBIP9WarningHeight = 0;
        consensus.powLimit = uint256S("00007fffff000000000000000000000000000000000000000000000000000000");
        consensus.nPowTargetTimespan = 14 * 24 * 60 * 60; // two weeks
        consensus.nPowTargetSpacing = 5 * 60; // RCPU: 5 minutes
        consensus.fPowAllowMinDifficultyBlocks = true;
        consensus.fPowNoRetargeting = false;
        consensus.nRuleChangeActivationThreshold = 3024; // 75% of 4032
        consensus.nMinerConfirmationWindow = 4032; // nPowTargetTimespan / nPowTargetSpacing (5 min blocks)

        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].bit = 28;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nStartTime = Consensus::BIP9Deployment::NEVER_ACTIVE;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].min_activation_height = 0; // No activation delay

        // Deployment of Taproot (BIPs 340-342)
        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].bit = 2;
        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].nStartTime = Consensus::BIP9Deployment::ALWAYS_ACTIVE;
        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;
        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].min_activation_height = 0; // No activation delay

        consensus.nMinimumChainWork = uint256{};
        consensus.defaultAssumeValid = uint256{};

        // The half life for the ASERT DAA. For every (nASERTHalfLife) seconds behind schedule the blockchain gets,
        // difficulty is cut in half. Doubled if blocks are ahead of schedule.
        // Two days
        consensus.nASERTHalfLife = 2 * 24 * 60 * 60;
        consensus.nASERTActivationHeight = 301;
        consensus.asertAnchorParams = Consensus::Params::ASERTAnchor{
            280,          // anchor block height
            0x1e7fffff,   // anchor block nBits
            1714191827,   // anchor block previous block timestamp
        };

        pchMessageStart[0] = 0x0c;
        pchMessageStart[1] = 0x12;
        pchMessageStart[2] = 0x0a;
        pchMessageStart[3] = 0x08;
        nDefaultPort = 19965;
        nPruneAfterHeight = 1000;
        m_assumed_blockchain_size = 0;
        m_assumed_chain_state_size = 0;

consensus.fPowRandomX = true;
        consensus.nRandomXEpochDuration = 7 * 24 * 60 * 60;     // one week
        // !RCPU (dual-algo): testnet mirrors mainnet activation height so the
        // dual-algo rules are exercised on a public network first.
        consensus.nDualAlgoActivationHeight = 21000;
        consensus.nDualAlgoTargetSpacing = 10 * 60;
        // H-1: shares the mainnet activation height so both networks switch the
        // rule at the same block. This means testnet does NOT exercise the fix
        // ahead of mainnet; do not read an earlier activation into this value.
        consensus.nDualAlgoLatenessFixHeight = 29909;
        consensus.nDualAlgoReanchorGap = 12 * 60 * 60;
        consensus.nDualAlgoMaxDrop = 8;
        // POW-02: scheduled together with mainnet (same release, same height).
        // Testnet's tip is lower, so the rule activates later there; that is
        // expected for a shared height and is not a testnet rehearsal.
        consensus.nDualAlgoNeverMinedFixHeight = 31939;
        // !RCPU (dual-algo etchash): testnet mirrors mainnet etchash params.
        consensus.nEtchashEpochLength = 6000;
        // P2-7: same standard big-endian rule as mainnet.
        consensus.nEtchashBigEndianHeight = 21000;
        consensus.nCTActivationHeight = 0;  // Testnet: CT always active
        // RCPU hardening (P1-2): ban path-A plaintext nonces early on testnet
        // so the soft-fork rule is exercised well before mainnet deployment.
        consensus.nBanPathAHeight = 0;  // testnet: active from genesis height
        // RCPU audit 2026-11-08: exercise the stricter CT rules on testnet
        // from genesis; mainnet uses a scheduled height.
        consensus.nCTStrictRulesHeight = 0;
        // Provisional testnet schedule: PQ/CT at 35000, ECDSA ten thousand
        // blocks later. Testnet runs ahead of mainnet (40000); if its tip is
        // already at or above this height, move it forward before release.
        consensus.nPQActivationHeight = 35000;
        consensus.nPQMultisigHeight = 50000;
        consensus.nCTSunsetHeight = 35000;
        consensus.nECDSASunsetHeight = 45000;
        // PQ CT v4 activates at the testnet PQ/CT-sunset height.
        consensus.nPQCTActivationHeight = 35000;
        // PQ CT v5 transaction format rehearsal height (selected 2026-12-19;
        // testnet tip was 37124, so activation is about ten days away).
        consensus.nPQCTV5ActivationHeight = 40000;
        // RCPU (P1-1): testnet uses the canonical 112-byte hash domain from
        // genesis height (byte-identical to the legacy domain).
        g_isRandomX = true; // !RCPU: 112-byte RCPU header from genesis on
        // M-10: confidential transactions are a consensus rule on this chain.
        // Set here as well as in CreateChainParams() so direct constructors
        // (standalone tools, tests, kernel users) never default to CT-off.
        g_con_elementsmode = true;
        genesis = CreateRcpuGenesisBlock(1708750000, 1, 0x1e7fffff, 1, 50 * COIN, "22/Feb/2024 RCPU Testnet Genesis - Independent Chain");
        genesis.hashRandomX = uint256{};
        consensus.hashGenesisBlock = GetHashOfRcpuGenesisBlock(genesis);
        assert(consensus.hashGenesisBlock == uint256S("d7852e66ed86b4591c2efc00513c8a8badefec20f9792353c2710c691abe15e6"));

        vFixedSeeds.clear();
        vSeeds.clear();

        base58Prefixes[PUBKEY_ADDRESS] = std::vector<unsigned char>(1,111);
        base58Prefixes[SCRIPT_ADDRESS] = std::vector<unsigned char>(1,196);
        base58Prefixes[SECRET_KEY] =     std::vector<unsigned char>(1,239);
        base58Prefixes[EXT_PUBLIC_KEY] = {0x04, 0x35, 0x87, 0xCF};
        base58Prefixes[EXT_SECRET_KEY] = {0x04, 0x35, 0x83, 0x94};

bech32_hrp = "trcpu";
        confidential_bech32_hrp = "trcpux";

        fDefaultConsistencyChecks = false;
        m_is_mockable_chain = false;

        checkpointData = {
        };

        m_assumeutxo_data = {
        };

        chainTxData = ChainTxData{
            0,
            0,
            0
        };
    }
};

/**
 * Regression test: intended for private networks only. Has minimal difficulty to ensure that
 * blocks can be found instantly.
 */
class CRcpuRegTestParams : public CChainParams
{
public:
    explicit CRcpuRegTestParams(const RegTestOptions& opts)
    {
        m_chain_type = ChainType::RCPUREGTEST;
        consensus.signet_blocks = false;
        consensus.signet_challenge.clear();
        consensus.nSubsidyHalvingInterval = 150;
        consensus.BIP34Height = 1; // Always active unless overridden
        consensus.BIP34Hash = uint256();
        consensus.BIP65Height = 1;  // Always active unless overridden
        consensus.BIP66Height = 1;  // Always active unless overridden
        consensus.CSVHeight = 1;    // Always active unless overridden
        consensus.SegwitHeight = 0; // Always active unless overridden
        consensus.MinBIP9WarningHeight = 0;
        consensus.powLimit = uint256S("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
        consensus.nPowTargetTimespan = 14 * 24 * 60 * 60; // two weeks
        consensus.nPowTargetSpacing = 5 * 60; // RCPU: 5 minutes
        consensus.fPowAllowMinDifficultyBlocks = true;
        consensus.fPowNoRetargeting = true;
        consensus.nRuleChangeActivationThreshold = 108; // 75% for testchains
        consensus.nMinerConfirmationWindow = 144; // Faster than normal for regtest (144 instead of 2016)

        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].bit = 28;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nStartTime = 0;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].min_activation_height = 0; // No activation delay

        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].bit = 2;
        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].nStartTime = Consensus::BIP9Deployment::ALWAYS_ACTIVE;
        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;
        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].min_activation_height = 0; // No activation delay

        consensus.nMinimumChainWork = uint256{};
        consensus.defaultAssumeValid = uint256{};

        pchMessageStart[0] = 0xfb;
        pchMessageStart[1] = 0xc0;
        pchMessageStart[2] = 0xb6;
        pchMessageStart[3] = 0xdb;
        nDefaultPort = 18444;
        nPruneAfterHeight = opts.fastprune ? 100 : 1000;
        m_assumed_blockchain_size = 0;
        m_assumed_chain_state_size = 0;

        for (const auto& [dep, height] : opts.activation_heights) {
            switch (dep) {
            case Consensus::BuriedDeployment::DEPLOYMENT_SEGWIT:
                consensus.SegwitHeight = int{height};
                break;
            case Consensus::BuriedDeployment::DEPLOYMENT_HEIGHTINCB:
                consensus.BIP34Height = int{height};
                break;
            case Consensus::BuriedDeployment::DEPLOYMENT_DERSIG:
                consensus.BIP66Height = int{height};
                break;
            case Consensus::BuriedDeployment::DEPLOYMENT_CLTV:
                consensus.BIP65Height = int{height};
                break;
            case Consensus::BuriedDeployment::DEPLOYMENT_CSV:
                consensus.CSVHeight = int{height};
                break;
            }
        }

        for (const auto& [deployment_pos, version_bits_params] : opts.version_bits_parameters) {
            consensus.vDeployments[deployment_pos].nStartTime = version_bits_params.start_time;
            consensus.vDeployments[deployment_pos].nTimeout = version_bits_params.timeout;
            consensus.vDeployments[deployment_pos].min_activation_height = version_bits_params.min_activation_height;
        }

        consensus.fPowRandomX = true;
        // RCPU audit 2026-11-08: exercise the strict CT rules in regtest from
        // genesis; mainnet schedules them at nCTStrictRulesHeight.
        consensus.nCTStrictRulesHeight = 0;
        // PQ test schedule: only regtest activates. Mainnet/testnet remain
        // INT_MAX until the ML-DSA audit and ecosystem upgrade.
        consensus.nPQActivationHeight = 500;
        consensus.nPQMultisigHeight = 600;
        consensus.nCTSunsetHeight = 500;
        consensus.nECDSASunsetHeight = 600;
        // PQ CT v4 test activation at the regtest PQ/CT-sunset height.
        consensus.nPQCTActivationHeight = 500;
        // Regtest rehearsal only: v5 proof format becomes mandatory after v4.
        // Mainnet/testnet remain unscheduled.
        consensus.nPQCTV5ActivationHeight = 600;
        consensus.nRandomXEpochDuration = 24 * 60 * 60;     // one day
        // !RCPU (dual-algo): regtest activates dual-algo early (height 150) so
        // unit and functional tests exercise both algorithms. Difficulty is
        // constant (fPowNoRetargeting) and trivially minable.
        consensus.nDualAlgoActivationHeight = 150;
        consensus.nDualAlgoTargetSpacing = 10 * 60;
        // H-1: active immediately on regtest (unit tests build custom params
        // with fPowNoRetargeting=false to exercise the re-anchor path).
        consensus.nDualAlgoLatenessFixHeight = 0;
        consensus.nDualAlgoReanchorGap = 60 * 60;
        consensus.nDualAlgoMaxDrop = 8;
        // POW-02: active from the first post-activation block on regtest so
        // functional tests can drive the never-mined resume path.
        consensus.nDualAlgoNeverMinedFixHeight = 0;
        // !RCPU (dual-algo etchash): regtest uses a tiny epoch (10 blocks) so
        // functional tests cross multiple epoch boundaries cheaply.
        consensus.nEtchashEpochLength = 10;
        consensus.nEtchashBigEndianHeight = 0; // tests exercise standard geth ordering
        g_isRandomX = true; // !RCPU: 112-byte RCPU header from genesis on
        // M-10: confidential transactions are a consensus rule on this chain.
        // Set here as well as in CreateChainParams() so direct constructors
        // (standalone tools, tests, kernel users) never default to CT-off.
        g_con_elementsmode = true;
        genesis = CreateRcpuGenesisBlock(1296688602, 1, 0x207fffff, 1, 50 * COIN);
        genesis.hashRandomX = uint256S("0x177a9deba97f0dae00a6bf55e03671ec6bce7051d6a5054db49237598b803f93");
        consensus.hashGenesisBlock = GetHashOfRcpuGenesisBlock(genesis);
        assert(consensus.hashGenesisBlock == uint256S("fc0a929579bf03d869a81439c7488e8c76e2ad68c4bbf5e84d0bbffcac542ba0"));
        assert(genesis.hashMerkleRoot == uint256S("2f7b90fafd8247ee73d213d49699fcfe12a37c608f1d9d1c06f10e43cb6426c6"));

        vFixedSeeds.clear(); //!< Regtest mode doesn't have any fixed seeds.
        vSeeds.clear();
        vSeeds.emplace_back("dummySeed.invalid.");

        fDefaultConsistencyChecks = true;
        m_is_mockable_chain = true;

        checkpointData = {
        };

        m_assumeutxo_data = {
        };

        chainTxData = ChainTxData{
            0,
            0,
            0
        };

        base58Prefixes[PUBKEY_ADDRESS] = std::vector<unsigned char>(1,111);
        base58Prefixes[SCRIPT_ADDRESS] = std::vector<unsigned char>(1,196);
        base58Prefixes[SECRET_KEY] =     std::vector<unsigned char>(1,239);
        base58Prefixes[EXT_PUBLIC_KEY] = {0x04, 0x35, 0x87, 0xCF};
        base58Prefixes[EXT_SECRET_KEY] = {0x04, 0x35, 0x83, 0x94};

bech32_hrp = "rrcpu";
        confidential_bech32_hrp = "rrcpux";
    }
};

std::unique_ptr<const CChainParams> CChainParams::RcpuRegTest(const RegTestOptions& options)
{
    return std::make_unique<const CRcpuRegTestParams>(options);
}

std::unique_ptr<const CChainParams> CChainParams::RcpuTestNet()
{
    return std::make_unique<const CRcpuTestNetParams>();
}

std::unique_ptr<const CChainParams> CChainParams::RcpuMain()
{
    return std::make_unique<const CRcpuMainParams>();
}

// !RCPU END
