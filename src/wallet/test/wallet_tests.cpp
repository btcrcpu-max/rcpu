// Copyright (c) 2012-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <wallet/wallet.h>

#include <pq/mldsa65/mldsa65.h>
#include <pq/mlkem768/mlkem768.h>
#include <pq/pq_keyfile.h>
#include <pqct/address.h>
#include <pqct/commitment.h>
#include <pqct/note.h>
#include <pqct/note_key.h>

extern "C" {
#include <pq/mldsa65/api.h>
}

#include <future>
#include <memory>
#include <stdint.h>
#include <vector>

#include <addresstype.h>
#include <coins.h>
#include <consensus/tx_check.h>
#include <consensus/validation.h>
#include <interfaces/chain.h>
#include <policy/policy.h>
#include <key_io.h>
#include <node/blockstorage.h>
#include <policy/policy.h>
#include <rpc/server.h>
#include <script/solver.h>
#include <streams.h>
#include <test/util/logging.h>
#include <test/util/random.h>
#include <test/util/setup_common.h>
#include <util/translation.h>
#include <validation.h>
#include <validationinterface.h>
#include <wallet/coincontrol.h>
#include <wallet/context.h>
#include <wallet/receive.h>
#include <wallet/spend.h>
#include <wallet/test/util.h>
#include <wallet/test/wallet_test_fixture.h>

#include <boost/test/unit_test.hpp>
#include <univalue.h>

using node::MAX_BLOCKFILE_SIZE;

// RCPU pays 50 RCPU for the genesis block and 5,000 RCPU from height 1 on, so
// tests must derive the per-block reward from the schedule instead of
// assuming Bitcoin's 50 COIN.
static CAmount MinedBlockSubsidy(const ChainstateManager& chainman)
{
    return GetBlockSubsidy(/*nHeight=*/1, chainman.GetParams().GetConsensus());
}

namespace wallet {
RPCHelpMan importmulti();
RPCHelpMan dumpwallet();
RPCHelpMan importwallet();

// Ensure that fee levels defined in the wallet are at least as high
// as the default levels for node policy.
static_assert(DEFAULT_TRANSACTION_MINFEE >= DEFAULT_MIN_RELAY_TX_FEE, "wallet minimum fee is smaller than default relay fee");
static_assert(WALLET_INCREMENTAL_RELAY_FEE >= DEFAULT_INCREMENTAL_RELAY_FEE, "wallet incremental fee is smaller than default incremental relay fee");

BOOST_FIXTURE_TEST_SUITE(wallet_tests, WalletTestingSetup)

static CMutableTransaction TestSimpleSpend(const CTransaction& from, uint32_t index, const CKey& key, const CScript& pubkey)
{
    CMutableTransaction mtx;
    mtx.vout.emplace_back(from.vout[index].nValue.GetAmount() - DEFAULT_TRANSACTION_MAXFEE, pubkey);
    mtx.vin.push_back({CTxIn{from.GetHash(), index}});
    FillableSigningProvider keystore;
    keystore.AddKey(key);
    std::map<COutPoint, Coin> coins;
    coins[mtx.vin[0].prevout].out = from.vout[index];
    std::map<int, bilingual_str> input_errors;
    BOOST_CHECK(SignTransaction(mtx, &keystore, coins, SIGHASH_ALL, input_errors));
    return mtx;
}

static void AddKey(CWallet& wallet, const CKey& key)
{
    LOCK(wallet.cs_wallet);
    FlatSigningProvider provider;
    std::string error;
    std::unique_ptr<Descriptor> desc = Parse("combo(" + EncodeSecret(key) + ")", provider, error, /* require_checksum=*/ false);
    assert(desc);
    WalletDescriptor w_desc(std::move(desc), 0, 0, 1, 1);
    if (!wallet.AddWalletDescriptor(w_desc, provider, "", false)) assert(false);
}

BOOST_FIXTURE_TEST_CASE(scan_for_wallet_transactions, TestChain100Setup)
{
    // Cap last block file size, and mine new block in a new block file.
    CBlockIndex* oldTip = WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain().Tip());
    WITH_LOCK(::cs_main, m_node.chainman->m_blockman.GetBlockFileInfo(oldTip->GetBlockPos().nFile)->nSize = MAX_BLOCKFILE_SIZE);
    CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));
    CBlockIndex* newTip = WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain().Tip());

    // Verify ScanForWalletTransactions fails to read an unknown start block.
    {
        CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
        {
            LOCK(wallet.cs_wallet);
            LOCK(Assert(m_node.chainman)->GetMutex());
            wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
            wallet.SetLastBlockProcessed(m_node.chainman->ActiveChain().Height(), m_node.chainman->ActiveChain().Tip()->GetBlockHash());
        }
        AddKey(wallet, coinbaseKey);
        WalletRescanReserver reserver(wallet);
        reserver.reserve();
        CWallet::ScanResult result = wallet.ScanForWalletTransactions(/*start_block=*/{}, /*start_height=*/0, /*max_height=*/{}, reserver, /*fUpdate=*/false, /*save_progress=*/false);
        BOOST_CHECK_EQUAL(result.status, CWallet::ScanResult::FAILURE);
        BOOST_CHECK(result.last_failed_block.IsNull());
        BOOST_CHECK(result.last_scanned_block.IsNull());
        BOOST_CHECK(!result.last_scanned_height);
        BOOST_CHECK_EQUAL(GetBalance(wallet).m_mine_immature, 0);
    }

    // Verify ScanForWalletTransactions picks up transactions in both the old
    // and new block files.
    {
        CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
        {
            LOCK(wallet.cs_wallet);
            LOCK(Assert(m_node.chainman)->GetMutex());
            wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
            wallet.SetLastBlockProcessed(m_node.chainman->ActiveChain().Height(), m_node.chainman->ActiveChain().Tip()->GetBlockHash());
        }
        AddKey(wallet, coinbaseKey);
        WalletRescanReserver reserver(wallet);
        std::chrono::steady_clock::time_point fake_time;
        reserver.setNow([&] { fake_time += 60s; return fake_time; });
        reserver.reserve();

        {
            CBlockLocator locator;
            BOOST_CHECK(!WalletBatch{wallet.GetDatabase()}.ReadBestBlock(locator));
            BOOST_CHECK(locator.IsNull());
        }

        CWallet::ScanResult result = wallet.ScanForWalletTransactions(/*start_block=*/oldTip->GetBlockHash(), /*start_height=*/oldTip->nHeight, /*max_height=*/{}, reserver, /*fUpdate=*/false, /*save_progress=*/true);
        BOOST_CHECK_EQUAL(result.status, CWallet::ScanResult::SUCCESS);
        BOOST_CHECK(result.last_failed_block.IsNull());
        BOOST_CHECK_EQUAL(result.last_scanned_block, newTip->GetBlockHash());
        BOOST_CHECK_EQUAL(*result.last_scanned_height, newTip->nHeight);
        BOOST_CHECK_EQUAL(GetBalance(wallet).m_mine_immature, 2 * MinedBlockSubsidy(*m_node.chainman));

        {
            CBlockLocator locator;
            BOOST_CHECK(WalletBatch{wallet.GetDatabase()}.ReadBestBlock(locator));
            BOOST_CHECK(!locator.IsNull());
        }
    }

    // Prune the older block file.
    int file_number;
    {
        LOCK(cs_main);
        file_number = oldTip->GetBlockPos().nFile;
        Assert(m_node.chainman)->m_blockman.PruneOneBlockFile(file_number);
    }
    m_node.chainman->m_blockman.UnlinkPrunedFiles({file_number});

    // Verify ScanForWalletTransactions only picks transactions in the new block
    // file.
    {
        CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
        {
            LOCK(wallet.cs_wallet);
            LOCK(Assert(m_node.chainman)->GetMutex());
            wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
            wallet.SetLastBlockProcessed(m_node.chainman->ActiveChain().Height(), m_node.chainman->ActiveChain().Tip()->GetBlockHash());
        }
        AddKey(wallet, coinbaseKey);
        WalletRescanReserver reserver(wallet);
        reserver.reserve();
        CWallet::ScanResult result = wallet.ScanForWalletTransactions(/*start_block=*/oldTip->GetBlockHash(), /*start_height=*/oldTip->nHeight, /*max_height=*/{}, reserver, /*fUpdate=*/false, /*save_progress=*/false);
        BOOST_CHECK_EQUAL(result.status, CWallet::ScanResult::FAILURE);
        BOOST_CHECK_EQUAL(result.last_failed_block, oldTip->GetBlockHash());
        BOOST_CHECK_EQUAL(result.last_scanned_block, newTip->GetBlockHash());
        BOOST_CHECK_EQUAL(*result.last_scanned_height, newTip->nHeight);
        BOOST_CHECK_EQUAL(GetBalance(wallet).m_mine_immature, MinedBlockSubsidy(*m_node.chainman));
    }

    // Prune the remaining block file.
    {
        LOCK(cs_main);
        file_number = newTip->GetBlockPos().nFile;
        Assert(m_node.chainman)->m_blockman.PruneOneBlockFile(file_number);
    }
    m_node.chainman->m_blockman.UnlinkPrunedFiles({file_number});

    // Verify ScanForWalletTransactions scans no blocks.
    {
        CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
        {
            LOCK(wallet.cs_wallet);
            LOCK(Assert(m_node.chainman)->GetMutex());
            wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
            wallet.SetLastBlockProcessed(m_node.chainman->ActiveChain().Height(), m_node.chainman->ActiveChain().Tip()->GetBlockHash());
        }
        AddKey(wallet, coinbaseKey);
        WalletRescanReserver reserver(wallet);
        reserver.reserve();
        CWallet::ScanResult result = wallet.ScanForWalletTransactions(/*start_block=*/oldTip->GetBlockHash(), /*start_height=*/oldTip->nHeight, /*max_height=*/{}, reserver, /*fUpdate=*/false, /*save_progress=*/false);
        BOOST_CHECK_EQUAL(result.status, CWallet::ScanResult::FAILURE);
        BOOST_CHECK_EQUAL(result.last_failed_block, newTip->GetBlockHash());
        BOOST_CHECK(result.last_scanned_block.IsNull());
        BOOST_CHECK(!result.last_scanned_height);
        BOOST_CHECK_EQUAL(GetBalance(wallet).m_mine_immature, 0);
    }
}

BOOST_FIXTURE_TEST_CASE(importmulti_rescan, TestChain100Setup)
{
    // Cap last block file size, and mine new block in a new block file.
    CBlockIndex* oldTip = WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain().Tip());
    WITH_LOCK(::cs_main, m_node.chainman->m_blockman.GetBlockFileInfo(oldTip->GetBlockPos().nFile)->nSize = MAX_BLOCKFILE_SIZE);
    CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));
    CBlockIndex* newTip = WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain().Tip());

    // Prune the older block file.
    int file_number;
    {
        LOCK(cs_main);
        file_number = oldTip->GetBlockPos().nFile;
        Assert(m_node.chainman)->m_blockman.PruneOneBlockFile(file_number);
    }
    m_node.chainman->m_blockman.UnlinkPrunedFiles({file_number});

    // Verify importmulti RPC returns failure for a key whose creation time is
    // before the missing block, and success for a key whose creation time is
    // after.
    {
        const std::shared_ptr<CWallet> wallet = std::make_shared<CWallet>(m_node.chain.get(), "", CreateMockableWalletDatabase());
        wallet->SetupLegacyScriptPubKeyMan();
        WITH_LOCK(wallet->cs_wallet, wallet->SetLastBlockProcessed(newTip->nHeight, newTip->GetBlockHash()));
        WalletContext context;
        context.args = &m_args;
        AddWallet(context, wallet);
        UniValue keys;
        keys.setArray();
        UniValue key;
        key.setObject();
        key.pushKV("scriptPubKey", HexStr(GetScriptForRawPubKey(coinbaseKey.GetPubKey())));
        key.pushKV("timestamp", 0);
        key.pushKV("internal", UniValue(true));
        keys.push_back(key);
        key.clear();
        key.setObject();
        CKey futureKey = GenerateRandomKey();
        key.pushKV("scriptPubKey", HexStr(GetScriptForRawPubKey(futureKey.GetPubKey())));
        key.pushKV("timestamp", newTip->GetBlockTimeMax() + TIMESTAMP_WINDOW + 1);
        key.pushKV("internal", UniValue(true));
        keys.push_back(key);
        JSONRPCRequest request;
        request.context = &context;
        request.params.setArray();
        request.params.push_back(keys);

        UniValue response = importmulti().HandleRequest(request);
        BOOST_CHECK_EQUAL(response.write(),
            strprintf("[{\"success\":false,\"error\":{\"code\":-1,\"message\":\"Rescan failed for key with creation "
                      "timestamp %d. There was an error reading a block from time %d, which is after or within %d "
                      "seconds of key creation, and could contain transactions pertaining to the key. As a result, "
                      "transactions and coins using this key may not appear in the wallet. This error could be caused "
                      "by pruning or data corruption (see bitcoind log for details) and could be dealt with by "
                      "downloading and rescanning the relevant blocks (see -reindex option and rescanblockchain "
                      "RPC).\"}},{\"success\":true}]",
                              0, oldTip->GetBlockTimeMax(), TIMESTAMP_WINDOW));
        RemoveWallet(context, wallet, /* load_on_start= */ std::nullopt);
    }
}

// Verify importwallet RPC starts rescan at earliest block with timestamp
// greater or equal than key birthday. Previously there was a bug where
// importwallet RPC would start the scan at the latest block with timestamp less
// than or equal to key birthday.
BOOST_FIXTURE_TEST_CASE(importwallet_rescan, TestChain100Setup)
{
    // Create two blocks with same timestamp to verify that importwallet rescan
    // will pick up both blocks, not just the first.
    const int64_t BLOCK_TIME = WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain().Tip()->GetBlockTimeMax() + 5);
    SetMockTime(BLOCK_TIME);
    m_coinbase_txns.emplace_back(CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey())).vtx[0]);
    m_coinbase_txns.emplace_back(CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey())).vtx[0]);

    // Set key birthday to block time increased by the timestamp window, so
    // rescan will start at the block time.
    const int64_t KEY_TIME = BLOCK_TIME + TIMESTAMP_WINDOW;
    SetMockTime(KEY_TIME);
    m_coinbase_txns.emplace_back(CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey())).vtx[0]);

    std::string backup_file = fs::PathToString(m_args.GetDataDirNet() / "wallet.backup");

    // Import key into wallet and call dumpwallet to create backup file.
    {
        WalletContext context;
        context.args = &m_args;
        const std::shared_ptr<CWallet> wallet = std::make_shared<CWallet>(m_node.chain.get(), "", CreateMockableWalletDatabase());
        {
            auto spk_man = wallet->GetOrCreateLegacyScriptPubKeyMan();
            LOCK2(wallet->cs_wallet, spk_man->cs_KeyStore);
            spk_man->mapKeyMetadata[coinbaseKey.GetPubKey().GetID()].nCreateTime = KEY_TIME;
            spk_man->AddKeyPubKey(coinbaseKey, coinbaseKey.GetPubKey());

            AddWallet(context, wallet);
            LOCK(Assert(m_node.chainman)->GetMutex());
            wallet->SetLastBlockProcessed(m_node.chainman->ActiveChain().Height(), m_node.chainman->ActiveChain().Tip()->GetBlockHash());
        }
        JSONRPCRequest request;
        request.context = &context;
        request.params.setArray();
        request.params.push_back(backup_file);

        wallet::dumpwallet().HandleRequest(request);
        RemoveWallet(context, wallet, /* load_on_start= */ std::nullopt);
    }

    // Call importwallet RPC and verify all blocks with timestamps >= BLOCK_TIME
    // were scanned, and no prior blocks were scanned.
    {
        const std::shared_ptr<CWallet> wallet = std::make_shared<CWallet>(m_node.chain.get(), "", CreateMockableWalletDatabase());
        LOCK(wallet->cs_wallet);
        wallet->SetupLegacyScriptPubKeyMan();

        WalletContext context;
        context.args = &m_args;
        JSONRPCRequest request;
        request.context = &context;
        request.params.setArray();
        request.params.push_back(backup_file);
        AddWallet(context, wallet);
        LOCK(Assert(m_node.chainman)->GetMutex());
        wallet->SetLastBlockProcessed(m_node.chainman->ActiveChain().Height(), m_node.chainman->ActiveChain().Tip()->GetBlockHash());
        wallet::importwallet().HandleRequest(request);
        RemoveWallet(context, wallet, /* load_on_start= */ std::nullopt);

        BOOST_CHECK_EQUAL(wallet->mapWallet.size(), 3U);
        BOOST_CHECK_EQUAL(m_coinbase_txns.size(), 103U);
        for (size_t i = 0; i < m_coinbase_txns.size(); ++i) {
            bool found = wallet->GetWalletTx(m_coinbase_txns[i]->GetHash());
            bool expected = i >= 100;
            BOOST_CHECK_EQUAL(found, expected);
        }
    }
}

// Check that GetImmatureCredit() returns a newly calculated value instead of
// the cached value after a MarkDirty() call.
//
// This is a regression test written to verify a bugfix for the immature credit
// function. Similar tests probably should be written for the other credit and
// debit functions.
BOOST_FIXTURE_TEST_CASE(coin_mark_dirty_immature_credit, TestChain100Setup)
{
    CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());

    LOCK(wallet.cs_wallet);
    LOCK(Assert(m_node.chainman)->GetMutex());
    CWalletTx wtx{m_coinbase_txns.back(), TxStateConfirmed{m_node.chainman->ActiveChain().Tip()->GetBlockHash(), m_node.chainman->ActiveChain().Height(), /*index=*/0}};
    wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
    wallet.SetupDescriptorScriptPubKeyMans();

    wallet.SetLastBlockProcessed(m_node.chainman->ActiveChain().Height(), m_node.chainman->ActiveChain().Tip()->GetBlockHash());

    // Call GetImmatureCredit() once before adding the key to the wallet to
    // cache the current immature credit amount, which is 0.
    BOOST_CHECK_EQUAL(CachedTxGetImmatureCredit(wallet, wtx, ISMINE_SPENDABLE), 0);

    // Invalidate the cached value, add the key, and make sure a new immature
    // credit amount is calculated.
    wtx.MarkDirty();
    AddKey(wallet, coinbaseKey);
    BOOST_CHECK_EQUAL(CachedTxGetImmatureCredit(wallet, wtx, ISMINE_SPENDABLE), MinedBlockSubsidy(*m_node.chainman));
}

static int64_t AddTx(ChainstateManager& chainman, CWallet& wallet, uint32_t lockTime, int64_t mockTime, int64_t blockTime)
{
    CMutableTransaction tx;
    TxState state = TxStateInactive{};
    tx.nLockTime = lockTime;
    SetMockTime(mockTime);
    CBlockIndex* block = nullptr;
    if (blockTime > 0) {
        LOCK(cs_main);
        auto inserted = chainman.BlockIndex().emplace(std::piecewise_construct, std::make_tuple(GetRandHash()), std::make_tuple());
        assert(inserted.second);
        const uint256& hash = inserted.first->first;
        block = &inserted.first->second;
        block->nTime = blockTime;
        block->phashBlock = &hash;
        state = TxStateConfirmed{hash, block->nHeight, /*index=*/0};
    }
    return wallet.AddToWallet(MakeTransactionRef(tx), state, [&](CWalletTx& wtx, bool /* new_tx */) {
        // Assign wtx.m_state to simplify test and avoid the need to simulate
        // reorg events. Without this, AddToWallet asserts false when the same
        // transaction is confirmed in different blocks.
        wtx.m_state = state;
        return true;
    })->nTimeSmart;
}

// Simple test to verify assignment of CWalletTx::nSmartTime value. Could be
// expanded to cover more corner cases of smart time logic.
BOOST_AUTO_TEST_CASE(ComputeTimeSmart)
{
    // New transaction should use clock time if lower than block time.
    BOOST_CHECK_EQUAL(AddTx(*m_node.chainman, m_wallet, 1, 100, 120), 100);

    // Test that updating existing transaction does not change smart time.
    BOOST_CHECK_EQUAL(AddTx(*m_node.chainman, m_wallet, 1, 200, 220), 100);

    // New transaction should use clock time if there's no block time.
    BOOST_CHECK_EQUAL(AddTx(*m_node.chainman, m_wallet, 2, 300, 0), 300);

    // New transaction should use block time if lower than clock time.
    BOOST_CHECK_EQUAL(AddTx(*m_node.chainman, m_wallet, 3, 420, 400), 400);

    // New transaction should use latest entry time if higher than
    // min(block time, clock time).
    BOOST_CHECK_EQUAL(AddTx(*m_node.chainman, m_wallet, 4, 500, 390), 400);

    // If there are future entries, new transaction should use time of the
    // newest entry that is no more than 300 seconds ahead of the clock time.
    BOOST_CHECK_EQUAL(AddTx(*m_node.chainman, m_wallet, 5, 50, 600), 300);
}

void TestLoadWallet(const std::string& name, DatabaseFormat format, std::function<void(std::shared_ptr<CWallet>)> f)
{
    node::NodeContext node;
    auto chain{interfaces::MakeChain(node)};
    DatabaseOptions options;
    options.require_format = format;
    DatabaseStatus status;
    bilingual_str error;
    std::vector<bilingual_str> warnings;
    auto database{MakeWalletDatabase(name, options, status, error)};
    auto wallet{std::make_shared<CWallet>(chain.get(), "", std::move(database))};
    BOOST_CHECK_EQUAL(wallet->LoadWallet(), DBErrors::LOAD_OK);
    WITH_LOCK(wallet->cs_wallet, f(wallet));
}

BOOST_FIXTURE_TEST_CASE(LoadReceiveRequests, TestingSetup)
{
    for (DatabaseFormat format : DATABASE_FORMATS) {
        const std::string name{strprintf("receive-requests-%i", format)};
        TestLoadWallet(name, format, [](std::shared_ptr<CWallet> wallet) EXCLUSIVE_LOCKS_REQUIRED(wallet->cs_wallet) {
            BOOST_CHECK(!wallet->IsAddressPreviouslySpent(PKHash()));
            WalletBatch batch{wallet->GetDatabase()};
            BOOST_CHECK(batch.WriteAddressPreviouslySpent(PKHash(), true));
            BOOST_CHECK(batch.WriteAddressPreviouslySpent(ScriptHash(), true));
            BOOST_CHECK(wallet->SetAddressReceiveRequest(batch, PKHash(), "0", "val_rr00"));
            BOOST_CHECK(wallet->EraseAddressReceiveRequest(batch, PKHash(), "0"));
            BOOST_CHECK(wallet->SetAddressReceiveRequest(batch, PKHash(), "1", "val_rr10"));
            BOOST_CHECK(wallet->SetAddressReceiveRequest(batch, PKHash(), "1", "val_rr11"));
            BOOST_CHECK(wallet->SetAddressReceiveRequest(batch, ScriptHash(), "2", "val_rr20"));
        });
        TestLoadWallet(name, format, [](std::shared_ptr<CWallet> wallet) EXCLUSIVE_LOCKS_REQUIRED(wallet->cs_wallet) {
            BOOST_CHECK(wallet->IsAddressPreviouslySpent(PKHash()));
            BOOST_CHECK(wallet->IsAddressPreviouslySpent(ScriptHash()));
            auto requests = wallet->GetAddressReceiveRequests();
            auto erequests = {"val_rr11", "val_rr20"};
            BOOST_CHECK_EQUAL_COLLECTIONS(requests.begin(), requests.end(), std::begin(erequests), std::end(erequests));
            RunWithinTxn(wallet->GetDatabase(), /*process_desc*/"test", [](WalletBatch& batch){
                BOOST_CHECK(batch.WriteAddressPreviouslySpent(PKHash(), false));
                BOOST_CHECK(batch.EraseAddressData(ScriptHash()));
                return true;
            });
        });
        TestLoadWallet(name, format, [](std::shared_ptr<CWallet> wallet) EXCLUSIVE_LOCKS_REQUIRED(wallet->cs_wallet) {
            BOOST_CHECK(!wallet->IsAddressPreviouslySpent(PKHash()));
            BOOST_CHECK(!wallet->IsAddressPreviouslySpent(ScriptHash()));
            auto requests = wallet->GetAddressReceiveRequests();
            auto erequests = {"val_rr11"};
            BOOST_CHECK_EQUAL_COLLECTIONS(requests.begin(), requests.end(), std::begin(erequests), std::end(erequests));
        });
    }
}

// Test some watch-only LegacyScriptPubKeyMan methods by the procedure of loading (LoadWatchOnly),
// checking (HaveWatchOnly), getting (GetWatchPubKey) and removing (RemoveWatchOnly) a
// given PubKey, resp. its corresponding P2PK Script. Results of the impact on
// the address -> PubKey map is dependent on whether the PubKey is a point on the curve
static void TestWatchOnlyPubKey(LegacyScriptPubKeyMan* spk_man, const CPubKey& add_pubkey)
{
    CScript p2pk = GetScriptForRawPubKey(add_pubkey);
    CKeyID add_address = add_pubkey.GetID();
    CPubKey found_pubkey;
    LOCK(spk_man->cs_KeyStore);

    // all Scripts (i.e. also all PubKeys) are added to the general watch-only set
    BOOST_CHECK(!spk_man->HaveWatchOnly(p2pk));
    spk_man->LoadWatchOnly(p2pk);
    BOOST_CHECK(spk_man->HaveWatchOnly(p2pk));

    // only PubKeys on the curve shall be added to the watch-only address -> PubKey map
    bool is_pubkey_fully_valid = add_pubkey.IsFullyValid();
    if (is_pubkey_fully_valid) {
        BOOST_CHECK(spk_man->GetWatchPubKey(add_address, found_pubkey));
        BOOST_CHECK(found_pubkey == add_pubkey);
    } else {
        BOOST_CHECK(!spk_man->GetWatchPubKey(add_address, found_pubkey));
        BOOST_CHECK(found_pubkey == CPubKey()); // passed key is unchanged
    }

    spk_man->RemoveWatchOnly(p2pk);
    BOOST_CHECK(!spk_man->HaveWatchOnly(p2pk));

    if (is_pubkey_fully_valid) {
        BOOST_CHECK(!spk_man->GetWatchPubKey(add_address, found_pubkey));
        BOOST_CHECK(found_pubkey == add_pubkey); // passed key is unchanged
    }
}

// Cryptographically invalidate a PubKey whilst keeping length and first byte
static void PollutePubKey(CPubKey& pubkey)
{
    std::vector<unsigned char> pubkey_raw(pubkey.begin(), pubkey.end());
    std::fill(pubkey_raw.begin()+1, pubkey_raw.end(), 0);
    pubkey = CPubKey(pubkey_raw);
    assert(!pubkey.IsFullyValid());
    assert(pubkey.IsValid());
}

// Test watch-only logic for PubKeys
BOOST_AUTO_TEST_CASE(WatchOnlyPubKeys)
{
    CKey key;
    CPubKey pubkey;
    LegacyScriptPubKeyMan* spk_man = m_wallet.GetOrCreateLegacyScriptPubKeyMan();

    BOOST_CHECK(!spk_man->HaveWatchOnly());

    // uncompressed valid PubKey
    key.MakeNewKey(false);
    pubkey = key.GetPubKey();
    assert(!pubkey.IsCompressed());
    TestWatchOnlyPubKey(spk_man, pubkey);

    // uncompressed cryptographically invalid PubKey
    PollutePubKey(pubkey);
    TestWatchOnlyPubKey(spk_man, pubkey);

    // compressed valid PubKey
    key.MakeNewKey(true);
    pubkey = key.GetPubKey();
    assert(pubkey.IsCompressed());
    TestWatchOnlyPubKey(spk_man, pubkey);

    // compressed cryptographically invalid PubKey
    PollutePubKey(pubkey);
    TestWatchOnlyPubKey(spk_man, pubkey);

    // invalid empty PubKey
    pubkey = CPubKey();
    TestWatchOnlyPubKey(spk_man, pubkey);
}

class ListCoinsTestingSetup : public TestChain100Setup
{
public:
    ListCoinsTestingSetup()
    {
        CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));
        wallet = CreateSyncedWallet(*m_node.chain, WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain()), coinbaseKey);
    }

    ~ListCoinsTestingSetup()
    {
        wallet.reset();
    }

    CWalletTx& AddTx(CRecipient recipient)
    {
        CTransactionRef tx;
        CCoinControl dummy;
        {
            auto res = CreateTransaction(*wallet, {recipient}, /*change_pos=*/std::nullopt, dummy);
            BOOST_CHECK(res);
            tx = res->tx;
        }
auto err = wallet->CommitTransaction(tx, {}, {});
        const bool commit_ok = !err.has_value();
        const std::string commit_msg = commit_ok ? std::string{} : err->original;
        BOOST_CHECK_MESSAGE(commit_ok, commit_msg);
        CMutableTransaction blocktx;
        {
            LOCK(wallet->cs_wallet);
            blocktx = CMutableTransaction(*wallet->mapWallet.at(tx->GetHash()).tx);
        }
        CreateAndProcessBlock({CMutableTransaction(blocktx)}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));

        LOCK(wallet->cs_wallet);
        LOCK(Assert(m_node.chainman)->GetMutex());
        wallet->SetLastBlockProcessed(wallet->GetLastBlockHeight() + 1, m_node.chainman->ActiveChain().Tip()->GetBlockHash());
        auto it = wallet->mapWallet.find(tx->GetHash());
        BOOST_CHECK(it != wallet->mapWallet.end());
        it->second.m_state = TxStateConfirmed{m_node.chainman->ActiveChain().Tip()->GetBlockHash(), m_node.chainman->ActiveChain().Height(), /*index=*/1};
        return it->second;
    }

    std::unique_ptr<CWallet> wallet;
};

BOOST_FIXTURE_TEST_CASE(ListCoinsTest, ListCoinsTestingSetup)
{
    std::string coinbaseAddress = coinbaseKey.GetPubKey().GetID().ToString();

    // Confirm ListCoins initially returns 1 coin grouped under coinbaseKey
    // address.
    std::map<CTxDestination, std::vector<COutput>> list;
    {
        LOCK(wallet->cs_wallet);
        list = ListCoins(*wallet);
    }
    BOOST_CHECK_EQUAL(list.size(), 1U);
    BOOST_CHECK_EQUAL(std::get<PKHash>(list.begin()->first).ToString(), coinbaseAddress);
    BOOST_CHECK_EQUAL(list.begin()->second.size(), 1U);

    // Check initial balance from one mature coinbase transaction.
    BOOST_CHECK_EQUAL(MinedBlockSubsidy(*m_node.chainman), WITH_LOCK(wallet->cs_wallet, return AvailableCoins(*wallet).GetTotalAmount()));

    // Add a transaction creating a change address, and confirm ListCoins still
    // returns the coin associated with the change address underneath the
    // coinbaseKey pubkey, even though the change address has a different
    // pubkey.
    AddTx(CRecipient{PubKeyDestination{{}}, 1 * COIN, /*subtract_fee=*/false});
    {
        LOCK(wallet->cs_wallet);
        list = ListCoins(*wallet);
    }
    BOOST_CHECK_EQUAL(list.size(), 1U);
    BOOST_CHECK_EQUAL(std::get<PKHash>(list.begin()->first).ToString(), coinbaseAddress);
    BOOST_CHECK_EQUAL(list.begin()->second.size(), 2U);

    // Lock both coins. Confirm number of available coins drops to 0.
    {
        LOCK(wallet->cs_wallet);
        BOOST_CHECK_EQUAL(AvailableCoinsListUnspent(*wallet).Size(), 2U);
    }
    for (const auto& group : list) {
        for (const auto& coin : group.second) {
            LOCK(wallet->cs_wallet);
            wallet->LockCoin(coin.outpoint);
        }
    }
    {
        LOCK(wallet->cs_wallet);
        BOOST_CHECK_EQUAL(AvailableCoinsListUnspent(*wallet).Size(), 0U);
    }
    // Confirm ListCoins still returns same result as before, despite coins
    // being locked.
    {
        LOCK(wallet->cs_wallet);
        list = ListCoins(*wallet);
    }
    BOOST_CHECK_EQUAL(list.size(), 1U);
    BOOST_CHECK_EQUAL(std::get<PKHash>(list.begin()->first).ToString(), coinbaseAddress);
    BOOST_CHECK_EQUAL(list.begin()->second.size(), 2U);
}

void TestCoinsResult(ListCoinsTest& context, OutputType out_type, CAmount amount,
                     std::map<OutputType, size_t>& expected_coins_sizes)
{
    LOCK(context.wallet->cs_wallet);
    util::Result<CTxDestination> dest = Assert(context.wallet->GetNewDestination(out_type, ""));
    CWalletTx& wtx = context.AddTx(CRecipient{*dest, amount, /*fSubtractFeeFromAmount=*/true});
    CoinFilterParams filter;
    filter.skip_locked = false;
    CoinsResult available_coins = AvailableCoins(*context.wallet, nullptr, std::nullopt, filter);
    // Lock outputs so they are not spent in follow-up transactions
    for (uint32_t i = 0; i < wtx.tx->vout.size(); i++) context.wallet->LockCoin({wtx.GetHash(), i});
    for (const auto& [type, size] : expected_coins_sizes) BOOST_CHECK_EQUAL(size, available_coins.coins[type].size());
}

BOOST_FIXTURE_TEST_CASE(BasicOutputTypesTest, ListCoinsTest)
{
    std::map<OutputType, size_t> expected_coins_sizes;
    for (const auto& out_type : OUTPUT_TYPES) { expected_coins_sizes[out_type] = 0U; }

    // Verify our wallet has one usable coinbase UTXO before starting
    // This UTXO is a P2PK, so it should show up in the Other bucket
    expected_coins_sizes[OutputType::UNKNOWN] = 1U;
    CoinsResult available_coins = WITH_LOCK(wallet->cs_wallet, return AvailableCoins(*wallet));
    BOOST_CHECK_EQUAL(available_coins.Size(), expected_coins_sizes[OutputType::UNKNOWN]);
    BOOST_CHECK_EQUAL(available_coins.coins[OutputType::UNKNOWN].size(), expected_coins_sizes[OutputType::UNKNOWN]);

    // We will create a self transfer for each of the OutputTypes and
    // verify it is put in the correct bucket after running GetAvailablecoins
    //
    // For each script-based OutputType, we expect 2 UTXOs in our wallet
    // following the self transfer:
    //   1. One UTXO as the recipient
    //   2. One UTXO from the change, due to payment address matching logic

    for (const auto& out_type : OUTPUT_TYPES) {
        if (out_type == OutputType::UNKNOWN) continue;
        // AvailableCoins() buckets by *script* type (GetOutputType(Solver(...))).
        // A confidential address (rcpux1...) is a plain P2WPKH script on chain.
        // CT mode is enabled by default for regtest setups (see
        // AppInitParameterInteraction), so the transfer below is blinded; the
        // output is still classified by its P2WPKH script and no code path
        // yields OutputType::CONFIDENTIAL. The bucket is still asserted to stay
        // empty by the loop over expected_coins_sizes; the confidential
        // send/receive path is covered by test/functional/wallet_confidential.py.
        if (out_type == OutputType::CONFIDENTIAL) continue;
        expected_coins_sizes[out_type] = 2U;
        TestCoinsResult(*this, out_type, 1 * COIN, expected_coins_sizes);
    }
}

BOOST_FIXTURE_TEST_CASE(wallet_disableprivkeys, TestChain100Setup)
{
    {
        const std::shared_ptr<CWallet> wallet = std::make_shared<CWallet>(m_node.chain.get(), "", CreateMockableWalletDatabase());
        wallet->SetupLegacyScriptPubKeyMan();
        wallet->SetMinVersion(FEATURE_LATEST);
        wallet->SetWalletFlag(WALLET_FLAG_DISABLE_PRIVATE_KEYS);
        BOOST_CHECK(!wallet->TopUpKeyPool(1000));
        BOOST_CHECK(!wallet->GetNewDestination(OutputType::BECH32, ""));
    }
    {
        const std::shared_ptr<CWallet> wallet = std::make_shared<CWallet>(m_node.chain.get(), "", CreateMockableWalletDatabase());
        LOCK(wallet->cs_wallet);
        wallet->SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
        wallet->SetMinVersion(FEATURE_LATEST);
        wallet->SetWalletFlag(WALLET_FLAG_DISABLE_PRIVATE_KEYS);
        BOOST_CHECK(!wallet->GetNewDestination(OutputType::BECH32, ""));
    }
}

// Explicit calculation which is used to test the wallet constant
// We get the same virtual size due to rounding(weight/4) for both use_max_sig values
static size_t CalculateNestedKeyhashInputSize(bool use_max_sig)
{
    // Generate ephemeral valid pubkey
    CKey key = GenerateRandomKey();
    CPubKey pubkey = key.GetPubKey();

    // Generate pubkey hash
    uint160 key_hash(Hash160(pubkey));

    // Create inner-script to enter into keystore. Key hash can't be 0...
    CScript inner_script = CScript() << OP_0 << std::vector<unsigned char>(key_hash.begin(), key_hash.end());

    // Create outer P2SH script for the output
    uint160 script_id(Hash160(inner_script));
    CScript script_pubkey = CScript() << OP_HASH160 << std::vector<unsigned char>(script_id.begin(), script_id.end()) << OP_EQUAL;

    // Add inner-script to key store and key to watchonly
    FillableSigningProvider keystore;
    keystore.AddCScript(inner_script);
    keystore.AddKeyPubKey(key, pubkey);

    // Fill in dummy signatures for fee calculation.
    SignatureData sig_data;

    if (!ProduceSignature(keystore, use_max_sig ? DUMMY_MAXIMUM_SIGNATURE_CREATOR : DUMMY_SIGNATURE_CREATOR, script_pubkey, sig_data)) {
        // We're hand-feeding it correct arguments; shouldn't happen
        assert(false);
    }

    CTxIn tx_in;
    UpdateInput(tx_in, sig_data);
    return (size_t)GetVirtualTransactionInputSize(tx_in, false);
}

BOOST_FIXTURE_TEST_CASE(dummy_input_size_test, TestChain100Setup)
{
    BOOST_CHECK_EQUAL(CalculateNestedKeyhashInputSize(false), DUMMY_NESTED_P2WPKH_INPUT_SIZE);
    BOOST_CHECK_EQUAL(CalculateNestedKeyhashInputSize(true), DUMMY_NESTED_P2WPKH_INPUT_SIZE);
}

bool malformed_descriptor(std::ios_base::failure e)
{
    std::string s(e.what());
    return s.find("Missing checksum") != std::string::npos;
}

BOOST_FIXTURE_TEST_CASE(wallet_descriptor_test, BasicTestingSetup)
{
    std::vector<unsigned char> malformed_record;
    VectorWriter vw{malformed_record, 0};
    vw << std::string("notadescriptor");
    vw << uint64_t{0};
    vw << int32_t{0};
    vw << int32_t{0};
    vw << int32_t{1};

    SpanReader vr{malformed_record};
    WalletDescriptor w_desc;
    BOOST_CHECK_EXCEPTION(vr >> w_desc, std::ios_base::failure, malformed_descriptor);
}

//! Test CWallet::Create() and its behavior handling potential race
//! conditions if it's called the same time an incoming transaction shows up in
//! the mempool or a new block.
//!
//! It isn't possible to verify there aren't race condition in every case, so
//! this test just checks two specific cases and ensures that timing of
//! notifications in these cases doesn't prevent the wallet from detecting
//! transactions.
//!
//! In the first case, block and mempool transactions are created before the
//! wallet is loaded, but notifications about these transactions are delayed
//! until after it is loaded. The notifications are superfluous in this case, so
//! the test verifies the transactions are detected before they arrive.
//!
//! In the second case, block and mempool transactions are created after the
//! wallet rescan and notifications are immediately synced, to verify the wallet
//! must already have a handler in place for them, and there's no gap after
//! rescanning where new transactions in new blocks could be lost.
BOOST_FIXTURE_TEST_CASE(CreateWallet, TestChain100Setup)
{
    m_args.ForceSetArg("-unsafesqlitesync", "1");
    // Create new wallet with known key and unload it.
    WalletContext context;
    context.args = &m_args;
    context.chain = m_node.chain.get();
    auto wallet = TestLoadWallet(context);
    CKey key = GenerateRandomKey();
    AddKey(*wallet, key);
    TestUnloadWallet(std::move(wallet));


    // Add log hook to detect AddToWallet events from rescans, blockConnected,
    // and transactionAddedToMempool notifications
    int addtx_count = 0;
    DebugLogHelper addtx_counter("[default wallet] AddToWallet", [&](const std::string* s) {
        if (s) ++addtx_count;
        return false;
    });


    bool rescan_completed = false;
    DebugLogHelper rescan_check("[default wallet] Rescan completed", [&](const std::string* s) {
        if (s) rescan_completed = true;
        return false;
    });


    // Block the queue to prevent the wallet receiving blockConnected and
    // transactionAddedToMempool notifications, and create block and mempool
    // transactions paying to the wallet
    std::promise<void> promise;
    CallFunctionInValidationInterfaceQueue([&promise] {
        promise.get_future().wait();
    });
    std::string error;
    m_coinbase_txns.push_back(CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey())).vtx[0]);
    auto block_tx = TestSimpleSpend(*m_coinbase_txns[0], 0, coinbaseKey, GetScriptForRawPubKey(key.GetPubKey()));
    m_coinbase_txns.push_back(CreateAndProcessBlock({block_tx}, GetScriptForRawPubKey(coinbaseKey.GetPubKey())).vtx[0]);
    auto mempool_tx = TestSimpleSpend(*m_coinbase_txns[1], 0, coinbaseKey, GetScriptForRawPubKey(key.GetPubKey()));
    BOOST_CHECK(m_node.chain->broadcastTransaction(MakeTransactionRef(mempool_tx), DEFAULT_TRANSACTION_MAXFEE, false, error));


    // Reload wallet and make sure new transactions are detected despite events
    // being blocked
    // Loading will also ask for current mempool transactions
    wallet = TestLoadWallet(context);
    BOOST_CHECK(rescan_completed);
    // AddToWallet events for block_tx and mempool_tx (x2)
    BOOST_CHECK_EQUAL(addtx_count, 3);
    {
        LOCK(wallet->cs_wallet);
        BOOST_CHECK_EQUAL(wallet->mapWallet.count(block_tx.GetHash()), 1U);
        BOOST_CHECK_EQUAL(wallet->mapWallet.count(mempool_tx.GetHash()), 1U);
    }


    // Unblock notification queue and make sure stale blockConnected and
    // transactionAddedToMempool events are processed
    promise.set_value();
    SyncWithValidationInterfaceQueue();
    // AddToWallet events for block_tx and mempool_tx events are counted a
    // second time as the notification queue is processed
    BOOST_CHECK_EQUAL(addtx_count, 5);


    TestUnloadWallet(std::move(wallet));


    // Load wallet again, this time creating new block and mempool transactions
    // paying to the wallet as the wallet finishes loading and syncing the
    // queue so the events have to be handled immediately. Releasing the wallet
    // lock during the sync is a little artificial but is needed to avoid a
    // deadlock during the sync and simulates a new block notification happening
    // as soon as possible.
    addtx_count = 0;
    auto handler = HandleLoadWallet(context, [&](std::unique_ptr<interfaces::Wallet> wallet) {
            BOOST_CHECK(rescan_completed);
            m_coinbase_txns.push_back(CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey())).vtx[0]);
            block_tx = TestSimpleSpend(*m_coinbase_txns[2], 0, coinbaseKey, GetScriptForRawPubKey(key.GetPubKey()));
            m_coinbase_txns.push_back(CreateAndProcessBlock({block_tx}, GetScriptForRawPubKey(coinbaseKey.GetPubKey())).vtx[0]);
            mempool_tx = TestSimpleSpend(*m_coinbase_txns[3], 0, coinbaseKey, GetScriptForRawPubKey(key.GetPubKey()));
            BOOST_CHECK(m_node.chain->broadcastTransaction(MakeTransactionRef(mempool_tx), DEFAULT_TRANSACTION_MAXFEE, false, error));
            SyncWithValidationInterfaceQueue();
        });
    wallet = TestLoadWallet(context);
    // Since mempool transactions are requested at the end of loading, there will
    // be 2 additional AddToWallet calls, one from the previous test, and a duplicate for mempool_tx
    BOOST_CHECK_EQUAL(addtx_count, 2 + 2);
    {
        LOCK(wallet->cs_wallet);
        BOOST_CHECK_EQUAL(wallet->mapWallet.count(block_tx.GetHash()), 1U);
        BOOST_CHECK_EQUAL(wallet->mapWallet.count(mempool_tx.GetHash()), 1U);
    }


    TestUnloadWallet(std::move(wallet));
}

BOOST_FIXTURE_TEST_CASE(CreateWalletWithoutChain, BasicTestingSetup)
{
    WalletContext context;
    context.args = &m_args;
    auto wallet = TestLoadWallet(context);
    BOOST_CHECK(wallet);
    UnloadWallet(std::move(wallet));
}

BOOST_FIXTURE_TEST_CASE(RemoveTxs, TestChain100Setup)
{
    m_args.ForceSetArg("-unsafesqlitesync", "1");
    WalletContext context;
    context.args = &m_args;
    context.chain = m_node.chain.get();
    auto wallet = TestLoadWallet(context);
    CKey key = GenerateRandomKey();
    AddKey(*wallet, key);

    std::string error;
    m_coinbase_txns.push_back(CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey())).vtx[0]);
    auto block_tx = TestSimpleSpend(*m_coinbase_txns[0], 0, coinbaseKey, GetScriptForRawPubKey(key.GetPubKey()));
    CreateAndProcessBlock({block_tx}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));

    SyncWithValidationInterfaceQueue();

    {
        auto block_hash = block_tx.GetHash();
        auto prev_tx = m_coinbase_txns[0];

        LOCK(wallet->cs_wallet);
        BOOST_CHECK(wallet->HasWalletSpend(prev_tx));
        BOOST_CHECK_EQUAL(wallet->mapWallet.count(block_hash), 1u);

        std::vector<uint256> vHashIn{ block_hash };
        BOOST_CHECK(wallet->RemoveTxs(vHashIn));

        BOOST_CHECK(!wallet->HasWalletSpend(prev_tx));
        BOOST_CHECK_EQUAL(wallet->mapWallet.count(block_hash), 0u);
    }

    TestUnloadWallet(std::move(wallet));
}

/**
 * Checks a wallet invalid state where the inputs (prev-txs) of a new arriving transaction are not marked dirty,
 * while the transaction that spends them exist inside the in-memory wallet tx map (not stored on db due a db write failure).
 */
BOOST_FIXTURE_TEST_CASE(wallet_sync_tx_invalid_state_test, TestingSetup)
{
    CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
    {
        LOCK(wallet.cs_wallet);
        wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
        wallet.SetupDescriptorScriptPubKeyMans();
    }

    // Add tx to wallet
    const auto op_dest{*Assert(wallet.GetNewDestination(OutputType::BECH32M, ""))};

    CMutableTransaction mtx;
    mtx.vout.emplace_back(COIN, GetScriptForDestination(op_dest));
    mtx.vin.emplace_back(Txid::FromUint256(g_insecure_rand_ctx.rand256()), 0);
    const auto& tx_id_to_spend = wallet.AddToWallet(MakeTransactionRef(mtx), TxStateInMempool{})->GetHash();

    {
        // Cache and verify available balance for the wtx
        LOCK(wallet.cs_wallet);
        const CWalletTx* wtx_to_spend = wallet.GetWalletTx(tx_id_to_spend);
        BOOST_CHECK_EQUAL(CachedTxGetAvailableCredit(wallet, *wtx_to_spend), 1 * COIN);
    }

    // Now the good case:
    // 1) Add a transaction that spends the previously created transaction
    // 2) Verify that the available balance of this new tx and the old one is updated (prev tx is marked dirty)

    mtx.vin.clear();
    mtx.vin.emplace_back(tx_id_to_spend, 0);
    wallet.transactionAddedToMempool(MakeTransactionRef(mtx));
    const auto good_tx_id{mtx.GetHash()};

    {
        // Verify balance update for the new tx and the old one
        LOCK(wallet.cs_wallet);
        const CWalletTx* new_wtx = wallet.GetWalletTx(good_tx_id.ToUint256());
        BOOST_CHECK_EQUAL(CachedTxGetAvailableCredit(wallet, *new_wtx), 1 * COIN);

        // Now the old wtx
        const CWalletTx* wtx_to_spend = wallet.GetWalletTx(tx_id_to_spend);
        BOOST_CHECK_EQUAL(CachedTxGetAvailableCredit(wallet, *wtx_to_spend), 0 * COIN);
    }

    // Now the bad case:
    // 1) Make db always fail
    // 2) Try to add a transaction that spends the previously created transaction and
    //    verify that we are not moving forward if the wallet cannot store it
    GetMockableDatabase(wallet).m_pass = false;
    mtx.vin.clear();
    mtx.vin.emplace_back(good_tx_id, 0);
    BOOST_CHECK_EXCEPTION(wallet.transactionAddedToMempool(MakeTransactionRef(mtx)),
                          std::runtime_error,
                          HasReason("DB error adding transaction to wallet, write failed"));
}

BOOST_AUTO_TEST_CASE(pqct_wallet_key_generation_and_encryption)
{
    BOOST_CHECK(!m_wallet.HasPQKey());
    BOOST_REQUIRE(m_wallet.GeneratePQKey());
    BOOST_CHECK(m_wallet.HasPQKey());
    BOOST_CHECK(m_wallet.HasPQCTKey());

    const std::string pqct_text = m_wallet.GetPQCTAddress();
    BOOST_REQUIRE(!pqct_text.empty());
    pqct::PqctAddress address;
    BOOST_REQUIRE(pqct::DecodePqctAddressString(pqct_text, address));
    BOOST_CHECK_EQUAL(address.note_public_key.size(), pq::MLKEM768_PUBKEY_SIZE);

    std::vector<unsigned char> spend_pubkey;
    BOOST_REQUIRE(m_wallet.GetPQPublicKey(spend_pubkey));
    pqct::Hash256 spend_hash;
    BOOST_REQUIRE(pqct::HashPqctSpendKey(
        Span<const unsigned char>{spend_pubkey.data(), spend_pubkey.size()}, spend_hash));
    BOOST_CHECK(address.spend_key_hash == spend_hash);

    CKeyingMaterial spend_secret;
    CKeyingMaterial note_secret;
    std::vector<unsigned char> note_pubkey;
    BOOST_REQUIRE(m_wallet.GetPQSecret(spend_secret));
    BOOST_REQUIRE(m_wallet.GetPQCTNoteSecret(note_secret));
    BOOST_REQUIRE(m_wallet.GetPQCTNotePublicKey(note_pubkey));
    BOOST_CHECK_EQUAL(spend_secret.size(), PQCLEAN_MLDSA65_CLEAN_CRYPTO_SECRETKEYBYTES);
    BOOST_CHECK_EQUAL(note_secret.size(), pq::MLKEM768_SECRETKEY_SIZE);
    BOOST_CHECK_EQUAL(note_pubkey.size(), pq::MLKEM768_PUBKEY_SIZE);

    std::vector<unsigned char> seed_before;
    BOOST_REQUIRE(m_wallet.GetPQSeed(seed_before));
    BOOST_REQUIRE(m_wallet.EncryptWallet("passphrase"));
    BOOST_CHECK(m_wallet.IsCrypted());
    BOOST_CHECK(m_wallet.IsLocked());
    BOOST_CHECK(!m_wallet.GetPQSecret(spend_secret));
    BOOST_CHECK(!m_wallet.GetPQCTNoteSecret(note_secret));
    std::vector<unsigned char> seed_locked;
    BOOST_CHECK(!m_wallet.GetPQSeed(seed_locked));
    BOOST_REQUIRE(m_wallet.Unlock("passphrase"));
    m_wallet.SetPQRescanRequired(false);
    BOOST_CHECK(m_wallet.GetPQSecret(spend_secret));
    BOOST_CHECK(m_wallet.GetPQCTNoteSecret(note_secret));
    BOOST_CHECK_EQUAL(m_wallet.GetPQCTAddress(), pqct_text);
    std::vector<unsigned char> seed_after;
    BOOST_REQUIRE(m_wallet.GetPQSeed(seed_after));
    BOOST_CHECK(seed_before == seed_after);

    // The index-0 vectors above are not the only PQ secrets. Generate the
    // first extra external key and verify Lock() clears its spend/note keys.
    std::string extra_address;
    BOOST_REQUIRE(m_wallet.GenerateNextPQKey(0, extra_address));
    CKeyingMaterial extra_secret;
    CKeyingMaterial extra_note_secret;
    BOOST_REQUIRE(m_wallet.GetPQSecret(1, extra_secret));
    BOOST_REQUIRE(m_wallet.GetPQCTNoteSecret(1, extra_note_secret));

    BOOST_CHECK(m_wallet.Lock());
    BOOST_CHECK(!m_wallet.GetPQCTNoteSecret(note_secret));
    BOOST_CHECK(!m_wallet.GetPQSecret(1, extra_secret));
    BOOST_CHECK(!m_wallet.GetPQCTNoteSecret(1, extra_note_secret));

    // Re-unlocking must decrypt every extra record again; Lock() must not
    // permanently destroy index>=1 keys.
    BOOST_REQUIRE(m_wallet.Unlock("passphrase"));
    BOOST_CHECK(m_wallet.GetPQSecret(1, extra_secret));
    BOOST_CHECK(m_wallet.GetPQCTNoteSecret(1, extra_note_secret));
    BOOST_CHECK(m_wallet.Lock());
}

BOOST_AUTO_TEST_CASE(pq_legacy_key_survives_seed_creation)
{
    std::vector<unsigned char> pubkey(PQCLEAN_MLDSA65_CLEAN_CRYPTO_PUBLICKEYBYTES, 0);
    std::vector<unsigned char> seckey(PQCLEAN_MLDSA65_CLEAN_CRYPTO_SECRETKEYBYTES, 0);
    BOOST_REQUIRE(PQCLEAN_MLDSA65_CLEAN_crypto_sign_keypair(pubkey.data(), seckey.data()) == 0);
    pqct::PqctNoteKey note_key;
    BOOST_REQUIRE(pqct::GeneratePqctNoteKey(note_key));
    std::string error;
    std::string address;
    BOOST_REQUIRE(pq::PQAddressForKey(pubkey, address, error));
    pqct::PqctAddress pqct_address;
    BOOST_REQUIRE(pqct::MakePqctAddress(
        Span<const unsigned char>{pubkey.data(), pubkey.size()},
        Span<const unsigned char>{note_key.public_key.data(), note_key.public_key.size()},
        pqct_address));

    PQKeyRecord legacy;
    legacy.version = PQKeyRecord::CURRENT_VERSION;
    legacy.pubkey = pubkey;
    legacy.seckey.assign(seckey.begin(), seckey.end());
    legacy.address = address;
    legacy.note_pubkey = note_key.public_key;
    legacy.note_seckey.assign(note_key.secret_key.begin(), note_key.secret_key.end());
    legacy.pqct_address = pqct::EncodePqctAddressString(pqct_address);
    legacy.index = 0;
    legacy.purpose = 0;
    legacy.used = true;
    auto wallet = std::make_unique<CWallet>(m_node.chain.get(), "", CreateMockableWalletDatabase());
    BOOST_REQUIRE_EQUAL(wallet->LoadWallet(), DBErrors::LOAD_OK);
    {
        LOCK(wallet->cs_wallet);
        BOOST_REQUIRE(wallet->LoadPQKeyRecord(legacy));
    }
    BOOST_CHECK(!wallet->HasPQSeed());
    BOOST_CHECK_EQUAL(wallet->GetPQAddress(), address);

    std::string extra_address;
    BOOST_REQUIRE(wallet->GenerateNextPQKey(0, extra_address));
    BOOST_CHECK(wallet->HasPQSeed());
    BOOST_CHECK(wallet->HasPQSeedLegacyKeys());
    BOOST_CHECK_EQUAL(wallet->GetPQAddress(), address);
    BOOST_CHECK(!extra_address.empty());
    BOOST_CHECK(extra_address != address);
}

BOOST_AUTO_TEST_CASE(pq_rescan_state_persists)
{
    BOOST_CHECK(!m_wallet.IsPQRescanPending());
    m_wallet.SetPQRescanRequired(true);
    BOOST_CHECK(m_wallet.IsPQRescanPending());
    std::string blocked_address;
    BOOST_CHECK(!m_wallet.GenerateNextPQKey(0, blocked_address));
    auto database = DuplicateMockDatabase(m_wallet.GetDatabase());
    auto reloaded = std::make_unique<CWallet>(m_node.chain.get(), "", std::move(database));
    BOOST_CHECK_EQUAL(reloaded->LoadWallet(), DBErrors::LOAD_OK);
    BOOST_CHECK(reloaded->IsPQRescanPending());
    reloaded->SetPQRescanRequired(false);
    BOOST_CHECK(!reloaded->IsPQRescanPending());

    auto no_chain = std::make_unique<CWallet>(nullptr, "", CreateMockableWalletDatabase());
    BOOST_CHECK_EQUAL(no_chain->LoadWallet(), DBErrors::LOAD_OK);
    no_chain->SetPQRescanRequired(true);
    BOOST_CHECK(!no_chain->RescanPQSeedKeysIfNeeded());
    BOOST_CHECK(no_chain->IsPQRescanPending());
}

BOOST_AUTO_TEST_CASE(pq_seed_deterministic_restore)
{
    BOOST_REQUIRE(m_wallet.GeneratePQKey());
    std::string extra_address;
    BOOST_REQUIRE(m_wallet.GenerateNextPQKey(0, extra_address));
    const std::string index0 = m_wallet.GetPQAddress(0);
    const std::string index1 = m_wallet.GetPQAddress(1);
    BOOST_REQUIRE(!index0.empty());
    BOOST_REQUIRE(!index1.empty());
    std::string change_address;
    BOOST_REQUIRE(m_wallet.GetOrCreatePQChangeAddress(change_address));
    BOOST_REQUIRE(!change_address.empty());

    std::vector<unsigned char> seed;
    BOOST_REQUIRE(m_wallet.GetPQSeed(seed));
    BOOST_CHECK_EQUAL(seed.size(), 32U);
    BOOST_CHECK(!m_wallet.HasPQSeedLegacyKeys());

    WalletContext context;
    context.args = &m_args;
    context.chain = m_node.chain.get();
    auto database = CreateMockableWalletDatabase();
    auto wallet = TestLoadWallet(std::move(database), context, WALLET_FLAG_DESCRIPTORS);
    std::string error;
    BOOST_REQUIRE(wallet->ImportPQSeed(seed, error));
    BOOST_CHECK_EQUAL(wallet->GetPQAddress(0), index0);
    BOOST_CHECK_EQUAL(wallet->GetPQAddress(1), index1);
    BOOST_CHECK_EQUAL(wallet->GetPQAddress(1000), change_address);
    BOOST_CHECK(wallet->HasPQKey(1999));
    BOOST_CHECK_EQUAL(wallet->GetPQNextExternalIndex(), 1U);
    auto reload_database = DuplicateMockDatabase(wallet->GetDatabase());
    auto reloaded = std::make_unique<CWallet>(m_node.chain.get(), "", std::move(reload_database));
    BOOST_CHECK_EQUAL(reloaded->LoadWallet(), DBErrors::LOAD_OK);
    BOOST_CHECK_EQUAL(reloaded->GetPQNextExternalIndex(), 1U);
    BOOST_CHECK_EQUAL(reloaded->GetPQNextInternalIndex(), 1000U);
    wallet->SetPQRescanRequired(false);
    std::string restored_next;
    BOOST_REQUIRE(wallet->GenerateNextPQKey(0, restored_next));
    BOOST_CHECK_EQUAL(restored_next, index1);
    BOOST_CHECK_EQUAL(wallet->GetPQNextExternalIndex(), 2U);
    std::string restored_change;
    BOOST_REQUIRE(wallet->GetOrCreatePQChangeAddress(restored_change));
    BOOST_CHECK_EQUAL(restored_change, change_address);
    TestUnloadWallet(std::move(wallet));
}

BOOST_AUTO_TEST_CASE(pqct_wallet_v1_record_upgrade)
{
    std::vector<unsigned char> pubkey(PQCLEAN_MLDSA65_CLEAN_CRYPTO_PUBLICKEYBYTES, 0);
    std::vector<unsigned char> seckey(PQCLEAN_MLDSA65_CLEAN_CRYPTO_SECRETKEYBYTES, 0);
    BOOST_REQUIRE(PQCLEAN_MLDSA65_CLEAN_crypto_sign_keypair(pubkey.data(), seckey.data()) == 0);

    std::string address;
    std::string error;
    BOOST_REQUIRE(pq::PQAddressForKey(pubkey, address, error));

    PQKeyRecord v1;
    v1.version = 1;
    v1.encrypted = false;
    v1.pubkey = pubkey;
    v1.seckey.assign(seckey.begin(), seckey.end());
    v1.address = address;
    v1.created_height = 42;

    DataStream stream;
    stream << v1;
    PQKeyRecord decoded;
    stream >> decoded;
    BOOST_CHECK_EQUAL(decoded.version, 1);
    BOOST_CHECK(decoded.note_pubkey.empty());
    BOOST_CHECK(decoded.pqct_address.empty());

    BOOST_REQUIRE(m_wallet.LoadPQKeyRecord(decoded));
    BOOST_CHECK(m_wallet.HasPQKey());
    BOOST_CHECK(!m_wallet.HasPQCTKey());
    BOOST_CHECK(m_wallet.GetPQCTAddress().empty());
    BOOST_REQUIRE(m_wallet.GeneratePQCTNoteKey());
    BOOST_CHECK(m_wallet.HasPQCTKey());
    BOOST_CHECK(!m_wallet.GetPQCTAddress().empty());
    BOOST_CHECK_EQUAL(m_wallet.GetPQAddress(), address);

    CKeyingMaterial note_secret;
    std::vector<unsigned char> note_pubkey;
    BOOST_REQUIRE(m_wallet.GetPQCTNoteSecret(note_secret));
    BOOST_REQUIRE(m_wallet.GetPQCTNotePublicKey(note_pubkey));
    BOOST_CHECK_EQUAL(note_secret.size(), pq::MLKEM768_SECRETKEY_SIZE);
    BOOST_CHECK_EQUAL(note_pubkey.size(), pq::MLKEM768_PUBKEY_SIZE);
}

BOOST_AUTO_TEST_CASE(pqct_wallet_receive_note_scan_and_lock)
{
    BOOST_REQUIRE(m_wallet.GeneratePQKey());
    const CScript pqct_script = m_wallet.GetPQCTScript();
    BOOST_REQUIRE(!pqct_script.empty());

    std::vector<unsigned char> note_pubkey;
    BOOST_REQUIRE(m_wallet.GetPQCTNotePublicKey(note_pubkey));

    using pqct::CommitAmount;
    using pqct::Goldilocks;
    const pqct::Commitment commitment = CommitAmount(
        Goldilocks::FromU64(12345), Goldilocks::FromU64(77));
    pqct::PqctNote note;
    note.amount = Goldilocks::FromU64(12345);
    note.blinding = Goldilocks::FromU64(77);
    const std::vector<unsigned char> nonce(12, 0x42);
    std::vector<unsigned char> ciphertext;
    BOOST_REQUIRE(pqct::EncryptPqctNote(
        Span<const unsigned char>{note_pubkey.data(), note_pubkey.size()},
        commitment, note,
        Span<const unsigned char>{nonce.data(), nonce.size()},
        ciphertext));

    CMutableTransaction mtx;
    mtx.nVersion = PQCT_VERSION;
    mtx.nLockTime = 0;
    mtx.nPqctFee = 5;
    mtx.vchPqctProof = {0x01};
    CTxOut output;
    const auto commitment_bytes = commitment.Serialize();
    BOOST_REQUIRE(output.nValue.SetToPqctCommitment(
        commitment_bytes.data(), commitment_bytes.size()));
    output.nNonce.SetNull();
    output.vchRangeproof = ciphertext;
    output.scriptPubKey = pqct_script;
    mtx.vout.push_back(output);

    const CTransaction tx(mtx);
    BOOST_CHECK(m_wallet.IsMine(tx));
    CWalletTx* wtx = m_wallet.AddToWallet(MakeTransactionRef(tx), TxStateInMempool{});
    BOOST_REQUIRE(wtx != nullptr);

    CAmount value = 0;
    uint256 blind;
    BOOST_CHECK(UnblindConfidentialOutput(m_wallet, output, value, blind));
    BOOST_CHECK_EQUAL(value, 12345);

    {
        LOCK(m_wallet.cs_wallet);
        BOOST_CHECK_EQUAL(CachedTxGetAvailableCredit(m_wallet, *wtx, ISMINE_SPENDABLE), 12345);
        BOOST_CHECK_EQUAL(GetPqctBalance(m_wallet), 12345);
        const CTOutputInfo info = GetCTOutputInfo(m_wallet, *wtx, 0);
        BOOST_CHECK(info.status == CTAmountStatus::Known);
        BOOST_REQUIRE(info.amount.has_value());
        BOOST_CHECK_EQUAL(*info.amount, 12345);

        // Generic transparent/legacy-CT coin selection must not select v4.
        const CoinsResult coins = AvailableCoins(m_wallet);
        for (const COutput& coin : coins.All()) {
            BOOST_CHECK(coin.outpoint != COutPoint(tx.GetHash(), 0));
        }
    }

    BOOST_REQUIRE(m_wallet.EncryptWallet("passphrase"));
    BOOST_CHECK(m_wallet.IsLocked());
    {
        LOCK(m_wallet.cs_wallet);
        const CTOutputInfo info = GetCTOutputInfo(m_wallet, *wtx, 0);
        BOOST_CHECK(info.status == CTAmountStatus::Locked);
        BOOST_CHECK(!info.amount.has_value());
        BOOST_CHECK_EQUAL(CachedTxGetAvailableCredit(m_wallet, *wtx, ISMINE_SPENDABLE), 0);
        BOOST_CHECK_EQUAL(GetPqctBalance(m_wallet), 0);
    }

    BOOST_REQUIRE(m_wallet.Unlock("passphrase"));
    {
        LOCK(m_wallet.cs_wallet);
        BOOST_CHECK_EQUAL(GetPqctBalance(m_wallet), 12345);
        const CTOutputInfo info = GetCTOutputInfo(m_wallet, *wtx, 0);
        BOOST_CHECK(info.status == CTAmountStatus::Known);
        BOOST_REQUIRE(info.amount.has_value());
        BOOST_CHECK_EQUAL(*info.amount, 12345);
    }
}

BOOST_AUTO_TEST_CASE(pqct_wallet_send_builds_v4_transaction)
{
    BOOST_REQUIRE(m_wallet.GeneratePQKey());
    const CScript pqct_script = m_wallet.GetPQCTScript();
    BOOST_REQUIRE(!pqct_script.empty());

    std::vector<unsigned char> note_pubkey;
    BOOST_REQUIRE(m_wallet.GetPQCTNotePublicKey(note_pubkey));
    using pqct::CommitAmount;
    using pqct::Goldilocks;
    const pqct::Commitment commitment = CommitAmount(
        Goldilocks::FromU64(12345), Goldilocks::FromU64(77));
    pqct::PqctNote note;
    note.amount = Goldilocks::FromU64(12345);
    note.blinding = Goldilocks::FromU64(77);
    const std::vector<unsigned char> nonce(12, 0x42);
    std::vector<unsigned char> ciphertext;
    BOOST_REQUIRE(pqct::EncryptPqctNote(
        Span<const unsigned char>{note_pubkey.data(), note_pubkey.size()},
        commitment, note,
        Span<const unsigned char>{nonce.data(), nonce.size()},
        ciphertext));

    CMutableTransaction fund;
    fund.nVersion = PQCT_VERSION;
    fund.nPqctFee = 0;
    CTxOut output;
    const auto commitment_bytes = commitment.Serialize();
    BOOST_REQUIRE(output.nValue.SetToPqctCommitment(
        commitment_bytes.data(), commitment_bytes.size()));
    output.nNonce.SetNull();
    output.vchRangeproof = ciphertext;
    output.scriptPubKey = pqct_script;
    fund.vout.push_back(output);
    BOOST_REQUIRE(m_wallet.AddToWallet(
        MakeTransactionRef(fund), TxStateInMempool{}) != nullptr);

    CTransactionRef spend;
    CAmount change = 0;
    std::string error;
    BOOST_REQUIRE(m_wallet.CreatePqctTransaction(
        m_wallet.GetPQCTAddress(), 1000, 5, spend, change, error));
    BOOST_CHECK(error.empty());
    BOOST_REQUIRE(spend != nullptr);
    BOOST_CHECK_EQUAL(spend->nVersion, PQCT_VERSION);
    BOOST_CHECK_EQUAL(spend->vin.size(), 1U);
    BOOST_CHECK_EQUAL(spend->vout.size(), 2U);
    BOOST_CHECK_EQUAL(spend->nPqctFee, 5);
    BOOST_CHECK_EQUAL(change, 11340);
    BOOST_CHECK(spend->vin[0].nValue.IsNull());
    BOOST_CHECK(spend->vout[0].nValue.IsPqctCommitment());
    BOOST_CHECK(spend->vout[1].nValue.IsPqctCommitment());
    BOOST_CHECK(!spend->vchPqctProof.empty());

    TxValidationState state;
    BOOST_CHECK(CheckTransaction(*spend, state));
}

BOOST_FIXTURE_TEST_CASE(pqct_wallet_deposit_transaction, TestChain100Setup)
{
    WalletContext context;
    context.args = &m_args;
    context.chain = m_node.chain.get();
    auto wallet = TestLoadWallet(context);
    BOOST_REQUIRE(wallet != nullptr);
    BOOST_REQUIRE(wallet->GeneratePQKey());
    const CScript deposit_script = wallet->GetPQCTScript();
    BOOST_REQUIRE(!deposit_script.empty());

    CKey key = coinbaseKey;
    AddKey(*wallet, key);
    CMutableTransaction fund;
    fund.nVersion = 2;
    fund.vout.emplace_back(1000000, GetScriptForDestination(PKHash(key.GetPubKey())));
    CTransactionRef fund_ref = MakeTransactionRef(fund);

    const CBlockIndex* tip = m_node.chainman->ActiveChain().Tip();
    BOOST_REQUIRE(tip != nullptr);
    BOOST_REQUIRE(wallet->AddToWallet(
        fund_ref, TxStateConfirmed{tip->GetBlockHash(), tip->nHeight, 0}) != nullptr);

    const CRecipient recipient{CNoDestination{}, 100000, false, deposit_script};
    CCoinControl coin_control;
    coin_control.m_feerate = CFeeRate(1000);
    auto created = CreateTransaction(
        *wallet, {recipient}, std::nullopt, coin_control, /*sign=*/true);
    if (!created) {
        BOOST_TEST_MESSAGE("CreateTransaction failed: "
                           << util::ErrorString(created).original);
    }
    BOOST_REQUIRE(created);

    bool found = false;
    for (const CTxOut& output : created->tx->vout) {
        if (output.scriptPubKey != deposit_script) continue;
        found = true;
        BOOST_CHECK(output.nValue.IsExplicit());
        BOOST_CHECK_EQUAL(output.nValue.GetAmount(), 100000);
        BOOST_CHECK(output.nNonce.IsNull());
        BOOST_CHECK(output.vchRangeproof.empty());
    }
    BOOST_CHECK(found);
    std::string reason;
    BOOST_CHECK(IsStandardTx(*created->tx, std::nullopt, false,
                             CFeeRate(0), reason));
    TxValidationState state;
    BOOST_CHECK(CheckTransaction(*created->tx, state));
    TestUnloadWallet(std::move(wallet));
}

BOOST_AUTO_TEST_CASE(pqct_wallet_v2_record_db_reload)
{
    BOOST_REQUIRE(m_wallet.GeneratePQKey());
    const std::string address = m_wallet.GetPQCTAddress();
    BOOST_REQUIRE(!address.empty());
    std::vector<unsigned char> seed_before;
    BOOST_REQUIRE(m_wallet.GetPQSeed(seed_before));
    BOOST_REQUIRE(m_wallet.EncryptWallet("passphrase"));

    std::unique_ptr<WalletDatabase> database = DuplicateMockDatabase(m_wallet.GetDatabase());
    auto reloaded = std::make_unique<CWallet>(m_node.chain.get(), "", std::move(database));
    BOOST_CHECK_EQUAL(reloaded->LoadWallet(), DBErrors::LOAD_OK);
    BOOST_CHECK(reloaded->HasPQKey());
    BOOST_CHECK(reloaded->HasPQCTKey());
    BOOST_CHECK_EQUAL(reloaded->GetPQCTAddress(), address);
    BOOST_CHECK(reloaded->IsCrypted());
    BOOST_CHECK(reloaded->IsLocked());
    BOOST_REQUIRE(reloaded->Unlock("passphrase"));
    CKeyingMaterial note_secret;
    BOOST_REQUIRE(reloaded->GetPQCTNoteSecret(note_secret));
    BOOST_CHECK_EQUAL(note_secret.size(), pq::MLKEM768_SECRETKEY_SIZE);
    std::vector<unsigned char> seed_after;
    BOOST_REQUIRE(reloaded->GetPQSeed(seed_after));
    BOOST_CHECK(seed_before == seed_after);
}

BOOST_FIXTURE_TEST_CASE(pqct_wallet_send_broadcasts_to_mempool, TestChain100Setup)
{
    // Stop at 499; block 500 is the PQ activation block. The test's coinbase
    // helper creates a P2PK output, which is disallowed from height 500.
    mineBlocks(399);
    BOOST_REQUIRE_EQUAL(m_node.chainman->ActiveChain().Height(), 499);

    WalletContext context;
    context.args = &m_args;
    context.chain = m_node.chain.get();
    auto wallet = TestLoadWallet(context);
    BOOST_REQUIRE(wallet != nullptr);
    BOOST_REQUIRE(wallet->GeneratePQKey());

    const CScript pqct_script = wallet->GetPQCTScript();
    BOOST_REQUIRE(!pqct_script.empty());

    // Bootstrap path: a v1-v3 transaction creates an explicit public deposit
    // output to the v4 PQ CT script. Version 4 consumes it as a public input.
    CMutableTransaction fund;
    fund.nVersion = 2;
    CTxOut output;
    output.nValue.SetToAmount(2000000);
    output.nNonce.SetNull();
    output.scriptPubKey = pqct_script;
    fund.vout.push_back(output);

    {
        std::string reason;
        BOOST_CHECK(IsStandardTx(CTransaction(fund), std::nullopt, false,
                                 CFeeRate(0), reason));
    }

    CTransactionRef fund_ref = MakeTransactionRef(fund);
    BOOST_REQUIRE(wallet->AddToWallet(fund_ref, TxStateInMempool{}) != nullptr);
    {
        LOCK(wallet->cs_wallet);
        BOOST_CHECK_EQUAL(GetPqctBalance(*wallet), 2000000);
    }
    {
        LOCK(::cs_main);
        AddCoins(m_node.chainman->ActiveChainstate().CoinsTip(), *fund_ref, 499);
    }

    std::string reserved_a;
    std::string reserved_b;
    uint32_t reserved_index_a{0};
    uint32_t reserved_index_b{0};
    BOOST_REQUIRE(wallet->GetOrCreatePQChangeAddress(reserved_a, &reserved_index_a));
    BOOST_REQUIRE(wallet->GetOrCreatePQChangeAddress(reserved_b, &reserved_index_b));
    BOOST_CHECK_EQUAL(reserved_a, reserved_b);
    BOOST_CHECK_EQUAL(reserved_index_a, reserved_index_b);
    BOOST_CHECK_GE(reserved_index_a, 1000U);

    CTransactionRef spend;
    CAmount change = 0;
    std::string error;
    BOOST_REQUIRE(wallet->CreatePqctTransaction(
        wallet->GetPQCTAddress(), 1000, 1000000, spend, change, error));
    BOOST_REQUIRE(spend != nullptr);
    BOOST_CHECK_EQUAL(change, 999000);
    BOOST_REQUIRE_EQUAL(spend->vout.size(), 2U);
    BOOST_CHECK(spend->vout[1].scriptPubKey == wallet->GetPQCTScript(reserved_index_a));

    auto commit_error = wallet->CommitTransaction(spend, {}, {});
    BOOST_CHECK(!commit_error.has_value());
    if (commit_error) {
        BOOST_TEST_MESSAGE("PQ CT broadcast failed: " << commit_error->original);
    } else {
        // The PQCT change output must mark its internal index as used, so the
        // next change allocation does not reuse the same spend/note key pair.
        std::string next_change;
        uint32_t next_change_index{0};
        BOOST_REQUIRE(wallet->GetOrCreatePQChangeAddress(next_change, &next_change_index));
        BOOST_CHECK_GT(next_change_index, reserved_index_a);
        BOOST_CHECK(wallet->GetPQCTScript(next_change_index) != spend->vout[1].scriptPubKey);
    }
    TestUnloadWallet(std::move(wallet));
}

BOOST_AUTO_TEST_SUITE_END()
} // namespace wallet
