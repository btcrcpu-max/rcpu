// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <wallet/wallet.h>

#include <pq/pq_keyfile.h>
#include <pq/pq_script.h>
#include <pq/mldsa65/mldsa65.h>
#include <pq/mlkem768/mlkem768.h>
#include <pqct/address.h>
#include <pqct/ctransaction_adapter.h>
#include <pqct/note.h>
#include <pqct/note_key.h>
#include <pqct/tx_builder.h>

extern "C" {
#include <pq/mldsa65/api.h>
}

#if defined(HAVE_CONFIG_H)
#include <blind.h>
#include <config/bitcoin-config.h>
#endif

#include <wallet/receive.h>
#include <addresstype.h>
#include <blockfilter.h>
#include <chain.h>
#include <chainparams.h>
#include <coins.h>
#include <crypto/hmac_sha512.h>
#include <common/args.h>
#include <common/settings.h>
#include <common/system.h>
#include <consensus/amount.h>
#include <consensus/consensus.h>
#include <consensus/validation.h>
#include <external_signer.h>
#include <interfaces/chain.h>
#include <interfaces/handler.h>
#include <interfaces/wallet.h>
#include <kernel/chain.h>
#include <kernel/mempool_removal_reason.h>
#include <key.h>
#include <key_io.h>
#include <logging.h>
#include <outputtype.h>
#include <policy/feerate.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <psbt.h>
#include <pubkey.h>
#include <random.h>
#include <script/descriptor.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <script/solver.h>
#include <serialize.h>
#include <span.h>
#include <streams.h>
#include <support/allocators/secure.h>
#include <support/allocators/zeroafterfree.h>
#include <support/cleanse.h>
#include <sync.h>
#include <tinyformat.h>
#include <uint256.h>
#include <univalue.h>
#include <util/check.h>
#include <util/error.h>
#include <util/fs.h>
#include <util/fs_helpers.h>
#include <util/message.h>
#include <util/moneystr.h>
#include <util/result.h>
#include <util/strencodings.h>
#include <util/string.h>
#include <util/time.h>
#include <util/translation.h>
#include <wallet/coincontrol.h>
#include <wallet/context.h>
#include <wallet/crypter.h>
#include <wallet/db.h>
#include <wallet/external_signer_scriptpubkeyman.h>
#include <wallet/scriptpubkeyman.h>
#include <wallet/transaction.h>
#include <wallet/types.h>
#include <wallet/walletdb.h>
#include <wallet/walletutil.h>

#include <algorithm>
#include <array>
#include <cassert>
#include <condition_variable>
#include <exception>
#include <optional>
#include <stdexcept>
#include <thread>
#include <tuple>
#include <variant>

struct KeyOriginInfo;

using interfaces::FoundBlock;

namespace wallet {

bool AddWalletSetting(interfaces::Chain& chain, const std::string& wallet_name)
{
    common::SettingsValue setting_value = chain.getRwSetting("wallet");
    if (!setting_value.isArray()) setting_value.setArray();
    for (const common::SettingsValue& value : setting_value.getValues()) {
        if (value.isStr() && value.get_str() == wallet_name) return true;
    }
    setting_value.push_back(wallet_name);
    return chain.updateRwSetting("wallet", setting_value);
}

bool RemoveWalletSetting(interfaces::Chain& chain, const std::string& wallet_name)
{
    common::SettingsValue setting_value = chain.getRwSetting("wallet");
    if (!setting_value.isArray()) return true;
    common::SettingsValue new_value(common::SettingsValue::VARR);
    for (const common::SettingsValue& value : setting_value.getValues()) {
        if (!value.isStr() || value.get_str() != wallet_name) new_value.push_back(value);
    }
    if (new_value.size() == setting_value.size()) return true;
    return chain.updateRwSetting("wallet", new_value);
}

static void UpdateWalletSetting(interfaces::Chain& chain,
                                const std::string& wallet_name,
                                std::optional<bool> load_on_startup,
                                std::vector<bilingual_str>& warnings)
{
    if (!load_on_startup) return;
    if (load_on_startup.value() && !AddWalletSetting(chain, wallet_name)) {
        warnings.emplace_back(Untranslated("Wallet load on startup setting could not be updated, so wallet may not be loaded next node startup."));
    } else if (!load_on_startup.value() && !RemoveWalletSetting(chain, wallet_name)) {
        warnings.emplace_back(Untranslated("Wallet load on startup setting could not be updated, so wallet may still be loaded next node startup."));
    }
}

/**
 * Refresh mempool status so the wallet is in an internally consistent state and
 * immediately knows the transaction's status: Whether it can be considered
 * trusted and is eligible to be abandoned ...
 */
static void RefreshMempoolStatus(CWalletTx& tx, interfaces::Chain& chain)
{
    if (chain.isInMempool(tx.GetHash())) {
        tx.m_state = TxStateInMempool();
    } else if (tx.state<TxStateInMempool>()) {
        tx.m_state = TxStateInactive();
    }
}

bool AddWallet(WalletContext& context, const std::shared_ptr<CWallet>& wallet)
{
    LOCK(context.wallets_mutex);
    assert(wallet);
    std::vector<std::shared_ptr<CWallet>>::const_iterator i = std::find(context.wallets.begin(), context.wallets.end(), wallet);
    if (i != context.wallets.end()) return false;
    context.wallets.push_back(wallet);
    wallet->ConnectScriptPubKeyManNotifiers();
    wallet->NotifyCanGetAddressesChanged();
    return true;
}

bool RemoveWallet(WalletContext& context, const std::shared_ptr<CWallet>& wallet, std::optional<bool> load_on_start, std::vector<bilingual_str>& warnings)
{
    assert(wallet);

    interfaces::Chain& chain = wallet->chain();
    std::string name = wallet->GetName();

    // Unregister with the validation interface which also drops shared pointers.
    wallet->m_chain_notifications_handler.reset();
    LOCK(context.wallets_mutex);
    std::vector<std::shared_ptr<CWallet>>::iterator i = std::find(context.wallets.begin(), context.wallets.end(), wallet);
    if (i == context.wallets.end()) return false;
    context.wallets.erase(i);

    // Write the wallet setting
    UpdateWalletSetting(chain, name, load_on_start, warnings);

    return true;
}

bool RemoveWallet(WalletContext& context, const std::shared_ptr<CWallet>& wallet, std::optional<bool> load_on_start)
{
    std::vector<bilingual_str> warnings;
    return RemoveWallet(context, wallet, load_on_start, warnings);
}

std::vector<std::shared_ptr<CWallet>> GetWallets(WalletContext& context)
{
    LOCK(context.wallets_mutex);
    return context.wallets;
}

std::shared_ptr<CWallet> GetDefaultWallet(WalletContext& context, size_t& count)
{
    LOCK(context.wallets_mutex);
    count = context.wallets.size();
    return count == 1 ? context.wallets[0] : nullptr;
}

std::shared_ptr<CWallet> GetWallet(WalletContext& context, const std::string& name)
{
    LOCK(context.wallets_mutex);
    for (const std::shared_ptr<CWallet>& wallet : context.wallets) {
        if (wallet->GetName() == name) return wallet;
    }
    return nullptr;
}

std::unique_ptr<interfaces::Handler> HandleLoadWallet(WalletContext& context, LoadWalletFn load_wallet)
{
    LOCK(context.wallets_mutex);
    auto it = context.wallet_load_fns.emplace(context.wallet_load_fns.end(), std::move(load_wallet));
    return interfaces::MakeCleanupHandler([&context, it] { LOCK(context.wallets_mutex); context.wallet_load_fns.erase(it); });
}

void NotifyWalletLoaded(WalletContext& context, const std::shared_ptr<CWallet>& wallet)
{
    LOCK(context.wallets_mutex);
    for (auto& load_wallet : context.wallet_load_fns) {
        load_wallet(interfaces::MakeWallet(context, wallet));
    }
}

static GlobalMutex g_loading_wallet_mutex;
static GlobalMutex g_wallet_release_mutex;
static std::condition_variable g_wallet_release_cv;
static std::set<std::string> g_loading_wallet_set GUARDED_BY(g_loading_wallet_mutex);
static std::set<std::string> g_unloading_wallet_set GUARDED_BY(g_wallet_release_mutex);

// Custom deleter for shared_ptr<CWallet>.
static void ReleaseWallet(CWallet* wallet)
{
    const std::string name = wallet->GetName();
    wallet->WalletLogPrintf("Releasing wallet\n");
    wallet->Flush();
    delete wallet;
    // Wallet is now released, notify UnloadWallet, if any.
    {
        LOCK(g_wallet_release_mutex);
        if (g_unloading_wallet_set.erase(name) == 0) {
            // UnloadWallet was not called for this wallet, all done.
            return;
        }
    }
    g_wallet_release_cv.notify_all();
}

void UnloadWallet(std::shared_ptr<CWallet>&& wallet)
{
    // Mark wallet for unloading.
    const std::string name = wallet->GetName();
    {
        LOCK(g_wallet_release_mutex);
        auto it = g_unloading_wallet_set.insert(name);
        assert(it.second);
    }
    // The wallet can be in use so it's not possible to explicitly unload here.
    // Notify the unload intent so that all remaining shared pointers are
    // released.
    wallet->NotifyUnload();

    // Time to ditch our shared_ptr and wait for ReleaseWallet call.
    wallet.reset();
    {
        WAIT_LOCK(g_wallet_release_mutex, lock);
        while (g_unloading_wallet_set.count(name) == 1) {
            g_wallet_release_cv.wait(lock);
        }
    }
}

namespace {
std::shared_ptr<CWallet> LoadWalletInternal(WalletContext& context, const std::string& name, std::optional<bool> load_on_start, const DatabaseOptions& options, DatabaseStatus& status, bilingual_str& error, std::vector<bilingual_str>& warnings)
{
    try {
        std::unique_ptr<WalletDatabase> database = MakeWalletDatabase(name, options, status, error);
        if (!database) {
            error = Untranslated("Wallet file verification failed.") + Untranslated(" ") + error;
            return nullptr;
        }

        context.chain->initMessage(_("Loading wallet…").translated);
        std::shared_ptr<CWallet> wallet = CWallet::Create(context, name, std::move(database), options.create_flags, error, warnings);
        if (!wallet) {
            error = Untranslated("Wallet loading failed.") + Untranslated(" ") + error;
            status = DatabaseStatus::FAILED_LOAD;
            return nullptr;
        }

        // Legacy wallets are being deprecated, warn if the loaded wallet is legacy
        if (!wallet->IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS)) {
            warnings.push_back(_("Wallet loaded successfully. The legacy wallet type is being deprecated and support for creating and opening legacy wallets will be removed in the future. Legacy wallets can be migrated to a descriptor wallet with migratewallet."));
        }

        NotifyWalletLoaded(context, wallet);
        AddWallet(context, wallet);
        wallet->postInitProcess();

        // Write the wallet setting
        UpdateWalletSetting(*context.chain, name, load_on_start, warnings);

        return wallet;
    } catch (const std::runtime_error& e) {
        error = Untranslated(e.what());
        status = DatabaseStatus::FAILED_LOAD;
        return nullptr;
    }
}

class FastWalletRescanFilter
{
public:
    FastWalletRescanFilter(const CWallet& wallet) : m_wallet(wallet)
    {
        // fast rescanning via block filters is only supported by descriptor wallets right now
        assert(!m_wallet.IsLegacy());

        // create initial filter with scripts from all ScriptPubKeyMans
        for (auto spkm : m_wallet.GetAllScriptPubKeyMans()) {
            auto desc_spkm{dynamic_cast<DescriptorScriptPubKeyMan*>(spkm)};
            assert(desc_spkm != nullptr);
            AddScriptPubKeys(desc_spkm);
            // save each range descriptor's end for possible future filter updates
            if (desc_spkm->IsHDEnabled()) {
                m_last_range_ends.emplace(desc_spkm->GetID(), desc_spkm->GetEndRange());
            }
        }
    }

    void UpdateIfNeeded()
    {
        // repopulate filter with new scripts if top-up has happened since last iteration
        for (const auto& [desc_spkm_id, last_range_end] : m_last_range_ends) {
            auto desc_spkm{dynamic_cast<DescriptorScriptPubKeyMan*>(m_wallet.GetScriptPubKeyMan(desc_spkm_id))};
            assert(desc_spkm != nullptr);
            int32_t current_range_end{desc_spkm->GetEndRange()};
            if (current_range_end > last_range_end) {
                AddScriptPubKeys(desc_spkm, last_range_end);
                m_last_range_ends.at(desc_spkm->GetID()) = current_range_end;
            }
        }
    }

    std::optional<bool> MatchesBlock(const uint256& block_hash) const
    {
        return m_wallet.chain().blockFilterMatchesAny(BlockFilterType::BASIC, block_hash, m_filter_set);
    }

private:
    const CWallet& m_wallet;
    /** Map for keeping track of each range descriptor's last seen end range.
      * This information is used to detect whether new addresses were derived
      * (that is, if the current end range is larger than the saved end range)
      * after processing a block and hence a filter set update is needed to
      * take possible keypool top-ups into account.
      */
    std::map<uint256, int32_t> m_last_range_ends;
    GCSFilter::ElementSet m_filter_set;

    void AddScriptPubKeys(const DescriptorScriptPubKeyMan* desc_spkm, int32_t last_range_end = 0)
    {
        for (const auto& script_pub_key : desc_spkm->GetScriptPubKeys(last_range_end)) {
            m_filter_set.emplace(script_pub_key.begin(), script_pub_key.end());
        }
    }
};
} // namespace

std::shared_ptr<CWallet> LoadWallet(WalletContext& context, const std::string& name, std::optional<bool> load_on_start, const DatabaseOptions& options, DatabaseStatus& status, bilingual_str& error, std::vector<bilingual_str>& warnings)
{
    auto result = WITH_LOCK(g_loading_wallet_mutex, return g_loading_wallet_set.insert(name));
    if (!result.second) {
        error = Untranslated("Wallet already loading.");
        status = DatabaseStatus::FAILED_LOAD;
        return nullptr;
    }
    auto wallet = LoadWalletInternal(context, name, load_on_start, options, status, error, warnings);
    WITH_LOCK(g_loading_wallet_mutex, g_loading_wallet_set.erase(result.first));
    return wallet;
}

std::shared_ptr<CWallet> CreateWallet(WalletContext& context, const std::string& name, std::optional<bool> load_on_start, DatabaseOptions& options, DatabaseStatus& status, bilingual_str& error, std::vector<bilingual_str>& warnings)
{
    uint64_t wallet_creation_flags = options.create_flags;
    const SecureString& passphrase = options.create_passphrase;

    if (wallet_creation_flags & WALLET_FLAG_DESCRIPTORS) options.require_format = DatabaseFormat::SQLITE;

    // Indicate that the wallet is actually supposed to be blank and not just blank to make it encrypted
    bool create_blank = (wallet_creation_flags & WALLET_FLAG_BLANK_WALLET);

    // Born encrypted wallets need to be created blank first.
    if (!passphrase.empty()) {
        wallet_creation_flags |= WALLET_FLAG_BLANK_WALLET;
    }

    // Private keys must be disabled for an external signer wallet
    if ((wallet_creation_flags & WALLET_FLAG_EXTERNAL_SIGNER) && !(wallet_creation_flags & WALLET_FLAG_DISABLE_PRIVATE_KEYS)) {
        error = Untranslated("Private keys must be disabled when using an external signer");
        status = DatabaseStatus::FAILED_CREATE;
        return nullptr;
    }

    // Descriptor support must be enabled for an external signer wallet
    if ((wallet_creation_flags & WALLET_FLAG_EXTERNAL_SIGNER) && !(wallet_creation_flags & WALLET_FLAG_DESCRIPTORS)) {
        error = Untranslated("Descriptor support must be enabled when using an external signer");
        status = DatabaseStatus::FAILED_CREATE;
        return nullptr;
    }

    // Do not allow a passphrase when private keys are disabled
    if (!passphrase.empty() && (wallet_creation_flags & WALLET_FLAG_DISABLE_PRIVATE_KEYS)) {
        error = Untranslated("Passphrase provided but private keys are disabled. A passphrase is only used to encrypt private keys, so cannot be used for wallets with private keys disabled.");
        status = DatabaseStatus::FAILED_CREATE;
        return nullptr;
    }

    // Wallet::Verify will check if we're trying to create a wallet with a duplicate name.
    std::unique_ptr<WalletDatabase> database = MakeWalletDatabase(name, options, status, error);
    if (!database) {
        error = Untranslated("Wallet file verification failed.") + Untranslated(" ") + error;
        status = DatabaseStatus::FAILED_VERIFY;
        return nullptr;
    }

    // Make the wallet
    context.chain->initMessage(_("Loading wallet…").translated);
    std::shared_ptr<CWallet> wallet = CWallet::Create(context, name, std::move(database), wallet_creation_flags, error, warnings);
    if (!wallet) {
        error = Untranslated("Wallet creation failed.") + Untranslated(" ") + error;
        status = DatabaseStatus::FAILED_CREATE;
        return nullptr;
    }

    // Encrypt the wallet
    if (!passphrase.empty() && !(wallet_creation_flags & WALLET_FLAG_DISABLE_PRIVATE_KEYS)) {
        if (!wallet->EncryptWallet(passphrase)) {
            error = Untranslated("Error: Wallet created but failed to encrypt.");
            status = DatabaseStatus::FAILED_ENCRYPT;
            return nullptr;
        }
        if (!create_blank) {
            // Unlock the wallet
            if (!wallet->Unlock(passphrase, /*expand_pq_keys=*/false)) {
                error = Untranslated("Error: Wallet was encrypted but could not be unlocked");
                status = DatabaseStatus::FAILED_ENCRYPT;
                return nullptr;
            }

            // Set a seed for the wallet
            {
                LOCK(wallet->cs_wallet);
                if (wallet->IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS)) {
                    wallet->SetupDescriptorScriptPubKeyMans();
                } else {
                    for (auto spk_man : wallet->GetActiveScriptPubKeyMans()) {
                        if (!spk_man->SetupGeneration()) {
                            error = Untranslated("Unable to generate initial keys");
                            status = DatabaseStatus::FAILED_CREATE;
                            return nullptr;
                        }
                    }
                }
            }

            // Relock the wallet
            wallet->Lock();
        }
    }

    NotifyWalletLoaded(context, wallet);
    AddWallet(context, wallet);
    wallet->postInitProcess();

    // Write the wallet settings
    UpdateWalletSetting(*context.chain, name, load_on_start, warnings);

    // Legacy wallets are being deprecated, warn if a newly created wallet is legacy
    if (!(wallet_creation_flags & WALLET_FLAG_DESCRIPTORS)) {
        warnings.push_back(_("Wallet created successfully. The legacy wallet type is being deprecated and support for creating and opening legacy wallets will be removed in the future."));
    }

    status = DatabaseStatus::SUCCESS;
    return wallet;
}

std::shared_ptr<CWallet> RestoreWallet(WalletContext& context, const fs::path& backup_file, const std::string& wallet_name, std::optional<bool> load_on_start, DatabaseStatus& status, bilingual_str& error, std::vector<bilingual_str>& warnings)
{
    DatabaseOptions options;
    ReadDatabaseArgs(*context.args, options);
    options.require_existing = true;

    const fs::path wallet_path = fsbridge::AbsPathJoin(GetWalletDir(), fs::u8path(wallet_name));
    auto wallet_file = wallet_path / "wallet.dat";
    std::shared_ptr<CWallet> wallet;

    try {
        if (!fs::exists(backup_file)) {
            error = Untranslated("Backup file does not exist");
            status = DatabaseStatus::FAILED_INVALID_BACKUP_FILE;
            return nullptr;
        }

        if (fs::exists(wallet_path) || !TryCreateDirectories(wallet_path)) {
            error = Untranslated(strprintf("Failed to create database path '%s'. Database already exists.", fs::PathToString(wallet_path)));
            status = DatabaseStatus::FAILED_ALREADY_EXISTS;
            return nullptr;
        }

        fs::copy_file(backup_file, wallet_file, fs::copy_options::none);

        wallet = LoadWallet(context, wallet_name, load_on_start, options, status, error, warnings);
    } catch (const std::exception& e) {
        assert(!wallet);
        if (!error.empty()) error += Untranslated("\n");
        error += strprintf(Untranslated("Unexpected exception: %s"), e.what());
    }
    if (!wallet) {
        fs::remove_all(wallet_path);
    }

    return wallet;
}

/** @defgroup mapWallet
 *
 * @{
 */

const CWalletTx* CWallet::GetWalletTx(const uint256& hash) const
{
    AssertLockHeld(cs_wallet);
    const auto it = mapWallet.find(hash);
    if (it == mapWallet.end())
        return nullptr;
    return &(it->second);
}

void CWallet::UpgradeKeyMetadata()
{
    if (IsLocked() || IsWalletFlagSet(WALLET_FLAG_KEY_ORIGIN_METADATA)) {
        return;
    }

    auto spk_man = GetLegacyScriptPubKeyMan();
    if (!spk_man) {
        return;
    }

    spk_man->UpgradeKeyMetadata();
    SetWalletFlag(WALLET_FLAG_KEY_ORIGIN_METADATA);
}

void CWallet::UpgradeDescriptorCache()
{
    if (!IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS) || IsLocked() || IsWalletFlagSet(WALLET_FLAG_LAST_HARDENED_XPUB_CACHED)) {
        return;
    }

    for (ScriptPubKeyMan* spkm : GetAllScriptPubKeyMans()) {
        DescriptorScriptPubKeyMan* desc_spkm = dynamic_cast<DescriptorScriptPubKeyMan*>(spkm);
        desc_spkm->UpgradeDescriptorCache();
    }
    SetWalletFlag(WALLET_FLAG_LAST_HARDENED_XPUB_CACHED);
}

bool CWallet::Unlock(const SecureString& strWalletPassphrase, bool expand_pq_keys)
{
    CCrypter crypter;
    CKeyingMaterial _vMasterKey;

    {
        LOCK(cs_wallet);
        for (const MasterKeyMap::value_type& pMasterKey : mapMasterKeys)
        {
            if(!crypter.SetKeyFromPassphrase(strWalletPassphrase, pMasterKey.second.vchSalt, pMasterKey.second.nDeriveIterations, pMasterKey.second.nDerivationMethod))
                return false;
            if (!crypter.Decrypt(pMasterKey.second.vchCryptedKey, _vMasterKey))
                continue; // try another master key
            if (Unlock(_vMasterKey, expand_pq_keys)) {
                // Now that we've unlocked, upgrade the key metadata
                UpgradeKeyMetadata();
                // Now that we've unlocked, upgrade the descriptor cache
                UpgradeDescriptorCache();
                return true;
            }
        }
    }
    return false;
}

bool CWallet::ChangeWalletPassphrase(const SecureString& strOldWalletPassphrase, const SecureString& strNewWalletPassphrase)
{
    bool fWasLocked = IsLocked();

    {
        LOCK2(m_relock_mutex, cs_wallet);
        Lock();

        CCrypter crypter;
        CKeyingMaterial _vMasterKey;
        for (MasterKeyMap::value_type& pMasterKey : mapMasterKeys)
        {
            if(!crypter.SetKeyFromPassphrase(strOldWalletPassphrase, pMasterKey.second.vchSalt, pMasterKey.second.nDeriveIterations, pMasterKey.second.nDerivationMethod))
                return false;
            if (!crypter.Decrypt(pMasterKey.second.vchCryptedKey, _vMasterKey))
                return false;
            if (Unlock(_vMasterKey, /*expand_pq_keys=*/false))
            {
                constexpr MillisecondsDouble target{100};
                auto start{SteadyClock::now()};
                crypter.SetKeyFromPassphrase(strNewWalletPassphrase, pMasterKey.second.vchSalt, pMasterKey.second.nDeriveIterations, pMasterKey.second.nDerivationMethod);
                pMasterKey.second.nDeriveIterations = static_cast<unsigned int>(pMasterKey.second.nDeriveIterations * target / (SteadyClock::now() - start));

                start = SteadyClock::now();
                crypter.SetKeyFromPassphrase(strNewWalletPassphrase, pMasterKey.second.vchSalt, pMasterKey.second.nDeriveIterations, pMasterKey.second.nDerivationMethod);
                pMasterKey.second.nDeriveIterations = (pMasterKey.second.nDeriveIterations + static_cast<unsigned int>(pMasterKey.second.nDeriveIterations * target / (SteadyClock::now() - start))) / 2;

                if (pMasterKey.second.nDeriveIterations < 25000)
                    pMasterKey.second.nDeriveIterations = 25000;

                WalletLogPrintf("Wallet passphrase changed to an nDeriveIterations of %i\n", pMasterKey.second.nDeriveIterations);

                if (!crypter.SetKeyFromPassphrase(strNewWalletPassphrase, pMasterKey.second.vchSalt, pMasterKey.second.nDeriveIterations, pMasterKey.second.nDerivationMethod))
                    return false;
                if (!crypter.Encrypt(_vMasterKey, pMasterKey.second.vchCryptedKey))
                    return false;
                WalletBatch(GetDatabase()).WriteMasterKey(pMasterKey.first, pMasterKey.second);
                if (fWasLocked)
                    Lock();
                return true;
            }
        }
    }

    return false;
}

void CWallet::chainStateFlushed(ChainstateRole role, const CBlockLocator& loc)
{
    // Don't update the best block until the chain is attached so that in case of a shutdown,
    // the rescan will be restarted at next startup.
    if (m_attaching_chain || role == ChainstateRole::BACKGROUND) {
        return;
    }
    WalletBatch batch(GetDatabase());
    batch.WriteBestBlock(loc);
}

void CWallet::SetMinVersion(enum WalletFeature nVersion, WalletBatch* batch_in)
{
    LOCK(cs_wallet);
    if (nWalletVersion >= nVersion)
        return;
    WalletLogPrintf("Setting minversion to %d\n", nVersion);
    nWalletVersion = nVersion;

    {
        WalletBatch* batch = batch_in ? batch_in : new WalletBatch(GetDatabase());
        if (nWalletVersion > 40000)
            batch->WriteMinVersion(nWalletVersion);
        if (!batch_in)
            delete batch;
    }
}

std::set<uint256> CWallet::GetConflicts(const uint256& txid) const
{
    std::set<uint256> result;
    AssertLockHeld(cs_wallet);

    const auto it = mapWallet.find(txid);
    if (it == mapWallet.end())
        return result;
    const CWalletTx& wtx = it->second;

    std::pair<TxSpends::const_iterator, TxSpends::const_iterator> range;

    for (const CTxIn& txin : wtx.tx->vin)
    {
        if (mapTxSpends.count(txin.prevout) <= 1)
            continue;  // No conflict if zero or one spends
        range = mapTxSpends.equal_range(txin.prevout);
        for (TxSpends::const_iterator _it = range.first; _it != range.second; ++_it)
            result.insert(_it->second);
    }
    return result;
}

bool CWallet::HasWalletSpend(const CTransactionRef& tx) const
{
    AssertLockHeld(cs_wallet);
    const Txid& txid = tx->GetHash();
    for (unsigned int i = 0; i < tx->vout.size(); ++i) {
        if (IsSpent(COutPoint(txid, i))) {
            return true;
        }
    }
    return false;
}

void CWallet::Flush()
{
    GetDatabase().Flush();
}

void CWallet::Close()
{
    GetDatabase().Close();
}

void CWallet::SyncMetaData(std::pair<TxSpends::iterator, TxSpends::iterator> range)
{
    // We want all the wallet transactions in range to have the same metadata as
    // the oldest (smallest nOrderPos).
    // So: find smallest nOrderPos:

    int nMinOrderPos = std::numeric_limits<int>::max();
    const CWalletTx* copyFrom = nullptr;
    for (TxSpends::iterator it = range.first; it != range.second; ++it) {
        const CWalletTx* wtx = &mapWallet.at(it->second);
        if (wtx->nOrderPos < nMinOrderPos) {
            nMinOrderPos = wtx->nOrderPos;
            copyFrom = wtx;
        }
    }

    if (!copyFrom) {
        return;
    }

    // Now copy data from copyFrom to rest:
    for (TxSpends::iterator it = range.first; it != range.second; ++it)
    {
        const uint256& hash = it->second;
        CWalletTx* copyTo = &mapWallet.at(hash);
        if (copyFrom == copyTo) continue;
        assert(copyFrom && "Oldest wallet transaction in range assumed to have been found.");
        if (!copyFrom->IsEquivalentTo(*copyTo)) continue;
        copyTo->mapValue = copyFrom->mapValue;
        copyTo->vOrderForm = copyFrom->vOrderForm;
        // fTimeReceivedIsTxTime not copied on purpose
        // nTimeReceived not copied on purpose
        copyTo->nTimeSmart = copyFrom->nTimeSmart;
        copyTo->fFromMe = copyFrom->fFromMe;
        // nOrderPos not copied on purpose
        // cached members not copied on purpose
    }
}

/**
 * Outpoint is spent if any non-conflicted transaction
 * spends it:
 */
bool CWallet::IsSpent(const COutPoint& outpoint) const
{
    std::pair<TxSpends::const_iterator, TxSpends::const_iterator> range;
    range = mapTxSpends.equal_range(outpoint);

    for (TxSpends::const_iterator it = range.first; it != range.second; ++it) {
        const uint256& wtxid = it->second;
        const auto mit = mapWallet.find(wtxid);
        if (mit != mapWallet.end()) {
            int depth = GetTxDepthInMainChain(mit->second);
            if (depth > 0  || (depth == 0 && !mit->second.isAbandoned()))
                return true; // Spent
        }
    }
    return false;
}

void CWallet::AddToSpends(const COutPoint& outpoint, const uint256& wtxid, WalletBatch* batch)
{
    mapTxSpends.insert(std::make_pair(outpoint, wtxid));

    if (batch) {
        UnlockCoin(outpoint, batch);
    } else {
        WalletBatch temp_batch(GetDatabase());
        UnlockCoin(outpoint, &temp_batch);
    }

    std::pair<TxSpends::iterator, TxSpends::iterator> range;
    range = mapTxSpends.equal_range(outpoint);
    SyncMetaData(range);
}


void CWallet::AddToSpends(const CWalletTx& wtx, WalletBatch* batch)
{
    if (wtx.IsCoinBase()) // Coinbases don't spend anything!
        return;

    for (const CTxIn& txin : wtx.tx->vin)
        AddToSpends(txin.prevout, wtx.GetHash(), batch);
}

namespace {
bool DerivePqctAddressForRecord(const std::vector<unsigned char>& spend_pubkey,
                                const std::vector<unsigned char>& note_pubkey,
                                std::string& address)
{
    pqct::PqctAddress parsed;
    if (!pqct::MakePqctAddress(
            Span<const unsigned char>{spend_pubkey.data(), spend_pubkey.size()},
            Span<const unsigned char>{note_pubkey.data(), note_pubkey.size()},
            parsed)) {
        return false;
    }
    address = pqct::EncodePqctAddressString(parsed);
    return !address.empty();
}

bool ValidatePQKeyRecord(const PQKeyRecord& record)
{
    if (record.version < 1 || record.version > PQKeyRecord::CURRENT_VERSION) return false;
    if (record.pubkey.empty() || record.address.empty()) return false;
    std::string expected;
    std::string error;
    if (!pq::PQAddressForKey(record.pubkey, expected, error)) return false;
    if (expected != record.address) return false;
    if (!record.encrypted && record.seckey.size() != PQCLEAN_MLDSA65_CLEAN_CRYPTO_SECRETKEYBYTES) return false;
    if (record.encrypted && record.iv.size() != 32) return false;

    if (record.version >= 2) {
        if (record.note_pubkey.size() != pq::MLKEM768_PUBKEY_SIZE ||
            record.pqct_address.empty()) {
            return false;
        }
        std::string expected_pqct;
        if (!DerivePqctAddressForRecord(record.pubkey, record.note_pubkey, expected_pqct) ||
            expected_pqct != record.pqct_address) {
            return false;
        }
        if (!record.encrypted &&
            record.note_seckey.size() != pq::MLKEM768_SECRETKEY_SIZE) {
            return false;
        }
        if (record.encrypted &&
            (record.note_seckey.empty() || record.note_iv.size() != 32)) {
            return false;
        }
    } else if (!record.note_pubkey.empty() || !record.note_seckey.empty() ||
               !record.note_iv.empty() || !record.pqct_address.empty()) {
        return false;
    }
    if (record.version >= 3 && record.purpose > 1) return false;
    return true;
}
} // namespace

const PQKeyRecord* CWallet::GetPQKeyRecord(uint32_t index) const
{
    LOCK(cs_wallet);
    if (index == 0) return m_pq_key_record ? &*m_pq_key_record : nullptr;
    const auto it = m_pq_extra_records.find(index);
    return it == m_pq_extra_records.end() ? nullptr : &it->second;
}

void CWallet::RebuildPQIndexes()
{
    LOCK(cs_wallet);
    m_pq_script_index.clear();
    m_pqct_note_index.clear();
    auto add = [&](uint32_t index, const PQKeyRecord& record) {
        if (!record.pubkey.empty()) {
            const CScript witness_script = pq::BuildPQWitnessScript(
                Span<const unsigned char>{record.pubkey.data(), record.pubkey.size()});
            uint256 witness_hash;
            CSHA256().Write(witness_script.data(), witness_script.size()).Finalize(witness_hash.begin());
            m_pq_script_index[CScript() << OP_0 << ToByteVector(witness_hash)] = index;
        }
        if (record.version >= 2 && !record.note_pubkey.empty()) {
            m_pqct_note_index[record.note_pubkey] = index;
        }
    };
    if (m_pq_key_record) add(0, *m_pq_key_record);
    for (const auto& [index, record] : m_pq_extra_records) add(index, record);
}

void CWallet::NotePQTransactionOutputs(const CTransaction& tx)
{
    AssertLockHeld(cs_wallet);
    if (!m_pq_used_indexes_built) return;
    for (const CTxOut& txout : tx.vout) {
        const auto script_it = m_pq_script_index.find(txout.scriptPubKey);
        if (script_it != m_pq_script_index.end()) {
            m_pq_used_indexes.insert(script_it->second);
            continue;
        }
        pqct::PqctAddress address;
        if (pqct::ParsePqctScriptPubKey(
                txout.scriptPubKey.data(), txout.scriptPubKey.size(), address)) {
            const auto note_it = m_pqct_note_index.find(address.note_public_key);
            if (note_it != m_pqct_note_index.end()) {
                m_pq_used_indexes.insert(note_it->second);
            }
        }
    }
}

void CWallet::RebuildPQUsedIndexes()
{
    AssertLockHeld(cs_wallet);
    m_pq_used_indexes.clear();
    m_pq_used_indexes_built = true;
    for (const auto& entry : mapWallet) {
        NotePQTransactionOutputs(*entry.second.tx);
    }
}

bool CWallet::HasPQKey() const
{
    return HasPQKey(0);
}

bool CWallet::HasPQKey(uint32_t index) const
{
    LOCK(cs_wallet);
    return GetPQKeyRecord(index) != nullptr;
}

bool CWallet::HasPQCTKey() const
{
    return HasPQCTKey(0);
}

bool CWallet::HasPQCTKey(uint32_t index) const
{
    LOCK(cs_wallet);
    const PQKeyRecord* record = GetPQKeyRecord(index);
    return record && record->version >= 2 &&
           !record->note_pubkey.empty() && !record->pqct_address.empty();
}

std::string CWallet::GetPQAddress() const
{
    return GetPQAddress(0);
}

std::string CWallet::GetPQAddress(uint32_t index) const
{
    LOCK(cs_wallet);
    const PQKeyRecord* record = GetPQKeyRecord(index);
    return record ? record->address : std::string{};
}

std::string CWallet::GetPQCTAddress() const
{
    return GetPQCTAddress(0);
}

std::string CWallet::GetPQCTAddress(uint32_t index) const
{
    LOCK(cs_wallet);
    const PQKeyRecord* record = GetPQKeyRecord(index);
    return record && record->version >= 2 ? record->pqct_address : std::string{};
}

int32_t CWallet::GetPQKeyCreatedHeight() const
{
    return GetPQKeyCreatedHeight(0);
}

int32_t CWallet::GetPQKeyCreatedHeight(uint32_t index) const
{
    LOCK(cs_wallet);
    const PQKeyRecord* record = GetPQKeyRecord(index);
    return record ? record->created_height : -1;
}

bool CWallet::IsPQScript(const CScript& script) const
{
    LOCK(cs_wallet);
    return m_pq_script_index.count(script) != 0;
}

bool CWallet::IsPQCTScript(const CScript& script) const
{
    LOCK(cs_wallet);
    pqct::PqctAddress address;
    if (script.empty() || !pqct::ParsePqctScriptPubKey(script.data(), script.size(), address)) {
        return false;
    }
    return m_pqct_note_index.count(address.note_public_key) != 0;
}

bool CWallet::HasPQInput(const CMutableTransaction& tx) const
{
    LOCK(cs_wallet);
    for (const CTxIn& txin : tx.vin) {
        const auto it = mapWallet.find(txin.prevout.hash);
        if (it == mapWallet.end() || txin.prevout.n >= it->second.tx->vout.size()) continue;
        const CScript& script = it->second.tx->vout[txin.prevout.n].scriptPubKey;
        if (IsPQScript(script) || IsPQMultisigScript(script)) return true;
    }
    return false;
}

CScript CWallet::GetPQScript() const
{
    return GetPQScript(0);
}

CScript CWallet::GetPQScript(uint32_t index) const
{
    LOCK(cs_wallet);
    const PQKeyRecord* record = GetPQKeyRecord(index);
    if (!record) return CScript{};
    const CScript witness_script = pq::BuildPQWitnessScript(
        Span<const unsigned char>{record->pubkey.data(), record->pubkey.size()});
    uint256 witness_hash;
    CSHA256().Write(witness_script.data(), witness_script.size()).Finalize(witness_hash.begin());
    return CScript() << OP_0 << ToByteVector(witness_hash);
}

CScript CWallet::GetPQMultisigScriptPubKey(const CScript& witness_script) const
{
    if (witness_script.empty()) return {};
    uint256 witness_hash;
    CSHA256().Write(witness_script.data(), witness_script.size()).Finalize(witness_hash.begin());
    return CScript() << OP_0 << ToByteVector(witness_hash);
}

std::string CWallet::GetPQMultisigAddress(const CScript& witness_script) const
{
    if (witness_script.empty()) return {};
    uint256 witness_hash;
    CSHA256().Write(witness_script.data(), witness_script.size()).Finalize(witness_hash.begin());
    return EncodeDestination(WitnessV0ScriptHash(witness_hash));
}

bool CWallet::IsPQMultisigScript(const CScript& script) const
{
    LOCK(cs_wallet);
    return m_pq_multisig_scripts.count(script) != 0;
}

CScript CWallet::GetPQMultisigWitnessScript(const CScript& script) const
{
    LOCK(cs_wallet);
    const auto it = m_pq_multisig_scripts.find(script);
    return it == m_pq_multisig_scripts.end() ? CScript{} : it->second;
}

std::vector<CScript> CWallet::GetPQMultisigWitnessScripts() const
{
    LOCK(cs_wallet);
    std::vector<CScript> result;
    result.reserve(m_pq_multisig_scripts.size());
    for (const auto& entry : m_pq_multisig_scripts) result.push_back(entry.second);
    return result;
}

bool CWallet::HasPQMultisigKey(const CScript& witness_script) const
{
    LOCK(cs_wallet);
    pq::PQMultisigScript multisig;
    if (!pq::ParsePQMultisigWitnessScript(witness_script, multisig)) return false;
    const auto has_key = [&](const std::vector<unsigned char>& pubkey) {
        uint256 hash;
        CSHA256().Write(pubkey.data(), pubkey.size()).Finalize(hash.begin());
        return std::find(multisig.hashes.begin(), multisig.hashes.end(), hash) != multisig.hashes.end();
    };
    if (m_pq_key_record && has_key(m_pq_key_record->pubkey)) return true;
    for (const auto& entry : m_pq_extra_records) {
        if (has_key(entry.second.pubkey)) return true;
    }
    return false;
}

bool CWallet::CanSpendPQMultisig(const CScript& witness_script) const
{
    LOCK(cs_wallet);
    pq::PQMultisigScript multisig;
    if (!pq::ParsePQMultisigWitnessScript(witness_script, multisig)) return false;
    unsigned int local_keys{0};
    const auto add_key = [&](const std::vector<unsigned char>& pubkey) {
        uint256 hash;
        CSHA256().Write(pubkey.data(), pubkey.size()).Finalize(hash.begin());
        if (std::find(multisig.hashes.begin(), multisig.hashes.end(), hash) != multisig.hashes.end()) {
            ++local_keys;
        }
    };
    if (m_pq_key_record) add_key(m_pq_key_record->pubkey);
    for (const auto& entry : m_pq_extra_records) add_key(entry.second.pubkey);
    return local_keys >= multisig.m;
}

bool CWallet::SavePQMultisigSet(WalletBatch& batch)
{
    PQMultisigSet set;
    set.witness_scripts.reserve(m_pq_multisig_scripts.size());
    for (const auto& entry : m_pq_multisig_scripts) set.witness_scripts.push_back(entry.second);
    return batch.WritePQMultisigSet(set);
}

bool CWallet::LoadPQMultisigSet(const PQMultisigSet& set)
{
    LOCK(cs_wallet);
    if (set.version != PQMultisigSet::CURRENT_VERSION) return false;
    for (const CScript& witness_script : set.witness_scripts) {
        pq::PQMultisigScript parsed;
        if (!pq::ParsePQMultisigWitnessScript(witness_script, parsed)) return false;
        const CScript script_pub_key = GetPQMultisigScriptPubKey(witness_script);
        if (script_pub_key.empty()) return false;
        m_pq_multisig_scripts[script_pub_key] = witness_script;
    }
    return true;
}

bool CWallet::ImportPQMultisig(const CScript& witness_script, std::string& error)
{
    LOCK(cs_wallet);
    pq::PQMultisigScript parsed;
    if (!pq::ParsePQMultisigWitnessScript(witness_script, parsed)) {
        error = "witnessScript is not a canonical transparent PQ M-of-N template";
        return false;
    }
    const CScript script_pub_key = GetPQMultisigScriptPubKey(witness_script);
    if (script_pub_key.empty()) {
        error = "could not build PQ multisig scriptPubKey";
        return false;
    }
    if (m_pq_multisig_scripts.count(script_pub_key) != 0) return true;
    m_pq_multisig_scripts[script_pub_key] = witness_script;
    WalletBatch batch(GetDatabase());
    if (!SavePQMultisigSet(batch)) {
        m_pq_multisig_scripts.erase(script_pub_key);
        error = "could not persist PQ multisig script";
        return false;
    }
    return true;
}

CScript CWallet::GetPQCTScript() const
{
    return GetPQCTScript(0);
}

CScript CWallet::GetPQCTScript(uint32_t index) const
{
    LOCK(cs_wallet);
    const PQKeyRecord* record = GetPQKeyRecord(index);
    if (!record || record->version < 2 || record->note_pubkey.empty()) return CScript{};
    pqct::PqctAddress address;
    if (!pqct::MakePqctAddress(
            Span<const unsigned char>{record->pubkey.data(), record->pubkey.size()},
            Span<const unsigned char>{record->note_pubkey.data(), record->note_pubkey.size()},
            address)) {
        return CScript{};
    }
    const std::vector<unsigned char> script = pqct::SerializePqctScriptPubKey(address);
    if (script.empty()) return CScript{};
    return CScript(script.begin(), script.end());
}

std::vector<uint32_t> CWallet::GetPQAddressIndexes() const
{
    LOCK(cs_wallet);
    std::vector<uint32_t> result;
    if (m_pq_key_record) result.push_back(0);
    for (const auto& [index, record] : m_pq_extra_records) result.push_back(index);
    return result;
}

std::set<uint32_t> CWallet::GetPQUsedIndexes()
{
    LOCK(cs_wallet);
    if (!m_pq_used_indexes_built) RebuildPQUsedIndexes();
    return m_pq_used_indexes;
}

uint32_t CWallet::GetPQNextExternalIndex() const
{
    LOCK(cs_wallet);
    return m_pq_next_external;
}

uint32_t CWallet::GetPQNextInternalIndex() const
{
    LOCK(cs_wallet);
    return m_pq_next_internal;
}

bool CWallet::LoadPQKeyRecord(const PQKeyRecord& record)
{
    if (!ValidatePQKeyRecord(record)) return false;
    if (record.version >= 3 && record.index != 0) return false;

    PQKeyRecord stored = record;
    stored.index = 0;
    stored.purpose = 0;
    stored.used = true;
    m_pq_key_record = stored;
    m_pq_seckey.clear();
    m_pqct_note_seckey.clear();
    if (!stored.encrypted) {
        m_pq_seckey.assign(stored.seckey.begin(), stored.seckey.end());
        if (stored.version >= 2) {
            m_pqct_note_seckey.assign(stored.note_seckey.begin(), stored.note_seckey.end());
        }
    }
    RebuildPQIndexes();
    return true;
}

bool CWallet::LoadPQExtraSet(const PQKeyExtraSet& extra)
{
    LOCK(cs_wallet);
    if (extra.version != PQKeyExtraSet::CURRENT_VERSION) return false;
    if (extra.next_external == 0 || extra.next_external > 1000) return false;
    if (extra.next_internal < 1000 || extra.next_internal > 2000) return false;
    m_pq_extra_records.clear();
    m_pq_extra_seckeys.clear();
    m_pq_extra_note_seckeys.clear();
    for (const auto& [index, record] : extra.keys) {
        if (index == 0 || index != record.index) return false;
        if (record.version < 3 || !ValidatePQKeyRecord(record)) return false;
        if (record.purpose == 0) {
            if (index >= 1000) return false;
        } else {
            if (index < 1000 || index >= 2000) return false;
        }
        m_pq_extra_records[index] = record;
        if (!record.encrypted) {
            if (record.seckey.size() == PQCLEAN_MLDSA65_CLEAN_CRYPTO_SECRETKEYBYTES) {
                m_pq_extra_seckeys[index].assign(record.seckey.begin(), record.seckey.end());
            }
            if (record.version >= 2 && record.note_seckey.size() == pq::MLKEM768_SECRETKEY_SIZE) {
                m_pq_extra_note_seckeys[index].assign(record.note_seckey.begin(), record.note_seckey.end());
            }
        }
    }
    // v2.5.5 seed recovery filled the whole index space and left these pointers
    // at the hard limits. Treat a limit pointer as "scan from the beginning";
    // GenerateNextPQKey skips keys already present in wallet transactions and
    // allocates the remaining derived keys.
    m_pq_next_external = extra.next_external == 1000 ? 1 : extra.next_external;
    m_pq_next_internal = extra.next_internal == 2000 ? 1000 : extra.next_internal;
    RebuildPQIndexes();
    return true;
}

bool CWallet::SavePQKeyRecord(WalletBatch& batch)
{
    LOCK(cs_wallet);
    return m_pq_key_record && batch.WritePQKey(*m_pq_key_record);
}

bool CWallet::SavePQExtraSet(WalletBatch& batch)
{
    LOCK(cs_wallet);
    PQKeyExtraSet extra;
    extra.next_external = m_pq_next_external;
    extra.next_internal = m_pq_next_internal;
    extra.keys = m_pq_extra_records;
    if (!batch.WritePQExtraSet(extra)) return false;
    if (GetVersion() < FEATURE_PQ_MULTI) {
        SetMinVersion(FEATURE_PQ_MULTI, &batch);
    }
    return true;
}

bool CWallet::SavePQSeed(WalletBatch& batch)
{
    LOCK(cs_wallet);
    return m_pq_seed_record && batch.WritePQSeed(*m_pq_seed_record);
}

bool CWallet::HasPQSeed() const
{
    LOCK(cs_wallet);
    return m_pq_seed_record.has_value();
}

bool CWallet::HasPQSeedLegacyKeys() const
{
    LOCK(cs_wallet);
    return m_pq_seed_record && m_pq_seed_record->legacy_keys;
}

bool CWallet::EnsurePQSeed()
{
    LOCK(cs_wallet);
    if (m_pq_seed_record) {
        return m_pq_seed.size() == 32;
    }
    if (IsCrypted() && IsLocked()) return false;

    std::vector<unsigned char, secure_allocator<unsigned char>> seed(32);
    GetStrongRandBytes(Span<unsigned char>{seed.data(), seed.size()});

    PQSeedRecord record;
    record.version = PQSeedRecord::CURRENT_VERSION;
    record.seed.assign(seed.begin(), seed.end());
    record.legacy_keys = m_pq_key_record.has_value() || !m_pq_extra_records.empty();
    if (IsCrypted()) {
        if (vMasterKey.empty()) return false;
        CKeyingMaterial plain(seed.begin(), seed.end());
        uint256 iv;
        GetStrongRandBytes(iv);
        std::vector<unsigned char> ciphertext;
        if (!EncryptSecret(vMasterKey, plain, iv, ciphertext)) return false;
        record.seed.assign(ciphertext.begin(), ciphertext.end());
        record.iv.assign(iv.begin(), iv.end());
        record.encrypted = true;
    }

    WalletBatch batch(GetDatabase());
    if (GetVersion() < FEATURE_PQ_SEED) SetMinVersion(FEATURE_PQ_SEED, &batch);
    if (!batch.WritePQSeed(record)) return false;
    m_pq_seed_record = record;
    m_pq_seed = seed;
    return true;
}

bool CWallet::GetPQSeed(std::vector<unsigned char>& seed) const
{
    LOCK(cs_wallet);
    if (m_pq_seed.size() != 32) return false;
    seed.assign(m_pq_seed.begin(), m_pq_seed.end());
    return true;
}

bool CWallet::LoadPQSeed(const PQSeedRecord& record)
{
    LOCK(cs_wallet);
    if (record.version < 1 || record.version > PQSeedRecord::CURRENT_VERSION) return false;
    if (record.encrypted) {
        if (record.seed.size() != 48 || record.iv.size() != 32) return false;
    } else {
        if (record.seed.size() != 32 || !record.iv.empty()) return false;
    }
    m_pq_seed_record = record;
    m_pq_seed.clear();
    if (!record.encrypted) {
        m_pq_seed.assign(record.seed.begin(), record.seed.end());
    }
    return true;
}

bool CWallet::GenerateAllPQKeysFromSeed(std::string& error)
{
    LOCK(cs_wallet);
    if (!m_pq_seed_record || m_pq_seed.size() != 32) {
        error = "PQ recovery seed is not available; unlock the wallet first";
        return false;
    }
    for (uint32_t index = 0; index <= 1999; ++index) {
        if (HasPQKey(index)) continue;
        const uint8_t purpose = index < 1000 ? 0 : 1;
        if (!GeneratePQKeyAtIndex(index, purpose, /*batch_mode=*/true)) {
            error = strprintf("Unable to derive PQ key at index %u", index);
            return false;
        }
    }
    // Recovery derives the whole current index space so every historical
    // address can be found by a rescan. Keep allocation pointers at the first
    // slots: GenerateNextPQKey skips transaction-used entries and reuses the
    // remaining derived keys instead of reporting the index space exhausted.
    m_pq_next_external = 1;
    m_pq_next_internal = 1000;
    if (!m_pq_extra_records.empty()) {
        WalletBatch batch(GetDatabase());
        if (!SavePQExtraSet(batch)) {
            error = "Unable to save derived PQ keys";
            return false;
        }
    }
    RebuildPQIndexes();
    return true;
}

bool CWallet::ExpandPQSeedKeys(bool& derived_any)
{
    LOCK(cs_wallet);
    derived_any = false;
    if (!m_pq_seed_record || m_pq_seed.size() != 32) return false;
    if (m_pq_key_record && m_pq_extra_records.size() == 1999) return true;

    // Deriving the whole space must not move the live allocation cursors.
    const uint32_t old_next_external = m_pq_next_external;
    const uint32_t old_next_internal = m_pq_next_internal;
    bool ok = true;
    for (uint32_t index = 0; index <= 1999; ++index) {
        if (HasPQKey(index)) continue;
        const uint8_t purpose = index < 1000 ? 0 : 1;
        if (!GeneratePQKeyAtIndex(index, purpose, /*batch_mode=*/true)) {
            ok = false;
            break;
        }
        derived_any = true;
    }
    m_pq_next_external = old_next_external;
    m_pq_next_internal = old_next_internal;
    if (!ok) return false;
    if (derived_any) {
        if (!m_pq_extra_records.empty()) {
            WalletBatch batch(GetDatabase());
            if (!SavePQExtraSet(batch)) return false;
        }
        RebuildPQIndexes();
        m_needs_pq_rescan = true;
        WalletBatch state_batch(GetDatabase());
        if (!state_batch.WritePQRescan(true)) {
            WalletLogPrintf("Warning: Unable to persist pending PQ recovery rescan state\n");
        }
    }
    return true;
}

bool CWallet::ExpandPQSeedWindow(bool& derived_any)
{
    LOCK(cs_wallet);
    derived_any = false;
    if (!m_pq_seed_record || m_pq_seed.size() != 32) return false;

    // A backup made immediately after wallet creation contains the seed but no
    // PQ key record. Derive the first receive/change window so a subsequent
    // address and its funds can still be discovered, without expanding the
    // entire 2000-key space for every seeded wallet.
    const uint32_t old_next_external = m_pq_next_external;
    const uint32_t old_next_internal = m_pq_next_internal;
    bool ok = true;
    auto derive = [&](uint32_t index, uint8_t purpose) {
        if (HasPQKey(index)) return true;
        if (!GeneratePQKeyAtIndex(index, purpose, /*batch_mode=*/true)) return false;
        derived_any = true;
        return true;
    };
    for (uint32_t index = 0; index <= 19 && ok; ++index) {
        ok = derive(index, 0);
    }
    for (uint32_t index = 1000; index <= 1019 && ok; ++index) {
        ok = derive(index, 1);
    }
    m_pq_next_external = old_next_external;
    m_pq_next_internal = old_next_internal;
    if (!ok) return false;
    if (derived_any) {
        if (!m_pq_extra_records.empty()) {
            WalletBatch batch(GetDatabase());
            if (!SavePQExtraSet(batch)) return false;
        }
        RebuildPQIndexes();
        // Unencrypted LoadWallet() derives this window before AttachChain, so
        // the normal locator-based wallet rescan finds the first post-backup
        // transactions. The encrypted unlock path sets the pending flag itself.
    }
    return true;
}

bool CWallet::LoadPQRescan(bool required)
{
    LOCK(cs_wallet);
    m_needs_pq_rescan = required;
    return true;
}

bool CWallet::IsPQRescanPending() const
{
    LOCK(cs_wallet);
    return m_needs_pq_rescan;
}

void CWallet::SetPQRescanRequired(bool required)
{
    LOCK(cs_wallet);
    m_needs_pq_rescan = required;
    WalletBatch batch(GetDatabase());
    if (!batch.WritePQRescan(required)) {
        WalletLogPrintf("Warning: Unable to persist PQ recovery rescan state (%s)\n", required ? "true" : "false");
    }
}

bool CWallet::RescanPQSeedKeysIfNeeded()
{
    bool needs_rescan = false;
    bool locked = false;
    {
        LOCK(cs_wallet);
        needs_rescan = m_needs_pq_rescan;
        locked = IsCrypted() && IsLocked();
    }
    if (!needs_rescan) return true;
    if (locked) {
        WalletLogPrintf("RCPU PQ: pending recovery rescan deferred because the wallet is locked\n");
        return true; // retried after a later interactive unlock
    }
    if (!m_chain) return false;

    int64_t start_time = GetBirthTime();
    if (start_time == std::numeric_limits<int64_t>::max()) start_time = 0;

    uint256 start_block;
    int start_height = 0;
    const bool start = chain().findFirstBlockWithTimeAndHeight(
        start_time - TIMESTAMP_WINDOW, 0,
        FoundBlock().hash(start_block).height(start_height));
    if (!start) {
        // Nothing in this chain is old enough to need scanning.
        SetPQRescanRequired(false);
        return true;
    }

    WalletRescanReserver reserver(*this);
    if (!reserver.reserve()) {
        WalletLogPrintf("RCPU PQ: rescan is already in progress; seed-expansion rescan retained\n");
        return false;
    }
    WalletLogPrintf("RCPU PQ: rescanning from birth time %d after seed-backed keys were expanded\n", start_time);
    const ScanResult result = ScanForWalletTransactions(
        start_block, start_height, /*max_height=*/{}, reserver, /*fUpdate=*/true, /*save_progress=*/false);
    if (result.status != ScanResult::SUCCESS) {
        WalletLogPrintf("RCPU PQ: recovery rescan incomplete; it remains pending for a later retry\n");
        return false;
    }
    SetPQRescanRequired(false);
    return true;
}

bool CWallet::ImportPQSeed(const std::vector<unsigned char>& seed, std::string& error)
{
    LOCK(cs_wallet);
    if (seed.size() != 32) {
        error = "PQ recovery seed must be exactly 32 bytes (64 hex characters)";
        return false;
    }
    if (std::all_of(seed.begin(), seed.end(), [](unsigned char byte) { return byte == 0; })) {
        error = "PQ recovery seed must not be all zero";
        return false;
    }
    if (IsCrypted() && IsLocked()) {
        error = "Wallet is locked; unlock it before importing a PQ recovery seed";
        return false;
    }
    bool replace_existing = false;
    if (m_pq_seed_record) {
        const bool same_seed = m_pq_seed.size() == 32 &&
                               std::equal(seed.begin(), seed.end(), m_pq_seed.begin());
        if (!same_seed) {
            if (m_pq_key_record || !m_pq_extra_records.empty()) {
                error = "Wallet already has a different PQ recovery seed and existing PQ keys";
                return false;
            }
            replace_existing = true;
        }
    }
    if (!m_pq_seed_record || replace_existing) {
        PQSeedRecord record;
        record.version = PQSeedRecord::CURRENT_VERSION;
        record.seed.assign(seed.begin(), seed.end());
        record.legacy_keys = m_pq_key_record.has_value() || !m_pq_extra_records.empty();
        if (IsCrypted()) {
            if (vMasterKey.empty()) {
                error = "Wallet master key is unavailable";
                return false;
            }
            CKeyingMaterial plain(seed.begin(), seed.end());
            uint256 iv;
            GetStrongRandBytes(iv);
            std::vector<unsigned char> ciphertext;
            if (!EncryptSecret(vMasterKey, plain, iv, ciphertext)) {
                error = "Unable to encrypt PQ recovery seed";
                return false;
            }
            record.seed.assign(ciphertext.begin(), ciphertext.end());
            record.iv.assign(iv.begin(), iv.end());
            record.encrypted = true;
        }
        WalletBatch batch(GetDatabase());
        if (GetVersion() < FEATURE_PQ_SEED) SetMinVersion(FEATURE_PQ_SEED, &batch);
        if (!batch.WritePQSeed(record)) {
            error = "Unable to save PQ recovery seed";
            return false;
        }
        m_pq_seed_record = record;
        m_pq_seed.assign(seed.begin(), seed.end());
    }
    if (!GenerateAllPQKeysFromSeed(error)) return false;
    SetPQRescanRequired(true);
    return true;
}

bool CWallet::GeneratePQKey()
{
    return GeneratePQKeyAtIndex(0, 0);
}

struct SensitiveBufferGuard {
    void* data;
    size_t size;
    ~SensitiveBufferGuard() { memory_cleanse(data, size); }
};

static std::array<unsigned char, 64> DerivePQKeyMaterial(const std::vector<unsigned char, secure_allocator<unsigned char>>& seed,
                                                         uint32_t index, uint8_t purpose)
{
    static constexpr char label[] = "RCPU-PQ-KEY-DERIVE-v1";
    const unsigned char index_le[4] = {
        static_cast<unsigned char>(index & 0xff),
        static_cast<unsigned char>((index >> 8) & 0xff),
        static_cast<unsigned char>((index >> 16) & 0xff),
        static_cast<unsigned char>((index >> 24) & 0xff),
    };
    CHMAC_SHA512 hmac(seed.data(), seed.size());
    hmac.Write(reinterpret_cast<const unsigned char*>(label), sizeof(label) - 1);
    hmac.Write(index_le, sizeof(index_le));
    hmac.Write(&purpose, 1);
    std::array<unsigned char, 64> out{};
    hmac.Finalize(out.data());
    return out;
}

static std::array<unsigned char, 32> DerivePQKeyZMaterial(const std::vector<unsigned char, secure_allocator<unsigned char>>& seed,
                                                          uint32_t index, uint8_t purpose)
{
    static constexpr char label[] = "RCPU-PQ-KEY-DERIVE-Z-v1";
    const unsigned char index_le[4] = {
        static_cast<unsigned char>(index & 0xff),
        static_cast<unsigned char>((index >> 8) & 0xff),
        static_cast<unsigned char>((index >> 16) & 0xff),
        static_cast<unsigned char>((index >> 24) & 0xff),
    };
    CHMAC_SHA512 hmac(seed.data(), seed.size());
    hmac.Write(reinterpret_cast<const unsigned char*>(label), sizeof(label) - 1);
    hmac.Write(index_le, sizeof(index_le));
    hmac.Write(&purpose, 1);
    std::array<unsigned char, 64> out{};
    hmac.Finalize(out.data());
    std::array<unsigned char, 32> result{};
    std::copy(out.begin(), out.begin() + result.size(), result.begin());
    memory_cleanse(out.data(), out.size());
    return result;
}

bool CWallet::GeneratePQKeyAtIndex(uint32_t index, uint8_t purpose, bool batch_mode)
{
    LOCK(cs_wallet);
    if (index == 0 && m_pq_key_record) return true;
    if (index != 0 && m_pq_extra_records.count(index) != 0) return false;
    if (purpose > 1) return false;
    if (index != 0 && ((purpose == 0 && index >= 1000) || (purpose == 1 && (index < 1000 || index >= 2000)))) return false;
    if (IsCrypted() && IsLocked()) return false;
    if (!m_pq_seed_record || m_pq_seed.size() != 32) {
        if (!EnsurePQSeed()) return false;
    }

    auto material = DerivePQKeyMaterial(m_pq_seed, index, purpose);
    SensitiveBufferGuard material_guard{material.data(), material.size()};
    PQKeyRecord record;
    record.version = PQKeyRecord::CURRENT_VERSION;
    std::vector<unsigned char> public_key;
    std::vector<unsigned char> secret_key;
    if (!pq::MLDSA65KeyPairFromSeed(public_key, secret_key,
            Span<const unsigned char>{material.data(), pq::MLDSA65_SEED_SIZE})) return false;
    SensitiveBufferGuard dsa_secret_guard{secret_key.data(), secret_key.size()};
    record.pubkey = std::move(public_key);
    record.seckey.assign(secret_key.begin(), secret_key.end());

    std::array<unsigned char, pq::MLKEM768_SEED_SIZE> kem_coins{};
    SensitiveBufferGuard kem_guard{kem_coins.data(), kem_coins.size()};
    std::copy(material.begin() + pq::MLDSA65_SEED_SIZE, material.end(), kem_coins.begin());
    auto z_material = DerivePQKeyZMaterial(m_pq_seed, index, purpose);
    SensitiveBufferGuard z_guard{z_material.data(), z_material.size()};
    std::copy(z_material.begin(), z_material.end(), kem_coins.begin() + pq::MLKEM768_SHARED_SECRET_SIZE);
    pqct::PqctNoteKey note_key;
    if (!pqct::GeneratePqctNoteKeyFromSeed(note_key,
            Span<const unsigned char>{kem_coins.data(), kem_coins.size()})) return false;
    SensitiveBufferGuard note_secret_guard{note_key.secret_key.data(), note_key.secret_key.size()};
    record.note_pubkey = note_key.public_key;
    record.note_seckey.assign(note_key.secret_key.begin(), note_key.secret_key.end());

    std::string error;
    if (!pq::PQAddressForKey(record.pubkey, record.address, error)) return false;
    if (!DerivePqctAddressForRecord(record.pubkey, record.note_pubkey, record.pqct_address)) return false;
    record.created_height = GetLastBlockHeightOrZero();
    record.index = index;
    record.purpose = purpose;
    record.used = true;

    CKeyingMaterial plain_secret(record.seckey.begin(), record.seckey.end());
    CKeyingMaterial plain_note_secret(note_key.secret_key.begin(), note_key.secret_key.end());
    if (IsCrypted()) {
        if (vMasterKey.empty()) return false;

        uint256 iv;
        GetStrongRandBytes(iv);
        std::vector<unsigned char> ciphertext;
        if (!EncryptSecret(vMasterKey, plain_secret, iv, ciphertext)) return false;
        record.seckey.assign(ciphertext.begin(), ciphertext.end());
        record.iv.assign(iv.begin(), iv.end());

        uint256 note_iv;
        GetStrongRandBytes(note_iv);
        std::vector<unsigned char> note_ciphertext;
        if (!EncryptSecret(vMasterKey, plain_note_secret, note_iv, note_ciphertext)) return false;
        record.note_seckey.assign(note_ciphertext.begin(), note_ciphertext.end());
        record.note_iv.assign(note_iv.begin(), note_iv.end());
        record.encrypted = true;
    }

    WalletBatch batch(GetDatabase());
    if (index == 0) {
        if (!batch.WritePQKey(record)) return false;
        m_pq_key_record = record;
        m_pq_seckey.assign(plain_secret.begin(), plain_secret.end());
        m_pqct_note_seckey.assign(plain_note_secret.begin(), plain_note_secret.end());
    } else {
        const uint32_t old_next = purpose == 0 ? m_pq_next_external : m_pq_next_internal;
        m_pq_extra_records[index] = record;
        if (purpose == 0) {
            m_pq_next_external = std::max(m_pq_next_external, index + 1);
        } else {
            m_pq_next_internal = std::max(m_pq_next_internal, index + 1);
        }
        if (!batch_mode && !SavePQExtraSet(batch)) {
            m_pq_extra_records.erase(index);
            if (purpose == 0) m_pq_next_external = old_next; else m_pq_next_internal = old_next;
            return false;
        }
        m_pq_extra_seckeys[index].assign(plain_secret.begin(), plain_secret.end());
        m_pq_extra_note_seckeys[index].assign(plain_note_secret.begin(), plain_note_secret.end());
    }
    if (!batch_mode) RebuildPQIndexes();
    return true;
}

bool CWallet::GenerateNextPQKey(uint8_t purpose, std::string& address, uint32_t* out_index)
{
    LOCK(cs_wallet);
    if (purpose > 1) return false;
    if (m_needs_pq_rescan) {
        WalletLogPrintf("RCPU PQ: refusing to allocate a new address while a recovery rescan is pending\n");
        return false;
    }
    if (!m_pq_key_record) {
        if (!GeneratePQKeyAtIndex(0, 0)) return false;
        if (purpose == 0) {
            address = GetPQAddress(0);
            if (out_index) *out_index = 0;
            return !address.empty();
        }
    }
    if (!m_pq_used_indexes_built) RebuildPQUsedIndexes();
    uint32_t index = purpose == 0 ? m_pq_next_external : m_pq_next_internal;
    const uint32_t limit = purpose == 0 ? 1000 : 2000;
    while (index < limit) {
        if (HasPQKey(index)) {
            if (m_pq_used_indexes.count(index) != 0) {
                ++index;
                continue;
            }
            const uint32_t old_next = purpose == 0 ? m_pq_next_external : m_pq_next_internal;
            if (purpose == 0) {
                m_pq_next_external = index + 1;
            } else {
                m_pq_next_internal = index + 1;
            }
            WalletBatch batch(GetDatabase());
            if (!SavePQExtraSet(batch)) {
                if (purpose == 0) m_pq_next_external = old_next; else m_pq_next_internal = old_next;
                return false;
            }
            address = GetPQAddress(index);
            if (out_index) *out_index = index;
            return !address.empty();
        }
        if (!GeneratePQKeyAtIndex(index, purpose)) return false;
        address = GetPQAddress(index);
        if (out_index) *out_index = index;
        return !address.empty();
    }
    if (purpose == 0 && m_pq_next_external != limit) {
        m_pq_next_external = limit;
        WalletBatch batch(GetDatabase());
        if (!SavePQExtraSet(batch)) return false;
    } else if (purpose == 1 && m_pq_next_internal != limit) {
        m_pq_next_internal = limit;
        WalletBatch batch(GetDatabase());
        if (!SavePQExtraSet(batch)) return false;
    }
    return false;
}

bool CWallet::GetOrCreatePQChangeAddress(std::string& address, uint32_t* out_index)
{
    LOCK(cs_wallet);
    // Reuse the most recently allocated internal index while it has never
    // appeared in a wallet transaction. Failed/retried transaction construction
    // (fee estimation, fundrawtransaction retries, PSBT construction) therefore
    // does not burn a fresh key each time. The used-index set is built once and
    // then maintained incrementally as wallet transactions are added.
    if (!m_pq_used_indexes_built) RebuildPQUsedIndexes();
    if (m_pq_next_internal > 1000) {
        const uint32_t candidate = m_pq_next_internal - 1;
        const auto it = m_pq_extra_records.find(candidate);
        if (it != m_pq_extra_records.end() && it->second.purpose == 1 &&
            m_pq_used_indexes.count(candidate) == 0) {
            address = GetPQAddress(candidate);
            if (out_index) *out_index = candidate;
            return !address.empty();
        }
    }
    return GenerateNextPQKey(1, address, out_index);
}

bool CWallet::GeneratePQCTNoteKey()
{
    LOCK(cs_wallet);
    if (!m_pq_key_record) return false;
    if (HasPQCTKey()) return true;
    if (IsCrypted() && IsLocked()) return false;
    if (m_pq_key_record->encrypted != IsCrypted()) return false;

    PQKeyRecord record = *m_pq_key_record;
    pqct::PqctNoteKey note_key;
    if (!pqct::GeneratePqctNoteKey(note_key)) return false;
    record.note_pubkey = note_key.public_key;
    record.note_seckey.assign(note_key.secret_key.begin(), note_key.secret_key.end());
    record.note_iv.clear();
    if (!DerivePqctAddressForRecord(record.pubkey, record.note_pubkey, record.pqct_address)) {
        return false;
    }

    CKeyingMaterial plain_note_secret(note_key.secret_key.begin(), note_key.secret_key.end());
    if (IsCrypted()) {
        if (vMasterKey.empty()) return false;
        uint256 note_iv;
        GetStrongRandBytes(note_iv);
        std::vector<unsigned char> note_ciphertext;
        if (!EncryptSecret(vMasterKey, plain_note_secret, note_iv, note_ciphertext)) return false;
        record.note_seckey.assign(note_ciphertext.begin(), note_ciphertext.end());
        record.note_iv.assign(note_iv.begin(), note_iv.end());
    }
    record.version = PQKeyRecord::CURRENT_VERSION;
    record.index = 0;
    record.purpose = 0;
    record.used = true;

    WalletBatch batch(GetDatabase());
    if (!batch.WritePQKey(record)) return false;
    m_pq_key_record = record;
    m_pqct_note_seckey.assign(plain_note_secret.begin(), plain_note_secret.end());
    RebuildPQIndexes();
    return true;
}

bool CWallet::EncryptPQKey(const CKeyingMaterial& master_key, WalletBatch& batch)
{
    LOCK(cs_wallet);
    if (m_pq_key_record && !m_pq_key_record->encrypted) {
        if (m_pq_seckey.empty()) return false;
        PQKeyRecord record = *m_pq_key_record;
        CKeyingMaterial plain(m_pq_seckey.begin(), m_pq_seckey.end());
        uint256 iv;
        GetStrongRandBytes(iv);
        std::vector<unsigned char> ciphertext;
        if (!EncryptSecret(master_key, plain, iv, ciphertext)) return false;
        record.seckey.assign(ciphertext.begin(), ciphertext.end());
        record.iv.assign(iv.begin(), iv.end());
        if (record.version >= 2) {
            if (m_pqct_note_seckey.empty()) return false;
            CKeyingMaterial note_plain(m_pqct_note_seckey.begin(), m_pqct_note_seckey.end());
            uint256 note_iv;
            GetStrongRandBytes(note_iv);
            std::vector<unsigned char> note_ciphertext;
            if (!EncryptSecret(master_key, note_plain, note_iv, note_ciphertext)) return false;
            record.note_seckey.assign(note_ciphertext.begin(), note_ciphertext.end());
            record.note_iv.assign(note_iv.begin(), note_iv.end());
        }
        record.encrypted = true;
        if (!batch.WritePQKey(record)) return false;
        m_pq_key_record = record;
    }

    if (m_pq_seed_record && !m_pq_seed_record->encrypted) {
        if (m_pq_seed.size() != 32) return false;
        PQSeedRecord record = *m_pq_seed_record;
        CKeyingMaterial plain(m_pq_seed.begin(), m_pq_seed.end());
        uint256 iv;
        GetStrongRandBytes(iv);
        std::vector<unsigned char> ciphertext;
        if (!EncryptSecret(master_key, plain, iv, ciphertext)) return false;
        record.seed.assign(ciphertext.begin(), ciphertext.end());
        record.iv.assign(iv.begin(), iv.end());
        record.encrypted = true;
        if (!batch.WritePQSeed(record)) return false;
        m_pq_seed_record = record;
    }

    bool extras_changed = false;
    for (auto& [index, record] : m_pq_extra_records) {
        if (record.encrypted) continue;
        const auto secret_it = m_pq_extra_seckeys.find(index);
        if (secret_it == m_pq_extra_seckeys.end()) return false;
        CKeyingMaterial plain(secret_it->second.begin(), secret_it->second.end());
        uint256 iv;
        GetStrongRandBytes(iv);
        std::vector<unsigned char> ciphertext;
        if (!EncryptSecret(master_key, plain, iv, ciphertext)) return false;
        record.seckey.assign(ciphertext.begin(), ciphertext.end());
        record.iv.assign(iv.begin(), iv.end());
        const auto note_it = m_pq_extra_note_seckeys.find(index);
        if (note_it == m_pq_extra_note_seckeys.end()) return false;
        CKeyingMaterial note_plain(note_it->second.begin(), note_it->second.end());
        uint256 note_iv;
        GetStrongRandBytes(note_iv);
        std::vector<unsigned char> note_ciphertext;
        if (!EncryptSecret(master_key, note_plain, note_iv, note_ciphertext)) return false;
        record.note_seckey.assign(note_ciphertext.begin(), note_ciphertext.end());
        record.note_iv.assign(note_iv.begin(), note_iv.end());
        record.encrypted = true;
        extras_changed = true;
    }
    if (extras_changed && !SavePQExtraSet(batch)) return false;
    return true;
}

bool CWallet::DecryptPQKey(const CKeyingMaterial& master_key)
{
    LOCK(cs_wallet);
    CKeyingMaterial seed_plain;
    bool have_seed_plain = false;
    if (m_pq_seed_record && m_pq_seed_record->encrypted) {
        if (m_pq_seed_record->iv.size() != 32 || m_pq_seed_record->seed.size() != 48) return false;
        uint256 iv;
        std::copy(m_pq_seed_record->iv.begin(), m_pq_seed_record->iv.end(), iv.begin());
        const std::vector<unsigned char> ciphertext(m_pq_seed_record->seed.begin(), m_pq_seed_record->seed.end());
        if (!DecryptSecret(master_key, ciphertext, iv, seed_plain)) return false;
        if (seed_plain.size() != 32) return false;
        have_seed_plain = true;
    }
    if (m_pq_key_record && m_pq_key_record->encrypted) {
        if (m_pq_key_record->iv.size() != 32) return false;
        uint256 iv;
        std::copy(m_pq_key_record->iv.begin(), m_pq_key_record->iv.end(), iv.begin());
        CKeyingMaterial plain;
        const std::vector<unsigned char> ciphertext(m_pq_key_record->seckey.begin(), m_pq_key_record->seckey.end());
        if (!DecryptSecret(master_key, ciphertext, iv, plain)) return false;
        if (plain.size() != PQCLEAN_MLDSA65_CLEAN_CRYPTO_SECRETKEYBYTES) return false;
        CKeyingMaterial note_plain;
        if (m_pq_key_record->version >= 2) {
            if (m_pq_key_record->note_iv.size() != 32 || m_pq_key_record->note_seckey.empty()) return false;
            uint256 note_iv;
            std::copy(m_pq_key_record->note_iv.begin(), m_pq_key_record->note_iv.end(), note_iv.begin());
            const std::vector<unsigned char> note_ciphertext(m_pq_key_record->note_seckey.begin(), m_pq_key_record->note_seckey.end());
            if (!DecryptSecret(master_key, note_ciphertext, note_iv, note_plain)) return false;
            if (note_plain.size() != pq::MLKEM768_SECRETKEY_SIZE) return false;
        }
        m_pq_seckey.assign(plain.begin(), plain.end());
        m_pqct_note_seckey.assign(note_plain.begin(), note_plain.end());
    }

    for (const auto& [index, record] : m_pq_extra_records) {
        if (!record.encrypted) continue;
        if (record.iv.size() != 32) return false;
        uint256 iv;
        std::copy(record.iv.begin(), record.iv.end(), iv.begin());
        CKeyingMaterial plain;
        const std::vector<unsigned char> ciphertext(record.seckey.begin(), record.seckey.end());
        if (!DecryptSecret(master_key, ciphertext, iv, plain)) return false;
        if (plain.size() != PQCLEAN_MLDSA65_CLEAN_CRYPTO_SECRETKEYBYTES) return false;
        CKeyingMaterial note_plain;
        if (record.version >= 2) {
            if (record.note_iv.size() != 32 || record.note_seckey.empty()) return false;
            uint256 note_iv;
            std::copy(record.note_iv.begin(), record.note_iv.end(), note_iv.begin());
            const std::vector<unsigned char> note_ciphertext(record.note_seckey.begin(), record.note_seckey.end());
            if (!DecryptSecret(master_key, note_ciphertext, note_iv, note_plain)) return false;
            if (note_plain.size() != pq::MLKEM768_SECRETKEY_SIZE) return false;
        }
        m_pq_extra_seckeys[index].assign(plain.begin(), plain.end());
        m_pq_extra_note_seckeys[index].assign(note_plain.begin(), note_plain.end());
    }

    if (have_seed_plain) {
        m_pq_seed.assign(seed_plain.begin(), seed_plain.end());
    }
    return true;
}

bool CWallet::GetPQSecret(CKeyingMaterial& secret) const
{
    return GetPQSecret(0, secret);
}

bool CWallet::GetPQSecret(uint32_t index, CKeyingMaterial& secret) const
{
    LOCK(cs_wallet);
    if (index == 0) {
        if (m_pq_seckey.empty()) return false;
        secret.assign(m_pq_seckey.begin(), m_pq_seckey.end());
        return true;
    }
    const auto it = m_pq_extra_seckeys.find(index);
    if (it == m_pq_extra_seckeys.end() || it->second.empty()) return false;
    secret.assign(it->second.begin(), it->second.end());
    return true;
}

bool CWallet::GetPQPublicKey(std::vector<unsigned char>& pubkey) const
{
    return GetPQPublicKey(0, pubkey);
}

bool CWallet::GetPQPublicKey(uint32_t index, std::vector<unsigned char>& pubkey) const
{
    LOCK(cs_wallet);
    const PQKeyRecord* record = GetPQKeyRecord(index);
    if (!record || record->pubkey.empty()) return false;
    pubkey = record->pubkey;
    return true;
}

bool CWallet::GetPQCTNoteSecret(CKeyingMaterial& secret) const
{
    return GetPQCTNoteSecret(0, secret);
}

bool CWallet::GetPQCTNoteSecret(uint32_t index, CKeyingMaterial& secret) const
{
    LOCK(cs_wallet);
    if (index == 0) {
        if (m_pqct_note_seckey.empty()) return false;
        secret.assign(m_pqct_note_seckey.begin(), m_pqct_note_seckey.end());
        return true;
    }
    const auto it = m_pq_extra_note_seckeys.find(index);
    if (it == m_pq_extra_note_seckeys.end() || it->second.empty()) return false;
    secret.assign(it->second.begin(), it->second.end());
    return true;
}

bool CWallet::GetPQCTNoteSecretForScript(const CScript& script, CKeyingMaterial& secret) const
{
    LOCK(cs_wallet);
    pqct::PqctAddress address;
    if (script.empty() || !pqct::ParsePqctScriptPubKey(script.data(), script.size(), address)) return false;
    const auto it = m_pqct_note_index.find(address.note_public_key);
    if (it == m_pqct_note_index.end()) return false;
    return GetPQCTNoteSecret(it->second, secret);
}

bool CWallet::GetPQCTNotePublicKey(std::vector<unsigned char>& pubkey) const
{
    return GetPQCTNotePublicKey(0, pubkey);
}

bool CWallet::GetPQCTNotePublicKey(uint32_t index, std::vector<unsigned char>& pubkey) const
{
    LOCK(cs_wallet);
    const PQKeyRecord* record = GetPQKeyRecord(index);
    if (!record || record->version < 2 || record->note_pubkey.empty()) return false;
    pubkey = record->note_pubkey;
    return true;
}

bool CWallet::CreatePqctTransaction(const std::string& recipient,
                                    CAmount amount,
                                    CAmount fee,
                                    CTransactionRef& tx,
                                    CAmount& change,
                                    std::string& error,
                                    bool use_v5,
                                    bool withdraw)
{
    LOCK(cs_wallet);
    error.clear();
    tx.reset();
    change = 0;

    if (!HasPQCTKey()) {
        error = "wallet has no PQ CT note key";
        return false;
    }
    if (IsCrypted() && IsLocked()) {
        error = "wallet is locked";
        return false;
    }
    if (amount <= 0 ||
        static_cast<uint64_t>(amount) >= pqct::PQCT_MAX_AMOUNT) {
        error = "PQ CT amount is out of range";
        return false;
    }
    if (fee < 0 || static_cast<uint64_t>(fee) >= pqct::PQCT_MAX_FEE) {
        error = "PQ CT fee is out of range";
        return false;
    }

    pqct::PqctAddress recipient_address;
    CScript withdraw_script;
    if (withdraw) {
        if (!use_v5) {
            error = "withdraw requires PQ CT v5";
            return false;
        }
        const CTxDestination destination = DecodeDestination(recipient);
        if (!IsValidDestination(destination)) {
            error = "invalid transparent withdrawal address";
            return false;
        }
        withdraw_script = GetScriptForDestination(destination);
        if (withdraw_script.empty()) {
            error = "transparent withdrawal script is empty";
            return false;
        }
    } else if (!pqct::DecodePqctAddressString(recipient, recipient_address)) {
        error = "invalid PQ CT recipient address";
        return false;
    }

    struct Candidate {
        pqct::PqctSpendInput input;
        CAmount amount;
    };
    std::vector<Candidate> candidates;
    for (const auto& entry : mapWallet) {
        const CWalletTx& wtx = entry.second;
        if (GetTxDepthInMainChain(wtx) < 0) continue;

        for (uint32_t i = 0; i < wtx.tx->vout.size(); ++i) {
            const CTxOut& output = wtx.tx->vout[i];
            const bool is_confidential = output.nValue.IsPqctCommitment();
            const bool is_deposit = !is_confidential &&
                output.nValue.IsExplicit() && output.vchRangeproof.empty() &&
                output.nNonce.IsNull() && IsPQCTScript(output.scriptPubKey);
            if (!is_confidential && !is_deposit) continue;
            if ((IsMine(output) & ISMINE_SPENDABLE) == 0) continue;

            const COutPoint outpoint(Txid::FromUint256(entry.first), i);
            if (IsSpent(outpoint) || IsLockedCoin(outpoint)) continue;

            CAmount input_amount = 0;
            pqct::Commitment commitment;
            pqct::Goldilocks blinding = pqct::Goldilocks::FromU64(0);
            if (is_confidential) {
                uint256 blind;
                if (!UnblindConfidentialOutput(*this, output, input_amount, blind)) continue;
                unsigned char commitment_bytes[32] = {};
                if (!output.nValue.GetPqctCommitment(commitment_bytes) ||
                    !pqct::Commitment::Deserialize(
                        commitment_bytes, sizeof(commitment_bytes), commitment)) {
                    continue;
                }
                uint64_t blind_value = 0;
                for (size_t j = 0; j < 8; ++j) {
                    blind_value |= static_cast<uint64_t>(blind.begin()[j]) << (8 * j);
                }
                blinding = pqct::Goldilocks::FromU64(blind_value);
            } else {
                input_amount = output.nValue.GetAmount();
                commitment = pqct::CommitAmount(
                    pqct::Goldilocks::FromU64(static_cast<uint64_t>(input_amount)),
                    pqct::Goldilocks::FromU64(0));
            }
            if (input_amount <= 0 ||
                static_cast<uint64_t>(input_amount) >= pqct::PQCT_MAX_AMOUNT) {
                continue;
            }

            pqct::PqctAddress input_address;
            if (!pqct::ParsePqctScriptPubKey(output.scriptPubKey.data(), output.scriptPubKey.size(), input_address)) continue;
            const auto pqct_index_it = m_pqct_note_index.find(input_address.note_public_key);
            if (pqct_index_it == m_pqct_note_index.end()) continue;
            std::vector<unsigned char> spend_public_key;
            CKeyingMaterial spend_secret_key;
            if (!GetPQPublicKey(pqct_index_it->second, spend_public_key) ||
                !GetPQSecret(pqct_index_it->second, spend_secret_key)) {
                continue;
            }

            Candidate candidate;
            std::copy(entry.first.begin(), entry.first.end(),
                      candidate.input.outpoint.txid.begin());
            candidate.input.outpoint.vout = i;
            candidate.input.sequence = 0xFFFFFFFFU;
            candidate.input.coin.commitment = commitment;
            candidate.input.coin.script_pubkey.assign(
                output.scriptPubKey.begin(), output.scriptPubKey.end());
            candidate.input.amount = pqct::Goldilocks::FromU64(
                static_cast<uint64_t>(input_amount));
            candidate.input.blinding = blinding;
            candidate.input.public_key = spend_public_key;
            candidate.input.secret_key = spend_secret_key;
            candidate.amount = input_amount;
            candidates.push_back(std::move(candidate));
        }
    }

    if (candidates.empty()) {
        error = "no spendable PQ CT coins";
        return false;
    }
    std::sort(candidates.begin(), candidates.end(),
              [](const Candidate& a, const Candidate& b) {
                  return a.amount > b.amount;
              });

    const CAmount target = amount + fee;
    CAmount selected_total = 0;
    std::vector<pqct::PqctSpendInput> inputs;
    for (Candidate& candidate : candidates) {
        if (inputs.size() >= pqct::PQCT_MAX_INPUTS) break;
        selected_total += candidate.amount;
        inputs.push_back(std::move(candidate.input));
        if (selected_total >= target) break;
    }
    if (selected_total < target) {
        error = "insufficient PQ CT funds";
        return false;
    }
    change = selected_total - target;
    if (static_cast<uint64_t>(change) >= pqct::PQCT_MAX_AMOUNT) {
        error = "PQ CT change is out of range";
        return false;
    }

    const auto random_u64 = []() {
        std::array<unsigned char, 8> bytes{};
        GetStrongRandBytes(Span<unsigned char>{bytes.data(), bytes.size()});
        uint64_t value = 0;
        for (size_t i = 0; i < bytes.size(); ++i) {
            value |= static_cast<uint64_t>(bytes[i]) << (8 * i);
        }
        return value;
    };
    const auto make_recipient = [&](const pqct::PqctAddress& address,
                                    CAmount value) {
        pqct::PqctRecipient result;
        result.address = address;
        result.amount = pqct::Goldilocks::FromU64(static_cast<uint64_t>(value));
        result.blinding = pqct::Goldilocks::FromU64(random_u64());
        result.nonce.resize(pqct::PQCT_NOTE_NONCE_SIZE);
        GetStrongRandBytes(Span<unsigned char>{result.nonce.data(), result.nonce.size()});
        return result;
    };

    std::vector<pqct::PqctRecipient> recipients;
    if (withdraw) {
        pqct::PqctRecipient result;
        result.transparent = true;
        result.transparent_script.assign(withdraw_script.begin(), withdraw_script.end());
        result.amount = pqct::Goldilocks::FromU64(static_cast<uint64_t>(amount));
        result.blinding = pqct::Goldilocks::FromU64(0);
        recipients.push_back(std::move(result));
    } else {
        recipients.push_back(make_recipient(recipient_address, amount));
    }
    if (change > 0) {
        uint32_t change_index{0};
        std::string change_address;
        if (!GetOrCreatePQChangeAddress(change_address, &change_index)) {
            LogPrintf("PQ CT change rotation unavailable; falling back to index-0 change address\n");
        }
        std::string change_pqct = GetPQCTAddress(change_index);
        if (change_pqct.empty()) {
            if (IsCrypted() && IsLocked()) {
                error = "PQ CT change address is unavailable while the wallet is locked; unlock the wallet and retry";
                return false;
            }
            if (!HasPQCTKey() && !GeneratePQCTNoteKey()) {
                error = "Unable to generate PQ CT note key; unlock the wallet and retry";
                return false;
            }
            LogPrintf("PQ CT change using index-0 fallback and index-0 note key\n");
            change_pqct = GetPQCTAddress();
        }
        pqct::PqctAddress own_address;
        if (!pqct::DecodePqctAddressString(change_pqct, own_address)) {
            error = "wallet PQ CT address is invalid";
            return false;
        }
        recipients.push_back(make_recipient(own_address, change));
    }

    pqct::Hash256 proof_seed{};
    GetStrongRandBytes(Span<unsigned char>{proof_seed.data(), proof_seed.size()});
    pqct::Hash256 chain_id{};
    const uint256& genesis = Params().GetConsensus().hashGenesisBlock;
    std::copy(genesis.begin(), genesis.end(), chain_id.begin());

    pqct::PqctTransaction inner;
    if (!pqct::BuildPqctTransaction(
            inputs, recipients, static_cast<uint64_t>(fee), chain_id,
            /*lock_time=*/0, proof_seed, inner, &error, use_v5)) {
        return false;
    }
    CMutableTransaction mutable_tx;
    if (!pqct::ConvertPqctTransaction(inner, mutable_tx, &error)) {
        return false;
    }
    tx = MakeTransactionRef(mutable_tx);
    return true;
}

bool CWallet::EncryptWallet(const SecureString& strWalletPassphrase)
{
    if (IsCrypted())
        return false;

    CKeyingMaterial _vMasterKey;

    _vMasterKey.resize(WALLET_CRYPTO_KEY_SIZE);
    GetStrongRandBytes(_vMasterKey);

    CMasterKey kMasterKey;

    kMasterKey.vchSalt.resize(WALLET_CRYPTO_SALT_SIZE);
    GetStrongRandBytes(kMasterKey.vchSalt);

    CCrypter crypter;
    constexpr MillisecondsDouble target{100};
    auto start{SteadyClock::now()};
    crypter.SetKeyFromPassphrase(strWalletPassphrase, kMasterKey.vchSalt, 25000, kMasterKey.nDerivationMethod);
    kMasterKey.nDeriveIterations = static_cast<unsigned int>(25000 * target / (SteadyClock::now() - start));

    start = SteadyClock::now();
    crypter.SetKeyFromPassphrase(strWalletPassphrase, kMasterKey.vchSalt, kMasterKey.nDeriveIterations, kMasterKey.nDerivationMethod);
    kMasterKey.nDeriveIterations = (kMasterKey.nDeriveIterations + static_cast<unsigned int>(kMasterKey.nDeriveIterations * target / (SteadyClock::now() - start))) / 2;

    if (kMasterKey.nDeriveIterations < 25000)
        kMasterKey.nDeriveIterations = 25000;

    WalletLogPrintf("Encrypting Wallet with an nDeriveIterations of %i\n", kMasterKey.nDeriveIterations);

    if (!crypter.SetKeyFromPassphrase(strWalletPassphrase, kMasterKey.vchSalt, kMasterKey.nDeriveIterations, kMasterKey.nDerivationMethod))
        return false;
    if (!crypter.Encrypt(_vMasterKey, kMasterKey.vchCryptedKey))
        return false;

    {
        LOCK2(m_relock_mutex, cs_wallet);
        mapMasterKeys[++nMasterKeyMaxID] = kMasterKey;
        WalletBatch* encrypted_batch = new WalletBatch(GetDatabase());
        if (!encrypted_batch->TxnBegin()) {
            delete encrypted_batch;
            encrypted_batch = nullptr;
            return false;
        }
        encrypted_batch->WriteMasterKey(nMasterKeyMaxID, kMasterKey);

        for (const auto& spk_man_pair : m_spk_managers) {
            auto spk_man = spk_man_pair.second.get();
            if (!spk_man->Encrypt(_vMasterKey, encrypted_batch)) {
                encrypted_batch->TxnAbort();
                delete encrypted_batch;
                encrypted_batch = nullptr;
                // We now probably have half of our keys encrypted in memory, and half not...
                // die and let the user reload the unencrypted wallet.
                assert(false);
            }
        }

        if (!EncryptPQKey(_vMasterKey, *encrypted_batch)) {
            encrypted_batch->TxnAbort();
            delete encrypted_batch;
            return false;
        }

        // Encryption was introduced in version 0.4.0
        SetMinVersion(FEATURE_WALLETCRYPT, encrypted_batch);

        if (!encrypted_batch->TxnCommit()) {
            delete encrypted_batch;
            encrypted_batch = nullptr;
            // We now have keys encrypted in memory, but not on disk...
            // die to avoid confusion and let the user reload the unencrypted wallet.
            assert(false);
        }

        delete encrypted_batch;
        encrypted_batch = nullptr;

        Lock();
        Unlock(strWalletPassphrase, /*expand_pq_keys=*/false);

        // If we are using descriptors, make new descriptors with a new seed
        if (IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS) && !IsWalletFlagSet(WALLET_FLAG_BLANK_WALLET)) {
            SetupDescriptorScriptPubKeyMans();
        } else if (auto spk_man = GetLegacyScriptPubKeyMan()) {
            // if we are using HD, replace the HD seed with a new one
            if (spk_man->IsHDEnabled()) {
                if (!spk_man->SetupGeneration(true)) {
                    return false;
                }
            }
        }
        Lock();

        // Need to completely rewrite the wallet file; if we don't, bdb might keep
        // bits of the unencrypted private key in slack space in the database file.
        GetDatabase().Rewrite();

        // BDB seems to have a bad habit of writing old data into
        // slack space in .dat files; that is bad if the old data is
        // unencrypted private keys. So:
        GetDatabase().ReloadDbEnv();

    }
    NotifyStatusChanged(this);

    return true;
}

DBErrors CWallet::ReorderTransactions()
{
    LOCK(cs_wallet);
    WalletBatch batch(GetDatabase());

    // Old wallets didn't have any defined order for transactions
    // Probably a bad idea to change the output of this

    // First: get all CWalletTx into a sorted-by-time multimap.
    typedef std::multimap<int64_t, CWalletTx*> TxItems;
    TxItems txByTime;

    for (auto& entry : mapWallet)
    {
        CWalletTx* wtx = &entry.second;
        txByTime.insert(std::make_pair(wtx->nTimeReceived, wtx));
    }

    nOrderPosNext = 0;
    std::vector<int64_t> nOrderPosOffsets;
    for (TxItems::iterator it = txByTime.begin(); it != txByTime.end(); ++it)
    {
        CWalletTx *const pwtx = (*it).second;
        int64_t& nOrderPos = pwtx->nOrderPos;

        if (nOrderPos == -1)
        {
            nOrderPos = nOrderPosNext++;
            nOrderPosOffsets.push_back(nOrderPos);

            if (!batch.WriteTx(*pwtx))
                return DBErrors::LOAD_FAIL;
        }
        else
        {
            int64_t nOrderPosOff = 0;
            for (const int64_t& nOffsetStart : nOrderPosOffsets)
            {
                if (nOrderPos >= nOffsetStart)
                    ++nOrderPosOff;
            }
            nOrderPos += nOrderPosOff;
            nOrderPosNext = std::max(nOrderPosNext, nOrderPos + 1);

            if (!nOrderPosOff)
                continue;

            // Since we're changing the order, write it back
            if (!batch.WriteTx(*pwtx))
                return DBErrors::LOAD_FAIL;
        }
    }
    batch.WriteOrderPosNext(nOrderPosNext);

    return DBErrors::LOAD_OK;
}

int64_t CWallet::IncOrderPosNext(WalletBatch* batch)
{
    AssertLockHeld(cs_wallet);
    int64_t nRet = nOrderPosNext++;
    if (batch) {
        batch->WriteOrderPosNext(nOrderPosNext);
    } else {
        WalletBatch(GetDatabase()).WriteOrderPosNext(nOrderPosNext);
    }
    return nRet;
}

void CWallet::MarkDirty()
{
    {
        LOCK(cs_wallet);
        for (std::pair<const uint256, CWalletTx>& item : mapWallet)
            item.second.MarkDirty();
    }
}

bool CWallet::MarkReplaced(const uint256& originalHash, const uint256& newHash)
{
    LOCK(cs_wallet);

    auto mi = mapWallet.find(originalHash);

    // There is a bug if MarkReplaced is not called on an existing wallet transaction.
    assert(mi != mapWallet.end());

    CWalletTx& wtx = (*mi).second;

    // Ensure for now that we're not overwriting data
    assert(wtx.mapValue.count("replaced_by_txid") == 0);

    wtx.mapValue["replaced_by_txid"] = newHash.ToString();

    // Refresh mempool status without waiting for transactionRemovedFromMempool or transactionAddedToMempool
    RefreshMempoolStatus(wtx, chain());

    WalletBatch batch(GetDatabase());

    bool success = true;
    if (!batch.WriteTx(wtx)) {
        WalletLogPrintf("%s: Updating batch tx %s failed\n", __func__, wtx.GetHash().ToString());
        success = false;
    }

    NotifyTransactionChanged(originalHash, CT_UPDATED);

    return success;
}

void CWallet::SetSpentKeyState(WalletBatch& batch, const uint256& hash, unsigned int n, bool used, std::set<CTxDestination>& tx_destinations)
{
    AssertLockHeld(cs_wallet);
    const CWalletTx* srctx = GetWalletTx(hash);
    if (!srctx) return;

    CTxDestination dst;
    if (ExtractDestination(srctx->tx->vout[n].scriptPubKey, dst)) {
        if (IsMine(dst)) {
            if (used != IsAddressPreviouslySpent(dst)) {
                if (used) {
                    tx_destinations.insert(dst);
                }
                SetAddressPreviouslySpent(batch, dst, used);
            }
        }
    }
}

bool CWallet::IsSpentKey(const CScript& scriptPubKey) const
{
    AssertLockHeld(cs_wallet);
    CTxDestination dest;
    if (!ExtractDestination(scriptPubKey, dest)) {
        return false;
    }
    if (IsAddressPreviouslySpent(dest)) {
        return true;
    }
    if (IsLegacy()) {
        LegacyScriptPubKeyMan* spk_man = GetLegacyScriptPubKeyMan();
        assert(spk_man != nullptr);
        for (const auto& keyid : GetAffectedKeys(scriptPubKey, *spk_man)) {
            WitnessV0KeyHash wpkh_dest(keyid);
            if (IsAddressPreviouslySpent(wpkh_dest)) {
                return true;
            }
            ScriptHash sh_wpkh_dest(GetScriptForDestination(wpkh_dest));
            if (IsAddressPreviouslySpent(sh_wpkh_dest)) {
                return true;
            }
            PKHash pkh_dest(keyid);
            if (IsAddressPreviouslySpent(pkh_dest)) {
                return true;
            }
        }
    }
    return false;
}

CWalletTx* CWallet::AddToWallet(CTransactionRef tx, const TxState& state, const UpdateWalletTxFn& update_wtx, bool fFlushOnClose, bool rescanning_old_block)
{
    LOCK(cs_wallet);

    WalletBatch batch(GetDatabase(), fFlushOnClose);

    uint256 hash = tx->GetHash();

    if (IsWalletFlagSet(WALLET_FLAG_AVOID_REUSE)) {
        // Mark used destinations
        std::set<CTxDestination> tx_destinations;

        for (const CTxIn& txin : tx->vin) {
            const COutPoint& op = txin.prevout;
            SetSpentKeyState(batch, op.hash, op.n, true, tx_destinations);
        }

        MarkDestinationsDirty(tx_destinations);
    }

    // Inserts only if not already there, returns tx inserted or tx found
    auto ret = mapWallet.emplace(std::piecewise_construct, std::forward_as_tuple(hash), std::forward_as_tuple(tx, state));
    CWalletTx& wtx = (*ret.first).second;
    bool fInsertedNew = ret.second;
    bool fUpdated = update_wtx && update_wtx(wtx, fInsertedNew);
    NotePQTransactionOutputs(*tx);
    if (fInsertedNew) {
        wtx.nTimeReceived = GetTime();
        wtx.nOrderPos = IncOrderPosNext(&batch);
        wtx.m_it_wtxOrdered = wtxOrdered.insert(std::make_pair(wtx.nOrderPos, &wtx));
        wtx.nTimeSmart = ComputeTimeSmart(wtx, rescanning_old_block);
        AddToSpends(wtx, &batch);

        // Update birth time when tx time is older than it.
        MaybeUpdateBirthTime(wtx.GetTxTime());
    }

    if (!fInsertedNew)
    {
        if (state.index() != wtx.m_state.index()) {
            wtx.m_state = state;
            fUpdated = true;
        } else {
            assert(TxStateSerializedIndex(wtx.m_state) == TxStateSerializedIndex(state));
            assert(TxStateSerializedBlockHash(wtx.m_state) == TxStateSerializedBlockHash(state));
        }
        // If we have a witness-stripped version of this transaction, and we
        // see a new version with a witness, then we must be upgrading a pre-segwit
        // wallet.  Store the new version of the transaction with the witness,
        // as the stripped-version must be invalid.
        // TODO: Store all versions of the transaction, instead of just one.
        if (tx->HasWitness() && !wtx.tx->HasWitness()) {
            wtx.SetTx(tx);
            fUpdated = true;
        }
    }

    // Mark inactive coinbase transactions and their descendants as abandoned
    if (wtx.IsCoinBase() && wtx.isInactive()) {
        std::vector<CWalletTx*> txs{&wtx};

        TxStateInactive inactive_state = TxStateInactive{/*abandoned=*/true};

        while (!txs.empty()) {
            CWalletTx* desc_tx = txs.back();
            txs.pop_back();
            desc_tx->m_state = inactive_state;
            // Break caches since we have changed the state
            desc_tx->MarkDirty();
            batch.WriteTx(*desc_tx);
            MarkInputsDirty(desc_tx->tx);
            for (unsigned int i = 0; i < desc_tx->tx->vout.size(); ++i) {
                COutPoint outpoint(desc_tx->GetHash(), i);
                std::pair<TxSpends::const_iterator, TxSpends::const_iterator> range = mapTxSpends.equal_range(outpoint);
                for (TxSpends::const_iterator it = range.first; it != range.second; ++it) {
                    const auto wit = mapWallet.find(it->second);
                    if (wit != mapWallet.end()) {
                        txs.push_back(&wit->second);
                    }
                }
            }
        }
    }

    //// debug print
    WalletLogPrintf("AddToWallet %s  %s%s %s\n", hash.ToString(), (fInsertedNew ? "new" : ""), (fUpdated ? "update" : ""), TxStateString(state));

    // Write to disk
    if (fInsertedNew || fUpdated)
        if (!batch.WriteTx(wtx))
            return nullptr;

    // Break debit/credit balance caches:
    wtx.MarkDirty();

    // Notify UI of new or updated transaction
    NotifyTransactionChanged(hash, fInsertedNew ? CT_NEW : CT_UPDATED);

#if HAVE_SYSTEM
    // notify an external script when a wallet transaction comes in or is updated
    std::string strCmd = m_notify_tx_changed_script;

    if (!strCmd.empty())
    {
        ReplaceAll(strCmd, "%s", hash.GetHex());
        if (auto* conf = wtx.state<TxStateConfirmed>())
        {
            ReplaceAll(strCmd, "%b", conf->confirmed_block_hash.GetHex());
            ReplaceAll(strCmd, "%h", ToString(conf->confirmed_block_height));
        } else {
            ReplaceAll(strCmd, "%b", "unconfirmed");
            ReplaceAll(strCmd, "%h", "-1");
        }
        // Substitute the wallet name directly. Shell escaping is deliberately
        // not applied: the wallet name is generated locally and treated as a
        // trusted part of the user-configured command.
        ReplaceAll(strCmd, "%w", GetName());
        std::thread t(runCommand, strCmd);
        t.detach(); // thread runs free
    }
#endif

    return &wtx;
}

bool CWallet::LoadToWallet(const uint256& hash, const UpdateWalletTxFn& fill_wtx)
{
    const auto& ins = mapWallet.emplace(std::piecewise_construct, std::forward_as_tuple(hash), std::forward_as_tuple(nullptr, TxStateInactive{}));
    CWalletTx& wtx = ins.first->second;
    if (!fill_wtx(wtx, ins.second)) {
        return false;
    }
    // If wallet doesn't have a chain (e.g when using bitcoin-wallet tool),
    // don't bother to update txn.
    if (HaveChain()) {
      wtx.updateState(chain());
    }
    if (/* insertion took place */ ins.second) {
        wtx.m_it_wtxOrdered = wtxOrdered.insert(std::make_pair(wtx.nOrderPos, &wtx));
    }
    AddToSpends(wtx);
    NotePQTransactionOutputs(*wtx.tx);
    for (const CTxIn& txin : wtx.tx->vin) {
        auto it = mapWallet.find(txin.prevout.hash);
        if (it != mapWallet.end()) {
            CWalletTx& prevtx = it->second;
            if (auto* prev = prevtx.state<TxStateConflicted>()) {
                MarkConflicted(prev->conflicting_block_hash, prev->conflicting_block_height, wtx.GetHash());
            }
        }
    }

    // Update birth time when tx time is older than it.
    MaybeUpdateBirthTime(wtx.GetTxTime());

    return true;
}

bool CWallet::AddToWalletIfInvolvingMe(const CTransactionRef& ptx, const SyncTxState& state, bool fUpdate, bool rescanning_old_block)
{
    const CTransaction& tx = *ptx;
    {
        AssertLockHeld(cs_wallet);

        if (auto* conf = std::get_if<TxStateConfirmed>(&state)) {
            for (const CTxIn& txin : tx.vin) {
                std::pair<TxSpends::const_iterator, TxSpends::const_iterator> range = mapTxSpends.equal_range(txin.prevout);
                while (range.first != range.second) {
                    if (range.first->second != tx.GetHash()) {
                        WalletLogPrintf("Transaction %s (in block %s) conflicts with wallet transaction %s (both spend %s:%i)\n", tx.GetHash().ToString(), conf->confirmed_block_hash.ToString(), range.first->second.ToString(), range.first->first.hash.ToString(), range.first->first.n);
                        MarkConflicted(conf->confirmed_block_hash, conf->confirmed_block_height, range.first->second);
                    }
                    range.first++;
                }
            }
        }

        bool fExisted = mapWallet.count(tx.GetHash()) != 0;
        if (fExisted && !fUpdate) return false;
        if (fExisted || IsMine(tx) || IsFromMe(tx))
        {
            /* Check if any keys in the wallet keypool that were supposed to be unused
             * have appeared in a new transaction. If so, remove those keys from the keypool.
             * This can happen when restoring an old wallet backup that does not contain
             * the mostly recently created transactions from newer versions of the wallet.
             */

            // loop though all outputs
            for (const CTxOut& txout: tx.vout) {
                for (const auto& spk_man : GetScriptPubKeyMans(txout.scriptPubKey)) {
                    for (auto &dest : spk_man->MarkUnusedAddresses(txout.scriptPubKey)) {
                        // If internal flag is not defined try to infer it from the ScriptPubKeyMan
                        if (!dest.internal.has_value()) {
                            dest.internal = IsInternalScriptPubKeyMan(spk_man);
                        }

                        // skip if can't determine whether it's a receiving address or not
                        if (!dest.internal.has_value()) continue;

                        // If this is a receiving address and it's not in the address book yet
                        // (e.g. it wasn't generated on this node or we're restoring from backup)
                        // add it to the address book for proper transaction accounting
                        if (!*dest.internal && !FindAddressBookEntry(dest.dest, /* allow_change= */ false)) {
                            SetAddressBook(dest.dest, "", AddressPurpose::RECEIVE);
                        }
                    }
                }
            }

            // Block disconnection override an abandoned tx as unconfirmed
            // which means user may have to call abandontransaction again
            TxState tx_state = std::visit([](auto&& s) -> TxState { return s; }, state);
CWalletTx* wtx = AddToWallet(MakeTransactionRef(tx), tx_state, /*update_wtx=*/nullptr, /*fFlushOnClose=*/false, rescanning_old_block);
            if (!wtx) {
                // Can only be nullptr if there was a db write error (missing db, read-only db or a db engine internal writing error).
                // As we only store arriving transaction in this process, and we don't want an inconsistent state, let's throw an error.
                throw std::runtime_error("DB error adding transaction to wallet, write failed");
            }
            // !RCPU
            // Restore the original confidential recipient addresses (rcpux1...)
            // remembered by fundrawtransaction for this txid. The raw-transaction
            // send path never goes through CommitTransaction(), so without this
            // the wallet record would only see the bare P2WPKH script and show
            // the degraded rcpu1q address. Blind-blinding preserves output order
            // and scriptPubKey, so the funded txid matches the signed txid.
            auto conf_cache_it = m_confidential_vout_addr.find(tx.GetHash());
            if (conf_cache_it != m_confidential_vout_addr.end()) {
                bool changed = false;
                for (const auto& [vi, addr] : conf_cache_it->second) {
                    if (vi >= wtx->tx->vout.size()) continue;
                    std::string decode_err;
                    const CTxDestination restored = DecodeDestination(addr, decode_err);
                    if (!decode_err.empty() || !IsValidDestination(restored)) continue;
                    if (GetScriptForDestination(restored) != wtx->tx->vout[vi].scriptPubKey) continue;
                    const std::string key = "vout_addr_" + std::to_string(vi);
                    if (wtx->mapValue[key] != addr) {
                        wtx->mapValue[key] = addr;
                        changed = true;
                    }
                }
                if (changed) {
                    wtx->MarkDirty();
                    WalletBatch batch(GetDatabase());
                    if (!batch.WriteTx(*wtx)) {
                        WalletLogPrintf("%s: Failed to persist vout_addr for %s\n", __func__, tx.GetHash().ToString());
                    }
                }
                m_confidential_vout_addr.erase(conf_cache_it);
            }
// !RCPU END
            return true;
        }
    }
    return false;
}

// !RCPU
void CWallet::RememberConfidentialOutputs(const uint256& txid, const std::map<unsigned int, std::string>& vout_addr)
{
    LOCK(cs_wallet);
    m_confidential_vout_addr[txid] = vout_addr;
}
// !RCPU END

bool CWallet::TransactionCanBeAbandoned(const uint256& hashTx) const
{
    LOCK(cs_wallet);
    const CWalletTx* wtx = GetWalletTx(hashTx);
    return wtx && !wtx->isAbandoned() && GetTxDepthInMainChain(*wtx) == 0 && !wtx->InMempool();
}

void CWallet::MarkInputsDirty(const CTransactionRef& tx)
{
    for (const CTxIn& txin : tx->vin) {
        auto it = mapWallet.find(txin.prevout.hash);
        if (it != mapWallet.end()) {
            it->second.MarkDirty();
        }
    }
}

bool CWallet::AbandonTransaction(const uint256& hashTx)
{
    LOCK(cs_wallet);

    // Can't mark abandoned if confirmed or in mempool
    auto it = mapWallet.find(hashTx);
    assert(it != mapWallet.end());
    const CWalletTx& origtx = it->second;
    if (GetTxDepthInMainChain(origtx) != 0 || origtx.InMempool()) {
        return false;
    }

    auto try_updating_state = [](CWalletTx& wtx) EXCLUSIVE_LOCKS_REQUIRED(cs_wallet) {
        // If the orig tx was not in block/mempool, none of its spends can be.
        assert(!wtx.isConfirmed());
        assert(!wtx.InMempool());
        // If already conflicted or abandoned, no need to set abandoned
        if (!wtx.isConflicted() && !wtx.isAbandoned()) {
            wtx.m_state = TxStateInactive{/*abandoned=*/true};
            return TxUpdate::NOTIFY_CHANGED;
        }
        return TxUpdate::UNCHANGED;
    };

    // Iterate over all its outputs, and mark transactions in the wallet that spend them abandoned too.
    // States are not permanent, so these transactions can become unabandoned if they are re-added to the
    // mempool, or confirmed in a block, or conflicted.
    // Note: If the reorged coinbase is re-added to the main chain, the descendants that have not had their
    // states change will remain abandoned and will require manual broadcast if the user wants them.

    RecursiveUpdateTxState(hashTx, try_updating_state);

    return true;
}

void CWallet::MarkConflicted(const uint256& hashBlock, int conflicting_height, const uint256& hashTx)
{
    LOCK(cs_wallet);

    // If number of conflict confirms cannot be determined, this means
    // that the block is still unknown or not yet part of the main chain,
    // for example when loading the wallet during a reindex. Do nothing in that
    // case.
    if (m_last_block_processed_height < 0 || conflicting_height < 0) {
        return;
    }
    int conflictconfirms = (m_last_block_processed_height - conflicting_height + 1) * -1;
    if (conflictconfirms >= 0)
        return;

    auto try_updating_state = [&](CWalletTx& wtx) EXCLUSIVE_LOCKS_REQUIRED(cs_wallet) {
        if (conflictconfirms < GetTxDepthInMainChain(wtx)) {
            // Block is 'more conflicted' than current confirm; update.
            // Mark transaction as conflicted with this block.
            wtx.m_state = TxStateConflicted{hashBlock, conflicting_height};
            return TxUpdate::CHANGED;
        }
        return TxUpdate::UNCHANGED;
    };

    // Iterate over all its outputs, and mark transactions in the wallet that spend them conflicted too.
    RecursiveUpdateTxState(hashTx, try_updating_state);

}

void CWallet::RecursiveUpdateTxState(const uint256& tx_hash, const TryUpdatingStateFn& try_updating_state) EXCLUSIVE_LOCKS_REQUIRED(cs_wallet) {
    // Do not flush the wallet here for performance reasons
    WalletBatch batch(GetDatabase(), false);

    std::set<uint256> todo;
    std::set<uint256> done;

    todo.insert(tx_hash);

    while (!todo.empty()) {
        uint256 now = *todo.begin();
        todo.erase(now);
        done.insert(now);
        auto it = mapWallet.find(now);
        assert(it != mapWallet.end());
        CWalletTx& wtx = it->second;

        TxUpdate update_state = try_updating_state(wtx);
        if (update_state != TxUpdate::UNCHANGED) {
            wtx.MarkDirty();
            batch.WriteTx(wtx);
            // Iterate over all its outputs, and update those tx states as well (if applicable)
            for (unsigned int i = 0; i < wtx.tx->vout.size(); ++i) {
                std::pair<TxSpends::const_iterator, TxSpends::const_iterator> range = mapTxSpends.equal_range(COutPoint(Txid::FromUint256(now), i));
                for (TxSpends::const_iterator iter = range.first; iter != range.second; ++iter) {
                    if (!done.count(iter->second)) {
                        todo.insert(iter->second);
                    }
                }
            }

            if (update_state == TxUpdate::NOTIFY_CHANGED) {
                NotifyTransactionChanged(wtx.GetHash(), CT_UPDATED);
            }

            // If a transaction changes its tx state, that usually changes the balance
            // available of the outputs it spends. So force those to be recomputed
            MarkInputsDirty(wtx.tx);
        }
    }
}

void CWallet::SyncTransaction(const CTransactionRef& ptx, const SyncTxState& state, bool update_tx, bool rescanning_old_block)
{
    if (!AddToWalletIfInvolvingMe(ptx, state, update_tx, rescanning_old_block))
        return; // Not one of ours

    // If a transaction changes 'conflicted' state, that changes the balance
    // available of the outputs it spends. So force those to be
    // recomputed, also:
    MarkInputsDirty(ptx);
}

void CWallet::transactionAddedToMempool(const CTransactionRef& tx) {
    LOCK(cs_wallet);
    SyncTransaction(tx, TxStateInMempool{});

    auto it = mapWallet.find(tx->GetHash());
    if (it != mapWallet.end()) {
        RefreshMempoolStatus(it->second, chain());
    }
}

void CWallet::transactionRemovedFromMempool(const CTransactionRef& tx, MemPoolRemovalReason reason) {
    LOCK(cs_wallet);
    auto it = mapWallet.find(tx->GetHash());
    if (it != mapWallet.end()) {
        RefreshMempoolStatus(it->second, chain());
    }
    // Handle transactions that were removed from the mempool because they
    // conflict with transactions in a newly connected block.
    if (reason == MemPoolRemovalReason::CONFLICT) {
        // Trigger external -walletnotify notifications for these transactions.
        // Set Status::UNCONFIRMED instead of Status::CONFLICTED for a few reasons:
        //
        // 1. The transactionRemovedFromMempool callback does not currently
        //    provide the conflicting block's hash and height, and for backwards
        //    compatibility reasons it may not be not safe to store conflicted
        //    wallet transactions with a null block hash. See
        //    https://github.com/bitcoin/bitcoin/pull/18600#discussion_r420195993.
        // 2. For most of these transactions, the wallet's internal conflict
        //    detection in the blockConnected handler will subsequently call
        //    MarkConflicted and update them with CONFLICTED status anyway. This
        //    applies to any wallet transaction that has inputs spent in the
        //    block, or that has ancestors in the wallet with inputs spent by
        //    the block.
        // 3. Longstanding behavior since the sync implementation in
        //    https://github.com/bitcoin/bitcoin/pull/9371 and the prior sync
        //    implementation before that was to mark these transactions
        //    unconfirmed rather than conflicted.
        //
        // Nothing described above should be seen as an unchangeable requirement
        // when improving this code in the future. The wallet's heuristics for
        // distinguishing between conflicted and unconfirmed transactions are
        // imperfect, and could be improved in general, see
        // https://github.com/bitcoin-core/bitcoin-devwiki/wiki/Wallet-Transaction-Conflict-Tracking
        SyncTransaction(tx, TxStateInactive{});
    }
}

void CWallet::blockConnected(ChainstateRole role, const interfaces::BlockInfo& block)
{
    if (role == ChainstateRole::BACKGROUND) {
        return;
    }
    assert(block.data);
    LOCK(cs_wallet);

    m_last_block_processed_height = block.height;
    m_last_block_processed = block.hash;

    // No need to scan block if it was created before the wallet birthday.
    // Uses chain max time and twice the grace period to adjust time for block time variability.
    if (block.chain_time_max < m_birth_time.load() - (TIMESTAMP_WINDOW * 2)) return;

    // Scan block
    for (size_t index = 0; index < block.data->vtx.size(); index++) {
        SyncTransaction(block.data->vtx[index], TxStateConfirmed{block.hash, block.height, static_cast<int>(index)});
        transactionRemovedFromMempool(block.data->vtx[index], MemPoolRemovalReason::BLOCK);
    }
}

void CWallet::blockDisconnected(const interfaces::BlockInfo& block)
{
    assert(block.data);
    LOCK(cs_wallet);

    // At block disconnection, this will change an abandoned transaction to
    // be unconfirmed, whether or not the transaction is added back to the mempool.
    // User may have to call abandontransaction again. It may be addressed in the
    // future with a stickier abandoned state or even removing abandontransaction call.
    m_last_block_processed_height = block.height - 1;
    m_last_block_processed = *Assert(block.prev_hash);

    int disconnect_height = block.height;

    for (const CTransactionRef& ptx : Assert(block.data)->vtx) {
        SyncTransaction(ptx, TxStateInactive{});

        for (const CTxIn& tx_in : ptx->vin) {
            // No other wallet transactions conflicted with this transaction
            if (mapTxSpends.count(tx_in.prevout) < 1) continue;

            std::pair<TxSpends::const_iterator, TxSpends::const_iterator> range = mapTxSpends.equal_range(tx_in.prevout);

            // For all of the spends that conflict with this transaction
            for (TxSpends::const_iterator _it = range.first; _it != range.second; ++_it) {
                CWalletTx& wtx = mapWallet.find(_it->second)->second;

                if (!wtx.isConflicted()) continue;

                auto try_updating_state = [&](CWalletTx& tx) {
                    if (!tx.isConflicted()) return TxUpdate::UNCHANGED;
                    if (tx.state<TxStateConflicted>()->conflicting_block_height >= disconnect_height) {
                        tx.m_state = TxStateInactive{};
                        return TxUpdate::CHANGED;
                    }
                    return TxUpdate::UNCHANGED;
                };

                RecursiveUpdateTxState(wtx.tx->GetHash(), try_updating_state);
            }
        }
    }
}

void CWallet::updatedBlockTip()
{
    m_best_block_time = GetTime();
}

void CWallet::BlockUntilSyncedToCurrentChain() const {
    AssertLockNotHeld(cs_wallet);
    // Skip the queue-draining stuff if we know we're caught up with
    // chain().Tip(), otherwise put a callback in the validation interface queue and wait
    // for the queue to drain enough to execute it (indicating we are caught up
    // at least with the time we entered this function).
    uint256 last_block_hash = WITH_LOCK(cs_wallet, return m_last_block_processed);
    chain().waitForNotificationsIfTipChanged(last_block_hash);
}

// Note that this function doesn't distinguish between a 0-valued input,
// and a not-"is mine" (according to the filter) input.
CAmount CWallet::GetDebit(const CTxIn &txin, const isminefilter& filter) const
{
    {
        LOCK(cs_wallet);
        const auto mi = mapWallet.find(txin.prevout.hash);
        if (mi != mapWallet.end())
        {
const CWalletTx& prev = (*mi).second;
            if (txin.prevout.n < prev.tx->vout.size())
                if (IsMine(prev.tx->vout[txin.prevout.n]) & filter) {
                    CAmount value;
                    uint256 blind;
                    if (UnblindConfidentialOutput(*this, prev.tx->vout[txin.prevout.n], value, blind)) {
                        return value;
                    }
                    // P2-4: locked wallet, fall back to the value cached while
                    // the output was unblinded (see CacheCTUnblindedAmounts).
                    const auto unblind_it = prev.mapValue.find(strprintf("ct_unblind_%u", txin.prevout.n));
                    if (unblind_it != prev.mapValue.end()) {
                        return LocaleIndependentAtoi<CAmount>(unblind_it->second);
                    }
                    return 0;
                }
        }
    }
    return 0;
}

isminetype CWallet::IsMine(const CTxOut& txout) const
{
    AssertLockHeld(cs_wallet);
    return IsMine(txout.scriptPubKey);
}

isminetype CWallet::IsMine(const CTxDestination& dest) const
{
    AssertLockHeld(cs_wallet);
    return IsMine(GetScriptForDestination(dest));
}

isminetype CWallet::IsMine(const CScript& script) const
{
    AssertLockHeld(cs_wallet);

    if (IsPQScript(script) || IsPQCTScript(script)) return ISMINE_SPENDABLE;
    if (IsPQMultisigScript(script)) {
        const CScript witness_script = GetPQMultisigWitnessScript(script);
        return CanSpendPQMultisig(witness_script) ? ISMINE_SPENDABLE : ISMINE_WATCH_ONLY;
    }

    // Search the cache so that IsMine is called only on the relevant SPKMs instead of on everything in m_spk_managers
    const auto& it = m_cached_spks.find(script);
    if (it != m_cached_spks.end()) {
        isminetype res = ISMINE_NO;
        for (const auto& spkm : it->second) {
            res = std::max(res, spkm->IsMine(script));
        }
        Assume(res == ISMINE_SPENDABLE);
        return res;
    }

    // Legacy wallet
    if (IsLegacy()) return GetLegacyScriptPubKeyMan()->IsMine(script);

    return ISMINE_NO;
}

bool CWallet::IsMine(const CTransaction& tx) const
{
    AssertLockHeld(cs_wallet);
    for (const CTxOut& txout : tx.vout)
        if (IsMine(txout))
            return true;
    return false;
}

isminetype CWallet::IsMine(const COutPoint& outpoint) const
{
    AssertLockHeld(cs_wallet);
    auto wtx = GetWalletTx(outpoint.hash);
    if (!wtx) {
        return ISMINE_NO;
    }
    if (outpoint.n >= wtx->tx->vout.size()) {
        return ISMINE_NO;
    }
    return IsMine(wtx->tx->vout[outpoint.n]);
}

bool CWallet::IsFromMe(const CTransaction& tx) const
{
    return (GetDebit(tx, ISMINE_ALL) > 0);
}

CAmount CWallet::GetDebit(const CTransaction& tx, const isminefilter& filter) const
{
    CAmount nDebit = 0;
    for (const CTxIn& txin : tx.vin)
    {
        nDebit += GetDebit(txin, filter);
        if (!MoneyRange(nDebit))
            throw std::runtime_error(std::string(__func__) + ": value out of range");
    }
    return nDebit;
}

bool CWallet::IsHDEnabled() const
{
    // All Active ScriptPubKeyMans must be HD for this to be true
    bool result = false;
    for (const auto& spk_man : GetActiveScriptPubKeyMans()) {
        if (!spk_man->IsHDEnabled()) return false;
        result = true;
    }
    return result;
}

bool CWallet::CanGetAddresses(bool internal) const
{
    LOCK(cs_wallet);
    if (m_spk_managers.empty()) return false;
    for (OutputType t : OUTPUT_TYPES) {
        auto spk_man = GetScriptPubKeyMan(t, internal);
        if (spk_man && spk_man->CanGetAddresses(internal)) {
            return true;
        }
    }
    return false;
}

void CWallet::SetWalletFlag(uint64_t flags)
{
    LOCK(cs_wallet);
    m_wallet_flags |= flags;
    if (!WalletBatch(GetDatabase()).WriteWalletFlags(m_wallet_flags))
        throw std::runtime_error(std::string(__func__) + ": writing wallet flags failed");
}

void CWallet::UnsetWalletFlag(uint64_t flag)
{
    WalletBatch batch(GetDatabase());
    UnsetWalletFlagWithDB(batch, flag);
}

void CWallet::UnsetWalletFlagWithDB(WalletBatch& batch, uint64_t flag)
{
    LOCK(cs_wallet);
    m_wallet_flags &= ~flag;
    if (!batch.WriteWalletFlags(m_wallet_flags))
        throw std::runtime_error(std::string(__func__) + ": writing wallet flags failed");
}

void CWallet::UnsetBlankWalletFlag(WalletBatch& batch)
{
    UnsetWalletFlagWithDB(batch, WALLET_FLAG_BLANK_WALLET);
}

bool CWallet::IsWalletFlagSet(uint64_t flag) const
{
    return (m_wallet_flags & flag);
}

bool CWallet::LoadWalletFlags(uint64_t flags)
{
    LOCK(cs_wallet);
    if (((flags & KNOWN_WALLET_FLAGS) >> 32) ^ (flags >> 32)) {
        // contains unknown non-tolerable wallet flags
        return false;
    }
    m_wallet_flags = flags;

    return true;
}

void CWallet::InitWalletFlags(uint64_t flags)
{
    LOCK(cs_wallet);

    // We should never be writing unknown non-tolerable wallet flags
    assert(((flags & KNOWN_WALLET_FLAGS) >> 32) == (flags >> 32));
    // This should only be used once, when creating a new wallet - so current flags are expected to be blank
    assert(m_wallet_flags == 0);

    if (!WalletBatch(GetDatabase()).WriteWalletFlags(flags)) {
        throw std::runtime_error(std::string(__func__) + ": writing wallet flags failed");
    }

    if (!LoadWalletFlags(flags)) assert(false);
}

bool CWallet::ImportScripts(const std::set<CScript> scripts, int64_t timestamp)
{
    auto spk_man = GetLegacyScriptPubKeyMan();
    if (!spk_man) {
        return false;
    }
    LOCK(spk_man->cs_KeyStore);
    return spk_man->ImportScripts(scripts, timestamp);
}

bool CWallet::ImportPrivKeys(const std::map<CKeyID, CKey>& privkey_map, const int64_t timestamp)
{
    auto spk_man = GetLegacyScriptPubKeyMan();
    if (!spk_man) {
        return false;
    }
    LOCK(spk_man->cs_KeyStore);
    return spk_man->ImportPrivKeys(privkey_map, timestamp);
}

bool CWallet::ImportPubKeys(const std::vector<CKeyID>& ordered_pubkeys, const std::map<CKeyID, CPubKey>& pubkey_map, const std::map<CKeyID, std::pair<CPubKey, KeyOriginInfo>>& key_origins, const bool add_keypool, const bool internal, const int64_t timestamp)
{
    auto spk_man = GetLegacyScriptPubKeyMan();
    if (!spk_man) {
        return false;
    }
    LOCK(spk_man->cs_KeyStore);
    return spk_man->ImportPubKeys(ordered_pubkeys, pubkey_map, key_origins, add_keypool, internal, timestamp);
}

bool CWallet::ImportScriptPubKeys(const std::string& label, const std::set<CScript>& script_pub_keys, const bool have_solving_data, const bool apply_label, const int64_t timestamp)
{
    auto spk_man = GetLegacyScriptPubKeyMan();
    if (!spk_man) {
        return false;
    }
    LOCK(spk_man->cs_KeyStore);
    if (!spk_man->ImportScriptPubKeys(script_pub_keys, have_solving_data, timestamp)) {
        return false;
    }
    if (apply_label) {
        WalletBatch batch(GetDatabase());
        for (const CScript& script : script_pub_keys) {
            CTxDestination dest;
            ExtractDestination(script, dest);
            if (IsValidDestination(dest)) {
                SetAddressBookWithDB(batch, dest, label, AddressPurpose::RECEIVE);
            }
        }
    }
    return true;
}

void CWallet::MaybeUpdateBirthTime(int64_t time)
{
    int64_t birthtime = m_birth_time.load();
    if (time < birthtime) {
        m_birth_time = time;
    }
}

/**
 * Scan active chain for relevant transactions after importing keys. This should
 * be called whenever new keys are added to the wallet, with the oldest key
 * creation time.
 *
 * @return Earliest timestamp that could be successfully scanned from. Timestamp
 * returned will be higher than startTime if relevant blocks could not be read.
 */
int64_t CWallet::RescanFromTime(int64_t startTime, const WalletRescanReserver& reserver, bool update)
{
    // Find starting block. May be null if nCreateTime is greater than the
    // highest blockchain timestamp, in which case there is nothing that needs
    // to be scanned.
    int start_height = 0;
    uint256 start_block;
    bool start = chain().findFirstBlockWithTimeAndHeight(startTime - TIMESTAMP_WINDOW, 0, FoundBlock().hash(start_block).height(start_height));
    WalletLogPrintf("%s: Rescanning last %i blocks\n", __func__, start ? WITH_LOCK(cs_wallet, return GetLastBlockHeight()) - start_height + 1 : 0);

    if (start) {
        // TODO: this should take into account failure by ScanResult::USER_ABORT
        ScanResult result = ScanForWalletTransactions(start_block, start_height, /*max_height=*/{}, reserver, /*fUpdate=*/update, /*save_progress=*/false);
        if (result.status == ScanResult::FAILURE) {
            int64_t time_max;
            CHECK_NONFATAL(chain().findBlock(result.last_failed_block, FoundBlock().maxTime(time_max)));
            return time_max + TIMESTAMP_WINDOW + 1;
        }
    }
    return startTime;
}

/**
 * Scan the block chain (starting in start_block) for transactions
 * from or to us. If fUpdate is true, found transactions that already
 * exist in the wallet will be updated. If max_height is not set, the
 * mempool will be scanned as well.
 *
 * @param[in] start_block Scan starting block. If block is not on the active
 *                        chain, the scan will return SUCCESS immediately.
 * @param[in] start_height Height of start_block
 * @param[in] max_height  Optional max scanning height. If unset there is
 *                        no maximum and scanning can continue to the tip
 *
 * @return ScanResult returning scan information and indicating success or
 *         failure. Return status will be set to SUCCESS if scan was
 *         successful. FAILURE if a complete rescan was not possible (due to
 *         pruning or corruption). USER_ABORT if the rescan was aborted before
 *         it could complete.
 *
 * @pre Caller needs to make sure start_block (and the optional stop_block) are on
 * the main chain after to the addition of any new keys you want to detect
 * transactions for.
 */
CWallet::ScanResult CWallet::ScanForWalletTransactions(const uint256& start_block, int start_height, std::optional<int> max_height, const WalletRescanReserver& reserver, bool fUpdate, const bool save_progress)
{
    constexpr auto INTERVAL_TIME{60s};
    auto current_time{reserver.now()};
    auto start_time{reserver.now()};

    assert(reserver.isReserved());

    uint256 block_hash = start_block;
    ScanResult result;

    std::unique_ptr<FastWalletRescanFilter> fast_rescan_filter;
    if (!IsLegacy() && chain().hasBlockFilterIndex(BlockFilterType::BASIC)) fast_rescan_filter = std::make_unique<FastWalletRescanFilter>(*this);

    WalletLogPrintf("Rescan started from block %s... (%s)\n", start_block.ToString(),
                    fast_rescan_filter ? "fast variant using block filters" : "slow variant inspecting all blocks");

    fAbortRescan = false;
    ShowProgress(strprintf("%s " + _("Rescanning…").translated, GetDisplayName()), 0); // show rescan progress in GUI as dialog or on splashscreen, if rescan required on startup (e.g. due to corruption)
    uint256 tip_hash = WITH_LOCK(cs_wallet, return GetLastBlockHash());
    uint256 end_hash = tip_hash;
    if (max_height) chain().findAncestorByHeight(tip_hash, *max_height, FoundBlock().hash(end_hash));
    double progress_begin = chain().guessVerificationProgress(block_hash);
    double progress_end = chain().guessVerificationProgress(end_hash);
    double progress_current = progress_begin;
    int block_height = start_height;
    while (!fAbortRescan && !chain().shutdownRequested()) {
        if (progress_end - progress_begin > 0.0) {
            m_scanning_progress = (progress_current - progress_begin) / (progress_end - progress_begin);
        } else { // avoid divide-by-zero for single block scan range (i.e. start and stop hashes are equal)
            m_scanning_progress = 0;
        }
        if (block_height % 100 == 0 && progress_end - progress_begin > 0.0) {
            ShowProgress(strprintf("%s " + _("Rescanning…").translated, GetDisplayName()), std::max(1, std::min(99, (int)(m_scanning_progress * 100))));
        }

        bool next_interval = reserver.now() >= current_time + INTERVAL_TIME;
        if (next_interval) {
            current_time = reserver.now();
            WalletLogPrintf("Still rescanning. At block %d. Progress=%f\n", block_height, progress_current);
        }

        bool fetch_block{true};
        if (fast_rescan_filter) {
            fast_rescan_filter->UpdateIfNeeded();
            auto matches_block{fast_rescan_filter->MatchesBlock(block_hash)};
            if (matches_block.has_value()) {
                if (*matches_block) {
                    LogPrint(BCLog::SCAN, "Fast rescan: inspect block %d [%s] (filter matched)\n", block_height, block_hash.ToString());
                } else {
                    result.last_scanned_block = block_hash;
                    result.last_scanned_height = block_height;
                    fetch_block = false;
                }
            } else {
                LogPrint(BCLog::SCAN, "Fast rescan: inspect block %d [%s] (WARNING: block filter not found!)\n", block_height, block_hash.ToString());
            }
        }

        // Find next block separately from reading data above, because reading
        // is slow and there might be a reorg while it is read.
        bool block_still_active = false;
        bool next_block = false;
        uint256 next_block_hash;
        chain().findBlock(block_hash, FoundBlock().inActiveChain(block_still_active).nextBlock(FoundBlock().inActiveChain(next_block).hash(next_block_hash)));

        if (fetch_block) {
            // Read block data
            CBlock block;
            chain().findBlock(block_hash, FoundBlock().data(block));

            if (!block.IsNull()) {
                LOCK(cs_wallet);
                if (!block_still_active) {
                    // Abort scan if current block is no longer active, to prevent
                    // marking transactions as coming from the wrong block.
                    result.last_failed_block = block_hash;
                    result.status = ScanResult::FAILURE;
                    break;
                }
                for (size_t posInBlock = 0; posInBlock < block.vtx.size(); ++posInBlock) {
                    SyncTransaction(block.vtx[posInBlock], TxStateConfirmed{block_hash, block_height, static_cast<int>(posInBlock)}, fUpdate, /*rescanning_old_block=*/true);
                }
                // scan succeeded, record block as most recent successfully scanned
                result.last_scanned_block = block_hash;
                result.last_scanned_height = block_height;

                if (save_progress && next_interval) {
                    CBlockLocator loc = m_chain->getActiveChainLocator(block_hash);

                    if (!loc.IsNull()) {
                        WalletLogPrintf("Saving scan progress %d.\n", block_height);
                        WalletBatch batch(GetDatabase());
                        batch.WriteBestBlock(loc);
                    }
                }
            } else {
                // could not scan block, keep scanning but record this block as the most recent failure
                result.last_failed_block = block_hash;
                result.status = ScanResult::FAILURE;
            }
        }
        if (max_height && block_height >= *max_height) {
            break;
        }
        {
            if (!next_block) {
                // break successfully when rescan has reached the tip, or
                // previous block is no longer on the chain due to a reorg
                break;
            }

            // increment block and verification progress
            block_hash = next_block_hash;
            ++block_height;
            progress_current = chain().guessVerificationProgress(block_hash);

            // handle updated tip hash
            const uint256 prev_tip_hash = tip_hash;
            tip_hash = WITH_LOCK(cs_wallet, return GetLastBlockHash());
            if (!max_height && prev_tip_hash != tip_hash) {
                // in case the tip has changed, update progress max
                progress_end = chain().guessVerificationProgress(tip_hash);
            }
        }
    }
    if (!max_height) {
        WalletLogPrintf("Scanning current mempool transactions.\n");
        WITH_LOCK(cs_wallet, chain().requestMempoolTransactions(*this));
    }
    ShowProgress(strprintf("%s " + _("Rescanning…").translated, GetDisplayName()), 100); // hide progress dialog in GUI
    if (block_height && fAbortRescan) {
        WalletLogPrintf("Rescan aborted at block %d. Progress=%f\n", block_height, progress_current);
        result.status = ScanResult::USER_ABORT;
    } else if (block_height && chain().shutdownRequested()) {
        WalletLogPrintf("Rescan interrupted by shutdown request at block %d. Progress=%f\n", block_height, progress_current);
        result.status = ScanResult::USER_ABORT;
    } else {
        WalletLogPrintf("Rescan completed in %15dms\n", Ticks<std::chrono::milliseconds>(reserver.now() - start_time));
    }
    return result;
}

bool CWallet::SubmitTxMemoryPoolAndRelay(CWalletTx& wtx, std::string& err_string, bool relay) const
{
    AssertLockHeld(cs_wallet);

    // Can't relay if wallet is not broadcasting
    if (!GetBroadcastTransactions()) return false;
    // Don't relay abandoned transactions
    if (wtx.isAbandoned()) return false;
    // Don't try to submit coinbase transactions. These would fail anyway but would
    // cause log spam.
    if (wtx.IsCoinBase()) return false;
    // Don't try to submit conflicted or confirmed transactions.
    if (GetTxDepthInMainChain(wtx) != 0) return false;

    // Submit transaction to mempool for relay
    WalletLogPrintf("Submitting wtx %s to mempool for relay\n", wtx.GetHash().ToString());
    // We must set TxStateInMempool here. Even though it will also be set later by the
    // entered-mempool callback, if we did not there would be a race where a
    // user could call sendmoney in a loop and hit spurious out of funds errors
    // because we think that this newly generated transaction's change is
    // unavailable as we're not yet aware that it is in the mempool.
    //
    // If broadcast fails for any reason, trying to set wtx.m_state here would be incorrect.
    // If transaction was previously in the mempool, it should be updated when
    // TransactionRemovedFromMempool fires.
    bool ret = chain().broadcastTransaction(wtx.tx, m_default_max_tx_fee, relay, err_string);
    if (ret) wtx.m_state = TxStateInMempool{};
    return ret;
}

std::set<uint256> CWallet::GetTxConflicts(const CWalletTx& wtx) const
{
    AssertLockHeld(cs_wallet);

    const uint256 myHash{wtx.GetHash()};
    std::set<uint256> result{GetConflicts(myHash)};
    result.erase(myHash);
    return result;
}

bool CWallet::ShouldResend() const
{
    // Don't attempt to resubmit if the wallet is configured to not broadcast
    if (!fBroadcastTransactions) return false;

    // During reindex, importing and IBD, old wallet transactions become
    // unconfirmed. Don't resend them as that would spam other nodes.
    // We only allow forcing mempool submission when not relaying to avoid this spam.
    if (!chain().isReadyToBroadcast()) return false;

    // Do this infrequently and randomly to avoid giving away
    // that these are our transactions.
    if (NodeClock::now() < m_next_resend) return false;

    return true;
}

NodeClock::time_point CWallet::GetDefaultNextResend() { return FastRandomContext{}.rand_uniform_delay(NodeClock::now() + 12h, 24h); }

// Resubmit transactions from the wallet to the mempool, optionally asking the
// mempool to relay them. On startup, we will do this for all unconfirmed
// transactions but will not ask the mempool to relay them. We do this on startup
// to ensure that our own mempool is aware of our transactions. There
// is a privacy side effect here as not broadcasting on startup also means that we won't
// inform the world of our wallet's state, particularly if the wallet (or node) is not
// yet synced.
//
// Otherwise this function is called periodically in order to relay our unconfirmed txs.
// We do this on a random timer to slightly obfuscate which transactions
// come from our wallet.
//
// TODO: Ideally, we'd only resend transactions that we think should have been
// mined in the most recent block. Any transaction that wasn't in the top
// blockweight of transactions in the mempool shouldn't have been mined,
// and so is probably just sitting in the mempool waiting to be confirmed.
// Rebroadcasting does nothing to speed up confirmation and only damages
// privacy.
//
// The `force` option results in all unconfirmed transactions being submitted to
// the mempool. This does not necessarily result in those transactions being relayed,
// that depends on the `relay` option. Periodic rebroadcast uses the pattern
// relay=true force=false, while loading into the mempool
// (on start, or after import) uses relay=false force=true.
void CWallet::ResubmitWalletTransactions(bool relay, bool force)
{
    // Don't attempt to resubmit if the wallet is configured to not broadcast,
    // even if forcing.
    if (!fBroadcastTransactions) return;

    int submitted_tx_count = 0;

    { // cs_wallet scope
        LOCK(cs_wallet);

        // First filter for the transactions we want to rebroadcast.
        // We use a set with WalletTxOrderComparator so that rebroadcasting occurs in insertion order
        std::set<CWalletTx*, WalletTxOrderComparator> to_submit;
        for (auto& [txid, wtx] : mapWallet) {
            // Only rebroadcast unconfirmed txs
            if (!wtx.isUnconfirmed()) continue;

            // Attempt to rebroadcast all txes more than 5 minutes older than
            // the last block, or all txs if forcing.
            if (!force && wtx.nTimeReceived > m_best_block_time - 5 * 60) continue;
            to_submit.insert(&wtx);
        }
        // Now try submitting the transactions to the memory pool and (optionally) relay them.
        for (auto wtx : to_submit) {
            std::string unused_err_string;
            if (SubmitTxMemoryPoolAndRelay(*wtx, unused_err_string, relay)) ++submitted_tx_count;
        }
    } // cs_wallet

    if (submitted_tx_count > 0) {
        WalletLogPrintf("%s: resubmit %u unconfirmed transactions\n", __func__, submitted_tx_count);
    }
}

/** @} */ // end of mapWallet

void MaybeResendWalletTxs(WalletContext& context)
{
    for (const std::shared_ptr<CWallet>& pwallet : GetWallets(context)) {
        if (!pwallet->ShouldResend()) continue;
        pwallet->ResubmitWalletTransactions(/*relay=*/true, /*force=*/false);
        pwallet->SetNextResend();
    }
}


/** @defgroup Actions
 *
 * @{
 */

bool CWallet::SignTransaction(CMutableTransaction& tx) const
{
    AssertLockHeld(cs_wallet);

    // Build coins map
    std::map<COutPoint, Coin> coins;
    for (auto& input : tx.vin) {
        const auto mi = mapWallet.find(input.prevout.hash);
        if(mi == mapWallet.end() || input.prevout.n >= mi->second.tx->vout.size()) {
            return false;
        }
        const CWalletTx& wtx = mi->second;
        int prev_height = wtx.state<TxStateConfirmed>() ? wtx.state<TxStateConfirmed>()->confirmed_block_height : 0;
        coins[input.prevout] = Coin(wtx.tx->vout[input.prevout.n], prev_height, wtx.IsCoinBase());
    }
    std::map<int, bilingual_str> input_errors;
    return SignTransaction(tx, coins, SIGHASH_DEFAULT, input_errors);
}

bool CWallet::SignTransaction(CMutableTransaction& tx, const std::map<COutPoint, Coin>& coins, int sighash, std::map<int, bilingual_str>& input_errors) const
{
    const auto append_pq_shards = [](const std::vector<unsigned char>& data,
                                     std::vector<std::vector<unsigned char>>& stack) {
        for (size_t off = 0; off < data.size(); off += pq::PQ_SHARD_SIZE) {
            const size_t count = std::min<size_t>(pq::PQ_SHARD_SIZE, data.size() - off);
            stack.emplace_back(data.begin() + off, data.begin() + off + count);
        }
    };
    // Try the descriptor/legacy signers first.
    for (ScriptPubKeyMan* spk_man : GetAllScriptPubKeyMans()) {
        if (spk_man->SignTransaction(tx, coins, sighash, input_errors)) {
            return true;
        }
    }

    // RCPU Phase 2: sign wallet-custodied PQ P2WSH inputs. This is a separate
    // signer because ML-DSA keys are not ScriptPubKeyMan/HD keys.
    LOCK(cs_wallet);
    for (const uint32_t index : GetPQAddressIndexes()) {
        const PQKeyRecord* record = GetPQKeyRecord(index);
        CKeyingMaterial secret;
        if (!record || !GetPQSecret(index, secret)) continue;
        const CScript witness_script = pq::BuildPQWitnessScript(
            Span<const unsigned char>{record->pubkey.data(), record->pubkey.size()});
        const CScript pq_script = GetPQScript(index);
        if (pq_script.empty()) continue;

        for (unsigned int i = 0; i < tx.vin.size(); ++i) {
            const auto coin_it = coins.find(tx.vin[i].prevout);
            if (coin_it == coins.end() || coin_it->second.out.scriptPubKey != pq_script) continue;
            if (!tx.vin[i].scriptSig.empty() || !tx.vin[i].scriptWitness.IsNull()) continue;

            const CAmount amount = coin_it->second.out.nValue.GetAmount();
            PrecomputedTransactionData txdata(tx);
            const uint256 sighash_value = SignatureHash(witness_script, tx, i, SIGHASH_ALL, amount,
                                                        SigVersion::WITNESS_V0, &txdata);
            const std::vector<unsigned char> context{'R','C','P','U','-','P','Q','-','T','X','-','v','1'};
            std::vector<unsigned char> signature(pq::MLDSA65_SIGNATURE_SIZE);
            size_t signature_len{0};
            if (PQCLEAN_MLDSA65_CLEAN_crypto_sign_signature_ctx(
                    signature.data(), &signature_len, sighash_value.begin(), sighash_value.size(),
                    context.data(), context.size(), secret.data()) != 0 ||
                signature_len != signature.size()) {
                input_errors[i] = _("PQ signing failed");
                return false;
            }

            CScriptWitness& witness = tx.vin[i].scriptWitness;
            witness.stack.clear();
            const auto append_shards = [&](const std::vector<unsigned char>& data) {
                for (size_t off = 0; off < data.size(); off += 80) {
                    const size_t count = std::min<size_t>(80, data.size() - off);
                    witness.stack.emplace_back(data.begin() + off, data.begin() + off + count);
                }
            };
            append_shards(record->pubkey);
            append_shards(signature);
            witness.stack.emplace_back(witness_script.begin(), witness_script.end());
        }
    }

    // Sign registered transparent PQ M-of-N inputs when this wallet holds
    // enough of the required ML-DSA keys to complete the witness.
    for (const auto& [script_pub_key, witness_script] : m_pq_multisig_scripts) {
        pq::PQMultisigScript multisig;
        if (!pq::ParsePQMultisigWitnessScript(witness_script, multisig)) continue;
        for (unsigned int i = 0; i < tx.vin.size(); ++i) {
            const auto coin_it = coins.find(tx.vin[i].prevout);
            if (coin_it == coins.end() || coin_it->second.out.scriptPubKey != script_pub_key) continue;
            if (!tx.vin[i].scriptSig.empty() || !tx.vin[i].scriptWitness.IsNull()) continue;

            const CAmount amount = coin_it->second.out.nValue.GetAmount();
            PrecomputedTransactionData txdata(tx);
            const uint256 sighash_value = SignatureHash(witness_script, tx, i, SIGHASH_ALL, amount,
                                                        SigVersion::WITNESS_V0, &txdata);
            std::map<size_t, std::vector<unsigned char>> partials;
            for (const uint32_t index : GetPQAddressIndexes()) {
                const PQKeyRecord* record = GetPQKeyRecord(index);
                CKeyingMaterial secret;
                if (!record || !GetPQSecret(index, secret)) continue;
                uint256 pubkey_hash;
                CSHA256().Write(record->pubkey.data(), record->pubkey.size()).Finalize(pubkey_hash.begin());
                size_t signer_index{multisig.hashes.size()};
                for (size_t j = 0; j < multisig.hashes.size(); ++j) {
                    if (multisig.hashes[j] == pubkey_hash) {
                        signer_index = j;
                        break;
                    }
                }
                if (signer_index == multisig.hashes.size() || partials.count(signer_index) != 0) continue;
                const std::vector<unsigned char> context{'R','C','P','U','-','P','Q','-','T','X','-','v','1'};
                std::vector<unsigned char> signature(pq::MLDSA65_SIGNATURE_SIZE);
                size_t signature_len{0};
                if (PQCLEAN_MLDSA65_CLEAN_crypto_sign_signature_ctx(
                        signature.data(), &signature_len, sighash_value.begin(), sighash_value.size(),
                        context.data(), context.size(), secret.data()) != 0 ||
                    signature_len != signature.size()) {
                    continue;
                }
                std::vector<unsigned char> value;
                value.reserve(record->pubkey.size() + signature.size());
                value.insert(value.end(), record->pubkey.begin(), record->pubkey.end());
                value.insert(value.end(), signature.begin(), signature.end());
                partials.emplace(signer_index, std::move(value));
            }
            if (partials.size() < multisig.m) continue;

            CScriptWitness witness;
            size_t added{0};
            for (size_t j = 0; j < multisig.hashes.size() && added < multisig.m; ++j) {
                const auto it = partials.find(j);
                if (it == partials.end()) continue;
                const std::vector<unsigned char> pubkey(it->second.begin(),
                                                        it->second.begin() + pq::MLDSA65_PUBKEY_SIZE);
                const std::vector<unsigned char> signature(it->second.begin() + pq::MLDSA65_PUBKEY_SIZE,
                                                           it->second.end());
                append_pq_shards(pubkey, witness.stack);
                append_pq_shards(signature, witness.stack);
                ++added;
            }
            if (added != multisig.m) continue;
            witness.stack.emplace_back(witness_script.begin(), witness_script.end());
            tx.vin[i].scriptWitness = std::move(witness);
        }
    }

    // Complete only if every input has a scriptSig or witness.
    for (unsigned int i = 0; i < tx.vin.size(); ++i) {
        if (tx.vin[i].scriptSig.empty() && tx.vin[i].scriptWitness.IsNull()) {
            return false;
        }
    }
    return true;
}

namespace {
constexpr uint8_t PSBT_IN_PQ_MULTISIG_PARTIAL_SIG{0x19};

std::vector<unsigned char> PQMultisigPartialSigKey(const uint256& hash)
{
    std::vector<unsigned char> key;
    key.reserve(1 + hash.size());
    key.push_back(PSBT_IN_PQ_MULTISIG_PARTIAL_SIG);
    key.insert(key.end(), hash.begin(), hash.end());
    return key;
}

void AppendPQShards(const std::vector<unsigned char>& data, std::vector<std::vector<unsigned char>>& stack)
{
    for (size_t off = 0; off < data.size(); off += pq::PQ_SHARD_SIZE) {
        const size_t count = std::min<size_t>(pq::PQ_SHARD_SIZE, data.size() - off);
        stack.emplace_back(data.begin() + off, data.begin() + off + count);
    }
}
} // namespace

TransactionError CWallet::FillPSBT(PartiallySignedTransaction& psbtx, bool& complete, int sighash_type, bool sign, bool bip32derivs, size_t * n_signed, bool finalize) const
{
    if (n_signed) {
        *n_signed = 0;
    }
    LOCK(cs_wallet);
    // Get all of the previous transactions
    for (unsigned int i = 0; i < psbtx.tx->vin.size(); ++i) {
        const CTxIn& txin = psbtx.tx->vin[i];
        PSBTInput& input = psbtx.inputs.at(i);

        if (PSBTInputSigned(input)) {
            continue;
        }

        // If we have no utxo, grab it from the wallet.
        if (!input.non_witness_utxo) {
            const uint256& txhash = txin.prevout.hash;
            const auto it = mapWallet.find(txhash);
            if (it != mapWallet.end()) {
                const CWalletTx& wtx = it->second;
                // We only need the non_witness_utxo, which is a superset of the witness_utxo.
                //   The signing code will switch to the smaller witness_utxo if this is ok.
                input.non_witness_utxo = wtx.tx;
            }
        }
    }

    const PrecomputedTransactionData txdata = PrecomputePSBTData(psbtx);

    // Fill in information from ScriptPubKeyMans
    for (ScriptPubKeyMan* spk_man : GetAllScriptPubKeyMans()) {
        int n_signed_this_spkm = 0;
        TransactionError res = spk_man->FillPSBT(psbtx, txdata, sighash_type, sign, bip32derivs, &n_signed_this_spkm, finalize);
        if (res != TransactionError::OK) {
            return res;
        }

        if (n_signed) {
            (*n_signed) += n_signed_this_spkm;
        }
    }

    // RCPU PQ PSBT: sign wallet-custodied PQ P2WSH inputs that FillPSBT's
    // ScriptPubKeyMan loop cannot handle. The PSBT can carry the witness UTXO
    // or the full previous transaction; use whichever is available.
    if (sign) {
        for (const uint32_t index : GetPQAddressIndexes()) {
            const PQKeyRecord* record = GetPQKeyRecord(index);
            CKeyingMaterial secret;
            if (!record || !GetPQSecret(index, secret)) continue;
            const CScript witness_script = pq::BuildPQWitnessScript(
                Span<const unsigned char>{record->pubkey.data(), record->pubkey.size()});
            const CScript pq_script = GetPQScript(index);
            for (size_t i = 0; !pq_script.empty() && i < psbtx.tx->vin.size(); ++i) {
                PSBTInput& psbt_input = psbtx.inputs.at(i);
                if (!psbt_input.final_script_witness.IsNull()) continue;

                CTxOut prevout;
                if (!psbt_input.witness_utxo.IsNull()) {
                    prevout = psbt_input.witness_utxo;
                } else if (psbt_input.non_witness_utxo && psbtx.tx->vin[i].prevout.n < psbt_input.non_witness_utxo->vout.size()) {
                    prevout = psbt_input.non_witness_utxo->vout[psbtx.tx->vin[i].prevout.n];
                } else {
                    continue;
                }
                if (prevout.scriptPubKey != pq_script) continue;

                PrecomputedTransactionData txdata(*psbtx.tx);
                const uint256 sighash_value = SignatureHash(witness_script, *psbtx.tx, i, SIGHASH_ALL,
                                                            prevout.nValue.GetAmount(), SigVersion::WITNESS_V0, &txdata);
                const std::vector<unsigned char> context{'R','C','P','U','-','P','Q','-','T','X','-','v','1'};
                std::vector<unsigned char> signature(pq::MLDSA65_SIGNATURE_SIZE);
                size_t signature_len{0};
                if (PQCLEAN_MLDSA65_CLEAN_crypto_sign_signature_ctx(
                        signature.data(), &signature_len, sighash_value.begin(), sighash_value.size(),
                        context.data(), context.size(), secret.data()) != 0 ||
                    signature_len != signature.size()) {
                    continue;
                }
                const auto append_shards = [&](const std::vector<unsigned char>& data, std::vector<std::vector<unsigned char>>& stack) {
                    for (size_t off = 0; off < data.size(); off += 80) {
                        const size_t count = std::min<size_t>(80, data.size() - off);
                        stack.emplace_back(data.begin() + off, data.begin() + off + count);
                    }
                };
                std::vector<std::vector<unsigned char>> stack;
                append_shards(record->pubkey, stack);
                append_shards(signature, stack);
                stack.emplace_back(witness_script.begin(), witness_script.end());
                psbt_input.final_script_witness.stack = std::move(stack);
                if (n_signed) (*n_signed) += 1;
            }
        }
    }

    // RCPU PQ multisig PSBT: add proprietary partial signatures and finalize
    // when the PSBT contains at least m valid signer entries.
    {
        for (size_t i = 0; i < psbtx.tx->vin.size(); ++i) {
            PSBTInput& psbt_input = psbtx.inputs.at(i);
            if (!psbt_input.final_script_witness.IsNull()) continue;

            CTxOut prevout;
            const CTxIn& txin = psbtx.tx->vin[i];
            if (!psbt_input.witness_utxo.IsNull()) {
                prevout = psbt_input.witness_utxo;
            } else if (psbt_input.non_witness_utxo && txin.prevout.n < psbt_input.non_witness_utxo->vout.size()) {
                prevout = psbt_input.non_witness_utxo->vout[txin.prevout.n];
            } else {
                continue;
            }

            CScript witness_script = psbt_input.witness_script;
            if (witness_script.empty()) {
                witness_script = GetPQMultisigWitnessScript(prevout.scriptPubKey);
            }
            if (witness_script.empty()) continue;
            if (prevout.scriptPubKey != GetPQMultisigScriptPubKey(witness_script)) continue;

            pq::PQMultisigScript multisig;
            if (!pq::ParsePQMultisigWitnessScript(witness_script, multisig)) continue;
            if (psbt_input.witness_script.empty()) psbt_input.witness_script = witness_script;

            if (sign) {
                bool signed_any{false};
                for (const uint32_t index : GetPQAddressIndexes()) {
                const PQKeyRecord* record = GetPQKeyRecord(index);
                CKeyingMaterial secret;
                if (!record || !GetPQSecret(index, secret)) continue;
                uint256 pubkey_hash;
                CSHA256().Write(record->pubkey.data(), record->pubkey.size()).Finalize(pubkey_hash.begin());
                if (std::find(multisig.hashes.begin(), multisig.hashes.end(), pubkey_hash) == multisig.hashes.end()) continue;

                const std::vector<unsigned char> partial_key = PQMultisigPartialSigKey(pubkey_hash);
                if (psbt_input.unknown.count(partial_key) != 0) continue;

                PrecomputedTransactionData txdata(*psbtx.tx);
                const uint256 sighash_value = SignatureHash(witness_script, *psbtx.tx, i, SIGHASH_ALL,
                                                            prevout.nValue.GetAmount(), SigVersion::WITNESS_V0, &txdata);
                const std::vector<unsigned char> context{'R','C','P','U','-','P','Q','-','T','X','-','v','1'};
                std::vector<unsigned char> signature(pq::MLDSA65_SIGNATURE_SIZE);
                size_t signature_len{0};
                if (PQCLEAN_MLDSA65_CLEAN_crypto_sign_signature_ctx(
                        signature.data(), &signature_len, sighash_value.begin(), sighash_value.size(),
                        context.data(), context.size(), secret.data()) != 0 ||
                    signature_len != signature.size()) {
                    continue;
                }
                std::vector<unsigned char> value;
                value.reserve(record->pubkey.size() + signature.size());
                value.insert(value.end(), record->pubkey.begin(), record->pubkey.end());
                value.insert(value.end(), signature.begin(), signature.end());
                psbt_input.unknown[partial_key] = std::move(value);
                signed_any = true;
            }
                if (n_signed && signed_any) ++(*n_signed);
            }

            std::map<size_t, std::vector<unsigned char>> partials;
            for (const auto& [key, value] : psbt_input.unknown) {
                if (key.size() != 1 + uint256::size() || key[0] != PSBT_IN_PQ_MULTISIG_PARTIAL_SIG) continue;
                uint256 hash;
                std::copy(key.begin() + 1, key.end(), hash.begin());
                size_t signer_index{multisig.hashes.size()};
                for (size_t j = 0; j < multisig.hashes.size(); ++j) {
                    if (multisig.hashes[j] == hash) {
                        signer_index = j;
                        break;
                    }
                }
                if (signer_index == multisig.hashes.size()) continue;
                if (value.size() != pq::MLDSA65_PUBKEY_SIZE + pq::MLDSA65_SIGNATURE_SIZE) continue;
                uint256 check_hash;
                CSHA256().Write(value.data(), pq::MLDSA65_PUBKEY_SIZE).Finalize(check_hash.begin());
                if (check_hash != hash) continue;
                partials.emplace(signer_index, value);
            }

            if (partials.size() >= multisig.m) {
                CScriptWitness witness;
                size_t added{0};
                for (size_t j = 0; j < multisig.hashes.size() && added < multisig.m; ++j) {
                    const auto it = partials.find(j);
                    if (it == partials.end()) continue;
                    const std::vector<unsigned char> pubkey(it->second.begin(),
                                                            it->second.begin() + pq::MLDSA65_PUBKEY_SIZE);
                    const std::vector<unsigned char> signature(it->second.begin() + pq::MLDSA65_PUBKEY_SIZE,
                                                               it->second.end());
                    AppendPQShards(pubkey, witness.stack);
                    AppendPQShards(signature, witness.stack);
                    ++added;
                }
                if (added == multisig.m) {
                    witness.stack.emplace_back(witness_script.begin(), witness_script.end());
                    psbt_input.final_script_witness = std::move(witness);
                }
            }
        }
    }

    RemoveUnnecessaryTransactions(psbtx, sighash_type);

    // Complete if every input is now signed
    complete = true;
    for (const auto& input : psbtx.inputs) {
        complete &= PSBTInputSigned(input);
    }

    return TransactionError::OK;
}

SigningResult CWallet::SignMessage(const std::string& message, const PKHash& pkhash, std::string& str_sig) const
{
    SignatureData sigdata;
    CScript script_pub_key = GetScriptForDestination(pkhash);
    for (const auto& spk_man_pair : m_spk_managers) {
        if (spk_man_pair.second->CanProvide(script_pub_key, sigdata)) {
            LOCK(cs_wallet);  // DescriptorScriptPubKeyMan calls IsLocked which can lock cs_wallet in a deadlocking order
            return spk_man_pair.second->SignMessage(message, pkhash, str_sig);
        }
    }
    return SigningResult::PRIVATE_KEY_NOT_AVAILABLE;
}

OutputType CWallet::TransactionChangeType(const std::optional<OutputType>& change_type, const std::vector<CRecipient>& vecSend, bool has_conf_utxo) const
{
    // If -changetype is specified, always use that change type.
    if (change_type) {
        return *change_type;
    }

    // if m_default_address_type is legacy, use legacy address as change.
    if (m_default_address_type == OutputType::LEGACY) {
        return OutputType::LEGACY;
    }

    bool any_tr{false};
    bool any_wpkh{false};
    bool any_wsh{false};
    bool any_sh{false};
    bool any_pkh{false};
    bool any_raw_script{false};

    // A ConfidentialKeyHash recipient deliberately sets no flag here:
    // confidential change is gated on the wallet-wide has_conf_utxo check
    // below (a blinded change output needs a blinded input to balance
    // against), not on the recipient type.
    for (const auto& recipient : vecSend) {
        if (recipient.scriptPubKey) {
            any_raw_script = true;
        }
        if (std::get_if<WitnessV1Taproot>(&recipient.dest)) {
            any_tr = true;
        } else if (std::get_if<WitnessV0KeyHash>(&recipient.dest)) {
            any_wpkh = true;
        } else if (std::get_if<WitnessV0ScriptHash>(&recipient.dest)) {
            // RCPU PQ P2WSH: choose a bech32 (P2WPKH) change output. Falling
            // through to the BECH32M default would create a P2TR output after
            // PQ activation, which consensus rejects.
            any_wsh = true;
        } else if (std::get_if<ScriptHash>(&recipient.dest)) {
            any_sh = true;
        } else if (std::get_if<PKHash>(&recipient.dest)) {
            any_pkh = true;
        }
    }

    const bool has_conf_spkman(GetScriptPubKeyMan(OutputType::CONFIDENTIAL, /*internal=*/true));
    if (has_conf_spkman && has_conf_utxo) {
        // RCPU: confidential recipients get confidential change so the
        // blinding chain (Path-B) stays consistent for every output we own.
        // Gated on the wallet actually holding a spendable confidential UTXO
        // (has_conf_utxo, computed by the caller): a wallet whose UTXO set is
        // entirely explicit (plaintext rcpu1) has no blinded input to balance
        // a blinded change output against, so it falls through to the default
        // change type instead (wallet_confidential.py sections 6/7b/7c/7d).
        return OutputType::CONFIDENTIAL;
    }
    const bool has_bech32m_spkman(GetScriptPubKeyMan(OutputType::BECH32M, /*internal=*/true));
    if (has_bech32m_spkman && any_tr) {
        // Currently tr is the only type supported by the BECH32M spkman
        return OutputType::BECH32M;
    }
    const bool has_bech32_spkman(GetScriptPubKeyMan(OutputType::BECH32, /*internal=*/true));
    if (has_bech32_spkman && (any_wpkh || any_wsh || any_raw_script)) {
        // Currently wpkh is the only type supported by the BECH32 spkman
        return OutputType::BECH32;
    }
    const bool has_p2sh_segwit_spkman(GetScriptPubKeyMan(OutputType::P2SH_SEGWIT, /*internal=*/true));
    if (has_p2sh_segwit_spkman && any_sh) {
        // Currently sh_wpkh is the only type supported by the P2SH_SEGWIT spkman
        // As of 2021 about 80% of all SH are wrapping WPKH, so use that
        return OutputType::P2SH_SEGWIT;
    }
    const bool has_legacy_spkman(GetScriptPubKeyMan(OutputType::LEGACY, /*internal=*/true));
    if (has_legacy_spkman && any_pkh) {
        // Currently pkh is the only type supported by the LEGACY spkman
        return OutputType::LEGACY;
    }

    if (has_bech32m_spkman) {
        return OutputType::BECH32M;
    }
    if (has_bech32_spkman) {
        return OutputType::BECH32;
    }
    // else use m_default_address_type for change
    return m_default_address_type;
}

std::optional<bilingual_str> CWallet::CommitTransaction(CTransactionRef tx, mapValue_t mapValue, std::vector<std::pair<std::string, std::string>> orderForm)
{
    LOCK(cs_wallet);
    WalletLogPrintf("CommitTransaction:\n%s", tx->ToString()); // NOLINT(bitcoin-unterminated-logprintf)

    // Add tx to wallet, because if it has change it's also ours,
    // otherwise just for transaction history.
    CWalletTx* wtx = AddToWallet(tx, TxStateInactive{}, [&](CWalletTx& wtx, bool new_tx) {
        CHECK_NONFATAL(wtx.mapValue.empty());
        CHECK_NONFATAL(wtx.vOrderForm.empty());
        wtx.mapValue = std::move(mapValue);
        wtx.vOrderForm = std::move(orderForm);
        wtx.fTimeReceivedIsTxTime = true;
        wtx.fFromMe = true;
        return true;
    });

    // wtx can only be null if the db write failed.
    if (!wtx) {
        throw std::runtime_error(std::string(__func__) + ": Wallet db error, transaction commit failed");
    }

    // Notify that old coins are spent
    for (const CTxIn& txin : tx->vin) {
        CWalletTx &coin = mapWallet.at(txin.prevout.hash);
        coin.MarkDirty();
        NotifyTransactionChanged(coin.GetHash(), CT_UPDATED);
    }

    if (!fBroadcastTransactions) {
        // Don't submit tx to the mempool
        return std::nullopt;
    }

    std::string err_string;
    if (!SubmitTxMemoryPoolAndRelay(*wtx, err_string, true)) {
        WalletLogPrintf("CommitTransaction(): Transaction cannot be broadcast immediately, %s\n", err_string);
        // Surface the failure to the caller so that RPC paths must not report
        // a txid for a transaction the node rejected. The wallet record is
        // kept (resend logic may retry), so this is a non-fatal error.
        return bilingual_str{Untranslated(err_string.empty() ? "Transaction broadcast failed" : err_string)};
    }
    return std::nullopt;
}

DBErrors CWallet::LoadWallet()
{
    LOCK(cs_wallet);

    Assert(m_spk_managers.empty());
    Assert(m_wallet_flags == 0);
    DBErrors nLoadWalletRet = WalletBatch(GetDatabase()).LoadWallet(this);
    if (nLoadWalletRet == DBErrors::NEED_REWRITE)
    {
        if (GetDatabase().Rewrite("\x04pool"))
        {
            for (const auto& spk_man_pair : m_spk_managers) {
                spk_man_pair.second->RewriteDB();
            }
        }
    }

    if (m_spk_managers.empty()) {
        assert(m_external_spk_managers.empty());
        assert(m_internal_spk_managers.empty());
    }

    // M-5: purge legacy plaintext CT amount metadata even if the wallet starts
    // locked. Waiting for the first Unlock() would leave the leak on disk
    // indefinitely for a node that only loads the wallet read-only.
    if (IsCrypted()) {
        PurgeCTPlaintextMetadata();
    }

    return nLoadWalletRet;
}

util::Result<void> CWallet::RemoveTxs(std::vector<uint256>& txs_to_remove)
{
    AssertLockHeld(cs_wallet);
    WalletBatch batch(GetDatabase());
    if (!batch.TxnBegin()) return util::Error{_("Error starting db txn for wallet transactions removal")};

    // Check for transaction existence and remove entries from disk
    using TxIterator = std::unordered_map<uint256, CWalletTx, SaltedTxidHasher>::const_iterator;
    std::vector<TxIterator> erased_txs;
    bilingual_str str_err;
    for (const uint256& hash : txs_to_remove) {
        auto it_wtx = mapWallet.find(hash);
        if (it_wtx == mapWallet.end()) {
            str_err = strprintf(_("Transaction %s does not belong to this wallet"), hash.GetHex());
            break;
        }
        if (!batch.EraseTx(hash)) {
            str_err = strprintf(_("Failure removing transaction: %s"), hash.GetHex());
            break;
        }
        erased_txs.emplace_back(it_wtx);
    }

    // Roll back removals in case of an error
    if (!str_err.empty()) {
        batch.TxnAbort();
        return util::Error{str_err};
    }

    // Dump changes to disk
    if (!batch.TxnCommit()) return util::Error{_("Error committing db txn for wallet transactions removal")};

    // Update the in-memory state and notify upper layers about the removals
    for (const auto& it : erased_txs) {
        const uint256 hash{it->first};
        wtxOrdered.erase(it->second.m_it_wtxOrdered);
        for (const auto& txin : it->second.tx->vin)
            mapTxSpends.erase(txin.prevout);
        mapWallet.erase(it);
        NotifyTransactionChanged(hash, CT_DELETED);
    }

    MarkDirty();

    return {}; // all good
}

bool CWallet::SetAddressBookWithDB(WalletBatch& batch, const CTxDestination& address, const std::string& strName, const std::optional<AddressPurpose>& new_purpose)
{
    bool fUpdated = false;
    bool is_mine;
    std::optional<AddressPurpose> purpose;
    {
        LOCK(cs_wallet);
        std::map<CTxDestination, CAddressBookData>::iterator mi = m_address_book.find(address);
        fUpdated = mi != m_address_book.end() && !mi->second.IsChange();

        CAddressBookData& record = mi != m_address_book.end() ? mi->second : m_address_book[address];
        record.SetLabel(strName);
        is_mine = IsMine(address) != ISMINE_NO;
        if (new_purpose) { /* update purpose only if requested */
            record.purpose = new_purpose;
        }
        purpose = record.purpose;
    }

    const std::string& encoded_dest = EncodeDestination(address);
    if (new_purpose && !batch.WritePurpose(encoded_dest, PurposeToString(*new_purpose))) {
        WalletLogPrintf("Error: fail to write address book 'purpose' entry\n");
        return false;
    }
    if (!batch.WriteName(encoded_dest, strName)) {
        WalletLogPrintf("Error: fail to write address book 'name' entry\n");
        return false;
    }

    // In very old wallets, address purpose may not be recorded so we derive it from IsMine
    NotifyAddressBookChanged(address, strName, is_mine,
                             purpose.value_or(is_mine ? AddressPurpose::RECEIVE : AddressPurpose::SEND),
                             (fUpdated ? CT_UPDATED : CT_NEW));
    return true;
}

bool CWallet::SetAddressBook(const CTxDestination& address, const std::string& strName, const std::optional<AddressPurpose>& purpose)
{
    WalletBatch batch(GetDatabase());
    return SetAddressBookWithDB(batch, address, strName, purpose);
}

bool CWallet::DelAddressBook(const CTxDestination& address)
{
    return RunWithinTxn(GetDatabase(), /*process_desc=*/"address book entry removal", [&](WalletBatch& batch){
        return DelAddressBookWithDB(batch, address);
    });
}

bool CWallet::DelAddressBookWithDB(WalletBatch& batch, const CTxDestination& address)
{
    const std::string& dest = EncodeDestination(address);
    {
        LOCK(cs_wallet);
        // If we want to delete receiving addresses, we should avoid calling EraseAddressData because it will delete the previously_spent value. Could instead just erase the label so it becomes a change address, and keep the data.
        // NOTE: This isn't a problem for sending addresses because they don't have any data that needs to be kept.
        // When adding new address data, it should be considered here whether to retain or delete it.
        if (IsMine(address)) {
            WalletLogPrintf("%s called with IsMine address, NOT SUPPORTED. Please report this bug! %s\n", __func__, PACKAGE_BUGREPORT);
            return false;
        }
        // Delete data rows associated with this address
        if (!batch.EraseAddressData(address)) {
            WalletLogPrintf("Error: cannot erase address book entry data\n");
            return false;
        }

        // Delete purpose entry
        if (!batch.ErasePurpose(dest)) {
            WalletLogPrintf("Error: cannot erase address book entry purpose\n");
            return false;
        }

        // Delete name entry
        if (!batch.EraseName(dest)) {
            WalletLogPrintf("Error: cannot erase address book entry name\n");
            return false;
        }

        // finally, remove it from the map
        m_address_book.erase(address);
    }

    // All good, signal changes
    NotifyAddressBookChanged(address, "", /*is_mine=*/false, AddressPurpose::SEND, CT_DELETED);
    return true;
}

size_t CWallet::KeypoolCountExternalKeys() const
{
    AssertLockHeld(cs_wallet);

    auto legacy_spk_man = GetLegacyScriptPubKeyMan();
    if (legacy_spk_man) {
        return legacy_spk_man->KeypoolCountExternalKeys();
    }

    unsigned int count = 0;
    for (auto spk_man : m_external_spk_managers) {
        count += spk_man.second->GetKeyPoolSize();
    }

    return count;
}

unsigned int CWallet::GetKeyPoolSize() const
{
    AssertLockHeld(cs_wallet);

    unsigned int count = 0;
    for (auto spk_man : GetActiveScriptPubKeyMans()) {
        count += spk_man->GetKeyPoolSize();
    }
    return count;
}

bool CWallet::TopUpKeyPool(unsigned int kpSize)
{
    LOCK(cs_wallet);
    bool res = true;
    for (auto spk_man : GetActiveScriptPubKeyMans()) {
        res &= spk_man->TopUp(kpSize);
    }
    return res;
}

util::Result<CTxDestination> CWallet::GetNewDestination(const OutputType type, const std::string label)
{
    LOCK(cs_wallet);
    auto spk_man = GetScriptPubKeyMan(type, /*internal=*/false);
    if (!spk_man) {
        if (type == OutputType::CONFIDENTIAL) {
            return util::Error{_("Error: No confidential addresses available. "
                                 "This wallet has no confidential descriptor; "
                                 "use a bech32 (rcpu1) receive address.")};
        }
        return util::Error{strprintf(_("Error: No %s addresses available."), FormatOutputType(type))};
    }

    auto op_dest = spk_man->GetNewDestination(type);
    if (op_dest) {
        SetAddressBook(*op_dest, label, AddressPurpose::RECEIVE);
    }

    return op_dest;
}

util::Result<CTxDestination> CWallet::GetNewChangeDestination(const OutputType type)
{
    LOCK(cs_wallet);

    ReserveDestination reservedest(this, type);
    auto op_dest = reservedest.GetReservedDestination(true);
    if (op_dest) reservedest.KeepDestination();

    return op_dest;
}

std::optional<int64_t> CWallet::GetOldestKeyPoolTime() const
{
    LOCK(cs_wallet);
    if (m_spk_managers.empty()) {
        return std::nullopt;
    }

    std::optional<int64_t> oldest_key{std::numeric_limits<int64_t>::max()};
    for (const auto& spk_man_pair : m_spk_managers) {
        oldest_key = std::min(oldest_key, spk_man_pair.second->GetOldestKeyPoolTime());
    }
    return oldest_key;
}

void CWallet::MarkDestinationsDirty(const std::set<CTxDestination>& destinations) {
    for (auto& entry : mapWallet) {
        CWalletTx& wtx = entry.second;
        if (wtx.m_is_cache_empty) continue;
        for (unsigned int i = 0; i < wtx.tx->vout.size(); i++) {
            CTxDestination dst;
            if (ExtractDestination(wtx.tx->vout[i].scriptPubKey, dst) && destinations.count(dst)) {
                wtx.MarkDirty();
                break;
            }
        }
    }
}

void CWallet::ForEachAddrBookEntry(const ListAddrBookFunc& func) const
{
    AssertLockHeld(cs_wallet);
    for (const std::pair<const CTxDestination, CAddressBookData>& item : m_address_book) {
        const auto& entry = item.second;
        func(item.first, entry.GetLabel(), entry.IsChange(), entry.purpose);
    }
}

std::vector<CTxDestination> CWallet::ListAddrBookAddresses(const std::optional<AddrBookFilter>& _filter) const
{
    AssertLockHeld(cs_wallet);
    std::vector<CTxDestination> result;
    AddrBookFilter filter = _filter ? *_filter : AddrBookFilter();
    ForEachAddrBookEntry([&result, &filter](const CTxDestination& dest, const std::string& label, bool is_change, const std::optional<AddressPurpose>& purpose) {
        // Filter by change
        if (filter.ignore_change && is_change) return;
        // Filter by label
        if (filter.m_op_label && *filter.m_op_label != label) return;
        // All good
        result.emplace_back(dest);
    });
    return result;
}

std::set<std::string> CWallet::ListAddrBookLabels(const std::optional<AddressPurpose> purpose) const
{
    AssertLockHeld(cs_wallet);
    std::set<std::string> label_set;
    ForEachAddrBookEntry([&](const CTxDestination& _dest, const std::string& _label,
                             bool _is_change, const std::optional<AddressPurpose>& _purpose) {
        if (_is_change) return;
        if (!purpose || purpose == _purpose) {
            label_set.insert(_label);
        }
    });
    return label_set;
}

util::Result<CTxDestination> ReserveDestination::GetReservedDestination(bool internal)
{
    m_spk_man = pwallet->GetScriptPubKeyMan(type, internal);
    if (!m_spk_man) {
        return util::Error{strprintf(_("Error: No %s addresses available."), FormatOutputType(type))};
    }

    if (nIndex == -1) {
        CKeyPool keypool;
        int64_t index;
        auto op_address = m_spk_man->GetReservedDestination(type, internal, index, keypool);
        if (!op_address) return op_address;
        nIndex = index;
        address = *op_address;
        fInternal = keypool.fInternal;
    }
    return address;
}

void ReserveDestination::KeepDestination()
{
    if (nIndex != -1) {
        m_spk_man->KeepDestination(nIndex, type);
    }
    nIndex = -1;
    address = CNoDestination();
}

void ReserveDestination::ReturnDestination()
{
    if (nIndex != -1) {
        m_spk_man->ReturnDestination(nIndex, fInternal, address);
    }
    nIndex = -1;
    address = CNoDestination();
}

bool CWallet::DisplayAddress(const CTxDestination& dest)
{
    CScript scriptPubKey = GetScriptForDestination(dest);
    for (const auto& spk_man : GetScriptPubKeyMans(scriptPubKey)) {
        auto signer_spk_man = dynamic_cast<ExternalSignerScriptPubKeyMan *>(spk_man);
        if (signer_spk_man == nullptr) {
            continue;
        }
        ExternalSigner signer = ExternalSignerScriptPubKeyMan::GetExternalSigner();
        return signer_spk_man->DisplayAddress(scriptPubKey, signer);
    }
    return false;
}

bool CWallet::LockCoin(const COutPoint& output, WalletBatch* batch)
{
    AssertLockHeld(cs_wallet);
    setLockedCoins.insert(output);
    if (batch) {
        return batch->WriteLockedUTXO(output);
    }
    return true;
}

bool CWallet::UnlockCoin(const COutPoint& output, WalletBatch* batch)
{
    AssertLockHeld(cs_wallet);
    bool was_locked = setLockedCoins.erase(output);
    if (batch && was_locked) {
        return batch->EraseLockedUTXO(output);
    }
    return true;
}

bool CWallet::UnlockAllCoins()
{
    AssertLockHeld(cs_wallet);
    bool success = true;
    WalletBatch batch(GetDatabase());
    for (auto it = setLockedCoins.begin(); it != setLockedCoins.end(); ++it) {
        success &= batch.EraseLockedUTXO(*it);
    }
    setLockedCoins.clear();
    return success;
}

bool CWallet::IsLockedCoin(const COutPoint& output) const
{
    AssertLockHeld(cs_wallet);
    return setLockedCoins.count(output) > 0;
}

void CWallet::ListLockedCoins(std::vector<COutPoint>& vOutpts) const
{
    AssertLockHeld(cs_wallet);
    for (std::set<COutPoint>::iterator it = setLockedCoins.begin();
         it != setLockedCoins.end(); it++) {
        COutPoint outpt = (*it);
        vOutpts.push_back(outpt);
    }
}

/** @} */ // end of Actions

void CWallet::GetKeyBirthTimes(std::map<CKeyID, int64_t>& mapKeyBirth) const {
    AssertLockHeld(cs_wallet);
    mapKeyBirth.clear();

    // map in which we'll infer heights of other keys
    std::map<CKeyID, const TxStateConfirmed*> mapKeyFirstBlock;
    TxStateConfirmed max_confirm{uint256{}, /*height=*/-1, /*index=*/-1};
    max_confirm.confirmed_block_height = GetLastBlockHeight() > 144 ? GetLastBlockHeight() - 144 : 0; // the tip can be reorganized; use a 144-block safety margin
    CHECK_NONFATAL(chain().findAncestorByHeight(GetLastBlockHash(), max_confirm.confirmed_block_height, FoundBlock().hash(max_confirm.confirmed_block_hash)));

    {
        LegacyScriptPubKeyMan* spk_man = GetLegacyScriptPubKeyMan();
        assert(spk_man != nullptr);
        LOCK(spk_man->cs_KeyStore);

        // get birth times for keys with metadata
        for (const auto& entry : spk_man->mapKeyMetadata) {
            if (entry.second.nCreateTime) {
                mapKeyBirth[entry.first] = entry.second.nCreateTime;
            }
        }

        // Prepare to infer birth heights for keys without metadata
        for (const CKeyID &keyid : spk_man->GetKeys()) {
            if (mapKeyBirth.count(keyid) == 0)
                mapKeyFirstBlock[keyid] = &max_confirm;
        }

        // if there are no such keys, we're done
        if (mapKeyFirstBlock.empty())
            return;

        // find first block that affects those keys, if there are any left
        for (const auto& entry : mapWallet) {
            // iterate over all wallet transactions...
            const CWalletTx &wtx = entry.second;
            if (auto* conf = wtx.state<TxStateConfirmed>()) {
                // ... which are already in a block
                for (const CTxOut &txout : wtx.tx->vout) {
                    // iterate over all their outputs
                    for (const auto &keyid : GetAffectedKeys(txout.scriptPubKey, *spk_man)) {
                        // ... and all their affected keys
                        auto rit = mapKeyFirstBlock.find(keyid);
                        if (rit != mapKeyFirstBlock.end() && conf->confirmed_block_height < rit->second->confirmed_block_height) {
                            rit->second = conf;
                        }
                    }
                }
            }
        }
    }

    // Extract block timestamps for those keys
    for (const auto& entry : mapKeyFirstBlock) {
        int64_t block_time;
        CHECK_NONFATAL(chain().findBlock(entry.second->confirmed_block_hash, FoundBlock().time(block_time)));
        mapKeyBirth[entry.first] = block_time - TIMESTAMP_WINDOW; // block times can be 2h off
    }
}

/**
 * Compute smart timestamp for a transaction being added to the wallet.
 *
 * Logic:
 * - If sending a transaction, assign its timestamp to the current time.
 * - If receiving a transaction outside a block, assign its timestamp to the
 *   current time.
 * - If receiving a transaction during a rescanning process, assign all its
 *   (not already known) transactions' timestamps to the block time.
 * - If receiving a block with a future timestamp, assign all its (not already
 *   known) transactions' timestamps to the current time.
 * - If receiving a block with a past timestamp, before the most recent known
 *   transaction (that we care about), assign all its (not already known)
 *   transactions' timestamps to the same timestamp as that most-recent-known
 *   transaction.
 * - If receiving a block with a past timestamp, but after the most recent known
 *   transaction, assign all its (not already known) transactions' timestamps to
 *   the block time.
 *
 * For more information see CWalletTx::nTimeSmart,
 * https://bitcointalk.org/?topic=54527, or
 * https://github.com/bitcoin/bitcoin/pull/1393.
 */
unsigned int CWallet::ComputeTimeSmart(const CWalletTx& wtx, bool rescanning_old_block) const
{
    std::optional<uint256> block_hash;
    if (auto* conf = wtx.state<TxStateConfirmed>()) {
        block_hash = conf->confirmed_block_hash;
    } else if (auto* conf = wtx.state<TxStateConflicted>()) {
        block_hash = conf->conflicting_block_hash;
    }

    unsigned int nTimeSmart = wtx.nTimeReceived;
    if (block_hash) {
        int64_t blocktime;
        int64_t block_max_time;
        if (chain().findBlock(*block_hash, FoundBlock().time(blocktime).maxTime(block_max_time))) {
            if (rescanning_old_block) {
                nTimeSmart = block_max_time;
            } else {
                int64_t latestNow = wtx.nTimeReceived;
                int64_t latestEntry = 0;

                // Tolerate times up to the last timestamp in the wallet not more than 5 minutes into the future
                int64_t latestTolerated = latestNow + 300;
                const TxItems& txOrdered = wtxOrdered;
                for (auto it = txOrdered.rbegin(); it != txOrdered.rend(); ++it) {
                    CWalletTx* const pwtx = it->second;
                    if (pwtx == &wtx) {
                        continue;
                    }
                    int64_t nSmartTime;
                    nSmartTime = pwtx->nTimeSmart;
                    if (!nSmartTime) {
                        nSmartTime = pwtx->nTimeReceived;
                    }
                    if (nSmartTime <= latestTolerated) {
                        latestEntry = nSmartTime;
                        if (nSmartTime > latestNow) {
                            latestNow = nSmartTime;
                        }
                        break;
                    }
                }

                nTimeSmart = std::max(latestEntry, std::min(blocktime, latestNow));
            }
        } else {
            WalletLogPrintf("%s: found %s in block %s not in index\n", __func__, wtx.GetHash().ToString(), block_hash->ToString());
        }
    }
    return nTimeSmart;
}

bool CWallet::SetAddressPreviouslySpent(WalletBatch& batch, const CTxDestination& dest, bool used)
{
    if (std::get_if<CNoDestination>(&dest))
        return false;

    if (!used) {
        if (auto* data{common::FindKey(m_address_book, dest)}) data->previously_spent = false;
        return batch.WriteAddressPreviouslySpent(dest, false);
    }

    LoadAddressPreviouslySpent(dest);
    return batch.WriteAddressPreviouslySpent(dest, true);
}

void CWallet::LoadAddressPreviouslySpent(const CTxDestination& dest)
{
    m_address_book[dest].previously_spent = true;
}

void CWallet::LoadAddressReceiveRequest(const CTxDestination& dest, const std::string& id, const std::string& request)
{
    m_address_book[dest].receive_requests[id] = request;
}

bool CWallet::IsAddressPreviouslySpent(const CTxDestination& dest) const
{
    if (auto* data{common::FindKey(m_address_book, dest)}) return data->previously_spent;
    return false;
}

std::vector<std::string> CWallet::GetAddressReceiveRequests() const
{
    std::vector<std::string> values;
    for (const auto& [dest, entry] : m_address_book) {
        for (const auto& [id, request] : entry.receive_requests) {
            values.emplace_back(request);
        }
    }
    return values;
}

bool CWallet::SetAddressReceiveRequest(WalletBatch& batch, const CTxDestination& dest, const std::string& id, const std::string& value)
{
    if (!batch.WriteAddressReceiveRequest(dest, id, value)) return false;
    m_address_book[dest].receive_requests[id] = value;
    return true;
}

bool CWallet::EraseAddressReceiveRequest(WalletBatch& batch, const CTxDestination& dest, const std::string& id)
{
    if (!batch.EraseAddressReceiveRequest(dest, id)) return false;
    m_address_book[dest].receive_requests.erase(id);
    return true;
}

std::unique_ptr<WalletDatabase> MakeWalletDatabase(const std::string& name, const DatabaseOptions& options, DatabaseStatus& status, bilingual_str& error_string)
{
    // Do some checking on wallet path. It should be either a:
    //
    // 1. Path where a directory can be created.
    // 2. Path to an existing directory.
    // 3. Path to a symlink to a directory.
    // 4. For backwards compatibility, the name of a data file in -walletdir.
    const fs::path wallet_path = fsbridge::AbsPathJoin(GetWalletDir(), fs::PathFromString(name));
    fs::file_type path_type = fs::symlink_status(wallet_path).type();
    if (!(path_type == fs::file_type::not_found || path_type == fs::file_type::directory ||
          (path_type == fs::file_type::symlink && fs::is_directory(wallet_path)) ||
          (path_type == fs::file_type::regular && fs::PathFromString(name).filename() == fs::PathFromString(name)))) {
        error_string = Untranslated(strprintf(
              "Invalid -wallet path '%s'. -wallet path should point to a directory where wallet.dat and "
              "database/log.?????????? files can be stored, a location where such a directory could be created, "
              "or (for backwards compatibility) the name of an existing data file in -walletdir (%s)",
              name, fs::quoted(fs::PathToString(GetWalletDir()))));
        status = DatabaseStatus::FAILED_BAD_PATH;
        return nullptr;
    }
    return MakeDatabase(wallet_path, options, status, error_string);
}

std::shared_ptr<CWallet> CWallet::Create(WalletContext& context, const std::string& name, std::unique_ptr<WalletDatabase> database, uint64_t wallet_creation_flags, bilingual_str& error, std::vector<bilingual_str>& warnings)
{
    interfaces::Chain* chain = context.chain;
    ArgsManager& args = *Assert(context.args);
    const std::string& walletFile = database->Filename();

    const auto start{SteadyClock::now()};
    // TODO: Can't use std::make_shared because we need a custom deleter but
    // should be possible to use std::allocate_shared.
    std::shared_ptr<CWallet> walletInstance(new CWallet(chain, name, std::move(database)), ReleaseWallet);
    walletInstance->m_keypool_size = std::max(args.GetIntArg("-keypool", DEFAULT_KEYPOOL_SIZE), int64_t{1});
    walletInstance->m_notify_tx_changed_script = args.GetArg("-walletnotify", "");

    // Load wallet
    bool rescan_required = false;
    DBErrors nLoadWalletRet = walletInstance->LoadWallet();
    if (nLoadWalletRet != DBErrors::LOAD_OK) {
        if (nLoadWalletRet == DBErrors::CORRUPT) {
            error = strprintf(_("Error loading %s: Wallet corrupted"), walletFile);
            return nullptr;
        }
        else if (nLoadWalletRet == DBErrors::NONCRITICAL_ERROR)
        {
            warnings.push_back(strprintf(_("Error reading %s! All keys read correctly, but transaction data"
                                           " or address metadata may be missing or incorrect."),
                walletFile));
        }
        else if (nLoadWalletRet == DBErrors::TOO_NEW) {
            error = strprintf(_("Error loading %s: Wallet requires newer version of %s"), walletFile, PACKAGE_NAME);
            return nullptr;
        }
        else if (nLoadWalletRet == DBErrors::EXTERNAL_SIGNER_SUPPORT_REQUIRED) {
            error = strprintf(_("Error loading %s: External signer wallet being loaded without external signer support compiled"), walletFile);
            return nullptr;
        }
        else if (nLoadWalletRet == DBErrors::NEED_REWRITE)
        {
            error = strprintf(_("Wallet needed to be rewritten: restart %s to complete"), PACKAGE_NAME);
            return nullptr;
        } else if (nLoadWalletRet == DBErrors::NEED_RESCAN) {
            warnings.push_back(strprintf(_("Error reading %s! Transaction data may be missing or incorrect."
                                           " Rescanning wallet."), walletFile));
            rescan_required = true;
        } else if (nLoadWalletRet == DBErrors::UNKNOWN_DESCRIPTOR) {
            error = strprintf(_("Unrecognized descriptor found. Loading wallet %s\n\n"
                                "The wallet might had been created on a newer version.\n"
                                "Please try running the latest software version.\n"), walletFile);
            return nullptr;
        } else if (nLoadWalletRet == DBErrors::UNEXPECTED_LEGACY_ENTRY) {
            error = strprintf(_("Unexpected legacy entry in descriptor wallet found. Loading wallet %s\n\n"
                                "The wallet might have been tampered with or created with malicious intent.\n"), walletFile);
            return nullptr;
        } else {
            error = strprintf(_("Error loading %s"), walletFile);
            return nullptr;
        }
    }

    // This wallet is in its first run if there are no ScriptPubKeyMans and it isn't blank or no privkeys
    const bool fFirstRun = walletInstance->m_spk_managers.empty() &&
                     !walletInstance->IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS) &&
                     !walletInstance->IsWalletFlagSet(WALLET_FLAG_BLANK_WALLET);
    if (fFirstRun)
    {
        // ensure this wallet.dat can only be opened by clients supporting HD with chain split and expects no default key
        walletInstance->SetMinVersion(FEATURE_LATEST);

        walletInstance->InitWalletFlags(wallet_creation_flags);

        // Only create LegacyScriptPubKeyMan when not descriptor wallet
        if (!walletInstance->IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS)) {
            walletInstance->SetupLegacyScriptPubKeyMan();
        }

        if ((wallet_creation_flags & WALLET_FLAG_EXTERNAL_SIGNER) || !(wallet_creation_flags & (WALLET_FLAG_DISABLE_PRIVATE_KEYS | WALLET_FLAG_BLANK_WALLET))) {
            LOCK(walletInstance->cs_wallet);
            if (walletInstance->IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS)) {
                walletInstance->SetupDescriptorScriptPubKeyMans();
                // SetupDescriptorScriptPubKeyMans already calls SetupGeneration for us so we don't need to call SetupGeneration separately
            } else {
                // Legacy wallets need SetupGeneration here.
                for (auto spk_man : walletInstance->GetActiveScriptPubKeyMans()) {
                    if (!spk_man->SetupGeneration()) {
                        error = _("Unable to generate initial keys");
                        return nullptr;
                    }
                }
            }
        }

        if (chain) {
            walletInstance->chainStateFlushed(ChainstateRole::NORMAL, chain->getTipLocator());
        }
    } else if (wallet_creation_flags & WALLET_FLAG_DISABLE_PRIVATE_KEYS) {
        // Make it impossible to disable private keys after creation
        error = strprintf(_("Error loading %s: Private keys can only be disabled during creation"), walletFile);
        return nullptr;
    } else if (walletInstance->IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS)) {
        for (auto spk_man : walletInstance->GetActiveScriptPubKeyMans()) {
            if (spk_man->HavePrivateKeys()) {
                warnings.push_back(strprintf(_("Warning: Private keys detected in wallet {%s} with disabled private keys"), walletFile));
                break;
            }
        }
    }

    // RCPU CT: backfill confidential (rcpux1) SPK managers for descriptor wallets
    // created before confidential address support. No-op if they already exist,
    // if not a descriptor wallet, or if private keys are disabled/missing.
    if (!fFirstRun && walletInstance->IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS)) {
        LOCK(walletInstance->cs_wallet);
        try {
            walletInstance->EnsureConfidentialScriptPubKeyMans();
        } catch (const std::exception& e) {
            warnings.push_back(strprintf(_("Warning: Failed to add confidential SPK managers: %s"), e.what()));
        }
    }

    if (!args.GetArg("-addresstype", "").empty()) {
        std::optional<OutputType> parsed = ParseOutputType(args.GetArg("-addresstype", ""));
        if (!parsed) {
            error = strprintf(_("Unknown address type '%s'"), args.GetArg("-addresstype", ""));
            return nullptr;
        }
        walletInstance->m_default_address_type = parsed.value();
    }

    if (!args.GetArg("-changetype", "").empty()) {
        std::optional<OutputType> parsed = ParseOutputType(args.GetArg("-changetype", ""));
        if (!parsed) {
            error = strprintf(_("Unknown change type '%s'"), args.GetArg("-changetype", ""));
            return nullptr;
        }
        walletInstance->m_default_change_type = parsed.value();
    }

    if (args.IsArgSet("-mintxfee")) {
        std::optional<CAmount> min_tx_fee = ParseMoney(args.GetArg("-mintxfee", ""));
        if (!min_tx_fee) {
            error = AmountErrMsg("mintxfee", args.GetArg("-mintxfee", ""));
            return nullptr;
        } else if (min_tx_fee.value() > HIGH_TX_FEE_PER_KB) {
            warnings.push_back(AmountHighWarn("-mintxfee") + Untranslated(" ") +
                               _("This is the minimum transaction fee you pay on every transaction."));
        }

        walletInstance->m_min_fee = CFeeRate{min_tx_fee.value()};
    }

    if (args.IsArgSet("-maxapsfee")) {
        const std::string max_aps_fee{args.GetArg("-maxapsfee", "")};
        if (max_aps_fee == "-1") {
            walletInstance->m_max_aps_fee = -1;
        } else if (std::optional<CAmount> max_fee = ParseMoney(max_aps_fee)) {
            if (max_fee.value() > HIGH_APS_FEE) {
                warnings.push_back(AmountHighWarn("-maxapsfee") + Untranslated(" ") +
                                  _("This is the maximum transaction fee you pay (in addition to the normal fee) to prioritize partial spend avoidance over regular coin selection."));
            }
            walletInstance->m_max_aps_fee = max_fee.value();
        } else {
            error = AmountErrMsg("maxapsfee", max_aps_fee);
            return nullptr;
        }
    }

    if (args.IsArgSet("-fallbackfee")) {
        std::optional<CAmount> fallback_fee = ParseMoney(args.GetArg("-fallbackfee", ""));
        if (!fallback_fee) {
            error = strprintf(_("Invalid amount for %s=<amount>: '%s'"), "-fallbackfee", args.GetArg("-fallbackfee", ""));
            return nullptr;
        } else if (fallback_fee.value() > HIGH_TX_FEE_PER_KB) {
            warnings.push_back(AmountHighWarn("-fallbackfee") + Untranslated(" ") +
                               _("This is the transaction fee you may pay when fee estimates are not available."));
        }
        walletInstance->m_fallback_fee = CFeeRate{fallback_fee.value()};
    }

    // Disable fallback fee in case value was set to 0, enable if non-null value
    walletInstance->m_allow_fallback_fee = walletInstance->m_fallback_fee.GetFeePerK() != 0;

    if (args.IsArgSet("-discardfee")) {
        std::optional<CAmount> discard_fee = ParseMoney(args.GetArg("-discardfee", ""));
        if (!discard_fee) {
            error = strprintf(_("Invalid amount for %s=<amount>: '%s'"), "-discardfee", args.GetArg("-discardfee", ""));
            return nullptr;
        } else if (discard_fee.value() > HIGH_TX_FEE_PER_KB) {
            warnings.push_back(AmountHighWarn("-discardfee") + Untranslated(" ") +
                               _("This is the transaction fee you may discard if change is smaller than dust at this level"));
        }
        walletInstance->m_discard_rate = CFeeRate{discard_fee.value()};
    }

    if (args.IsArgSet("-paytxfee")) {
        std::optional<CAmount> pay_tx_fee = ParseMoney(args.GetArg("-paytxfee", ""));
        if (!pay_tx_fee) {
            error = AmountErrMsg("paytxfee", args.GetArg("-paytxfee", ""));
            return nullptr;
        } else if (pay_tx_fee.value() > HIGH_TX_FEE_PER_KB) {
            warnings.push_back(AmountHighWarn("-paytxfee") + Untranslated(" ") +
                               _("This is the transaction fee you will pay if you send a transaction."));
        }

        walletInstance->m_pay_tx_fee = CFeeRate{pay_tx_fee.value(), 1000};

        if (chain && walletInstance->m_pay_tx_fee < chain->relayMinFee()) {
            error = strprintf(_("Invalid amount for %s=<amount>: '%s' (must be at least %s)"),
                "-paytxfee", args.GetArg("-paytxfee", ""), chain->relayMinFee().ToString());
            return nullptr;
        }
    }

    if (args.IsArgSet("-maxtxfee")) {
        std::optional<CAmount> max_fee = ParseMoney(args.GetArg("-maxtxfee", ""));
        if (!max_fee) {
            error = AmountErrMsg("maxtxfee", args.GetArg("-maxtxfee", ""));
            return nullptr;
        } else if (max_fee.value() > HIGH_MAX_TX_FEE) {
            warnings.push_back(strprintf(_("%s is set very high! Fees this large could be paid on a single transaction."), "-maxtxfee"));
        }

        if (chain && CFeeRate{max_fee.value(), 1000} < chain->relayMinFee()) {
            error = strprintf(_("Invalid amount for %s=<amount>: '%s' (must be at least the minrelay fee of %s to prevent stuck transactions)"),
                "-maxtxfee", args.GetArg("-maxtxfee", ""), chain->relayMinFee().ToString());
            return nullptr;
        }

        walletInstance->m_default_max_tx_fee = max_fee.value();
    }

    // !RCPU
    if (args.IsArgSet("-ctmaxfeerate")) {
        std::optional<CAmount> ct_max_feerate = ParseMoney(args.GetArg("-ctmaxfeerate", ""));
        if (!ct_max_feerate || ct_max_feerate.value() <= 0) {
            error = AmountErrMsg("ctmaxfeerate", args.GetArg("-ctmaxfeerate", ""));
            return nullptr;
        }
        walletInstance->m_max_ct_fee_rate = CFeeRate{ct_max_feerate.value()};
    }
    // !RCPU END

    if (args.IsArgSet("-consolidatefeerate")) {
        if (std::optional<CAmount> consolidate_feerate = ParseMoney(args.GetArg("-consolidatefeerate", ""))) {
            walletInstance->m_consolidate_feerate = CFeeRate(*consolidate_feerate);
        } else {
            error = AmountErrMsg("consolidatefeerate", args.GetArg("-consolidatefeerate", ""));
            return nullptr;
        }
    }

    if (chain && chain->relayMinFee().GetFeePerK() > HIGH_TX_FEE_PER_KB) {
        warnings.push_back(AmountHighWarn("-minrelaytxfee") + Untranslated(" ") +
                           _("The wallet will avoid paying less than the minimum relay fee."));
    }

    walletInstance->m_confirm_target = args.GetIntArg("-txconfirmtarget", DEFAULT_TX_CONFIRM_TARGET);
    walletInstance->m_spend_zero_conf_change = args.GetBoolArg("-spendzeroconfchange", DEFAULT_SPEND_ZEROCONF_CHANGE);
    walletInstance->m_signal_rbf = args.GetBoolArg("-walletrbf", DEFAULT_WALLET_RBF);

    walletInstance->WalletLogPrintf("Wallet completed loading in %15dms\n", Ticks<std::chrono::milliseconds>(SteadyClock::now() - start));

    // Try to top up keypool. No-op if the wallet is locked.
    walletInstance->TopUpKeyPool();

    // Cache the first key time
    std::optional<int64_t> time_first_key;
    for (auto spk_man : walletInstance->GetAllScriptPubKeyMans()) {
        int64_t time = spk_man->GetTimeFirstKey();
        if (!time_first_key || time < *time_first_key) time_first_key = time;
    }
    if (time_first_key) walletInstance->MaybeUpdateBirthTime(*time_first_key);

    // RCPU: establish a PQ recovery seed for new wallets, PQ-using wallets, and
    // wallets that already have a seed. Existing non-PQ wallets are not given a
    // seed or expanded keys. When a seed-bearing PQ wallet has missing keys,
    // derive them before chain attachment; the rescan is scheduled after
    // AttachChain so pruned/assumeutxo data never makes wallet loading fail.
    const bool pq_seed_eligible =
        !walletInstance->IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS) &&
        !walletInstance->IsWalletFlagSet(WALLET_FLAG_BLANK_WALLET) &&
        !walletInstance->IsWalletFlagSet(WALLET_FLAG_EXTERNAL_SIGNER);
    if (pq_seed_eligible &&
        !(walletInstance->IsCrypted() && walletInstance->IsLocked())) {
        LOCK(walletInstance->cs_wallet);
        const bool had_pq_seed = walletInstance->HasPQSeed();
        const bool has_pq_keys = walletInstance->HasPQKey() || !walletInstance->GetPQAddressIndexes().empty();
        if (fFirstRun || had_pq_seed || has_pq_keys) {
            if (!walletInstance->EnsurePQSeed()) {
                warnings.push_back(_("Warning: Unable to create or read the PQ recovery seed"));
            } else if (!fFirstRun && had_pq_seed) {
                const bool pq_key_usage =
                    !walletInstance->GetPQUsedIndexes().empty() ||
                    walletInstance->GetPQNextExternalIndex() > 1 ||
                    walletInstance->GetPQNextInternalIndex() > 1000;
                bool derived_any = false;
                if (has_pq_keys && pq_key_usage) {
                    if (!walletInstance->ExpandPQSeedKeys(derived_any)) {
                        warnings.push_back(_("Warning: Unable to expand all PQ addresses from the recovery seed"));
                    }
                } else {
                    if (!walletInstance->ExpandPQSeedWindow(derived_any)) {
                        warnings.push_back(_("Warning: Unable to expand the PQ recovery window from the seed"));
                    }
                }
            }
        }
    }

    if (chain && !AttachChain(walletInstance, *chain, rescan_required, error, warnings)) {
        walletInstance->m_chain_notifications_handler.reset(); // Reset this pointer so that the wallet will actually be unloaded
        return nullptr;
    }

    {
        LOCK(walletInstance->cs_wallet);
        walletInstance->SetBroadcastTransactions(args.GetBoolArg("-walletbroadcast", DEFAULT_WALLETBROADCAST));
        walletInstance->WalletLogPrintf("setKeyPool.size() = %u\n",      walletInstance->GetKeyPoolSize());
        walletInstance->WalletLogPrintf("mapWallet.size() = %u\n",       walletInstance->mapWallet.size());
        walletInstance->WalletLogPrintf("m_address_book.size() = %u\n",  walletInstance->m_address_book.size());
    }

    // RCPU CT: trigger full rescan if confidential SPK managers were just added
    if (walletInstance->m_needs_confidential_rescan) {
        LOCK(walletInstance->cs_wallet);
        WalletRescanReserver reserver(*walletInstance);
        if (reserver.reserve()) {
            walletInstance->WalletLogPrintf("RCPU CT: full rescan triggered for historical confidential outputs\n");
            walletInstance->RescanFromTime(0, reserver, /*update=*/true);
            walletInstance->m_needs_confidential_rescan = false;
        }
    }

    // RCPU PQ: run the pending seed-expansion rescan only after the chain is
    // attached. A pruned/assumeutxo data gap leaves the wallet loaded and the
    // pending flag persisted for a later retry instead of failing wallet load.
    if (walletInstance->HaveChain() && !walletInstance->RescanPQSeedKeysIfNeeded()) {
        warnings.push_back(_("Warning: PQ recovery rescan did not complete; it will be retried later"));
    }

    return walletInstance;
}

bool CWallet::AttachChain(const std::shared_ptr<CWallet>& walletInstance, interfaces::Chain& chain, const bool rescan_required, bilingual_str& error, std::vector<bilingual_str>& warnings)
{
    LOCK(walletInstance->cs_wallet);
    // allow setting the chain if it hasn't been set already but prevent changing it
    assert(!walletInstance->m_chain || walletInstance->m_chain == &chain);
    walletInstance->m_chain = &chain;

    // Unless allowed, ensure wallet files are not reused across chains:
    if (!gArgs.GetBoolArg("-walletcrosschain", DEFAULT_WALLETCROSSCHAIN)) {
        WalletBatch batch(walletInstance->GetDatabase());
        CBlockLocator locator;
        if (batch.ReadBestBlock(locator) && locator.vHave.size() > 0 && chain.getHeight()) {
            // Wallet is assumed to be from another chain, if genesis block in the active
            // chain differs from the genesis block known to the wallet.
            if (chain.getBlockHash(0) != locator.vHave.back()) {
                error = Untranslated("Wallet files should not be reused across chains. Restart bitcoind with -walletcrosschain to override.");
                return false;
            }
        }
    }

    // Register wallet with validationinterface. It's done before rescan to avoid
    // missing block connections between end of rescan and validation subscribing.
    // Because of wallet lock being hold, block connection notifications are going to
    // be pending on the validation-side until lock release. It's likely to have
    // block processing duplicata (if rescan block range overlaps with notification one)
    // but we guarantee at least than wallet state is correct after notifications delivery.
    // However, chainStateFlushed notifications are ignored until the rescan is finished
    // so that in case of a shutdown event, the rescan will be repeated at the next start.
    // This is temporary until rescan and notifications delivery are unified under same
    // interface.
    walletInstance->m_attaching_chain = true; //ignores chainStateFlushed notifications
    walletInstance->m_chain_notifications_handler = walletInstance->chain().handleNotifications(walletInstance);

    // If rescan_required = true, rescan_height remains equal to 0
    int rescan_height = 0;
    if (!rescan_required)
    {
        WalletBatch batch(walletInstance->GetDatabase());
        CBlockLocator locator;
        if (batch.ReadBestBlock(locator)) {
            if (const std::optional<int> fork_height = chain.findLocatorFork(locator)) {
                rescan_height = *fork_height;
            }
        }
    }

    const std::optional<int> tip_height = chain.getHeight();
    if (tip_height) {
        walletInstance->m_last_block_processed = chain.getBlockHash(*tip_height);
        walletInstance->m_last_block_processed_height = *tip_height;
    } else {
        walletInstance->m_last_block_processed.SetNull();
        walletInstance->m_last_block_processed_height = -1;
    }

    if (tip_height && *tip_height != rescan_height)
    {
        // No need to read and scan block if block was created before
        // our wallet birthday (as adjusted for block time variability)
        std::optional<int64_t> time_first_key = walletInstance->m_birth_time.load();
        if (time_first_key) {
            FoundBlock found = FoundBlock().height(rescan_height);
            chain.findFirstBlockWithTimeAndHeight(*time_first_key - TIMESTAMP_WINDOW, rescan_height, found);
            if (!found.found) {
                // We were unable to find a block that had a time more recent than our earliest timestamp
                // or a height higher than the wallet was synced to, indicating that the wallet is newer than the
                // current chain tip. Skip rescanning in this case.
                rescan_height = *tip_height;
            }
        }

        // Technically we could execute the code below in any case, but performing the
        // `while` loop below can make startup very slow, so only check blocks on disk
        // if necessary.
        if (chain.havePruned() || chain.hasAssumedValidChain()) {
            int block_height = *tip_height;
            while (block_height > 0 && chain.haveBlockOnDisk(block_height - 1) && rescan_height != block_height) {
                --block_height;
            }

            if (rescan_height != block_height) {
                // We can't rescan beyond blocks we don't have data for, stop and throw an error.
                // This might happen if a user uses an old wallet within a pruned node
                // or if they ran -disablewallet for a longer time, then decided to re-enable
                // Exit early and print an error.
                // It also may happen if an assumed-valid chain is in use and therefore not
                // all block data is available.
                // If a block is pruned after this check, we will load the wallet,
                // but fail the rescan with a generic error.

                error = chain.havePruned() ?
                     _("Prune: last wallet synchronisation goes beyond pruned data. You need to -reindex (download the whole blockchain again in case of pruned node)") :
                     strprintf(_(
                        "Error loading wallet. Wallet requires blocks to be downloaded, "
                        "and software does not currently support loading wallets while "
                        "blocks are being downloaded out of order when using assumeutxo "
                        "snapshots. Wallet should be able to load successfully after "
                        "node sync reaches height %s"), block_height);
                return false;
            }
        }

        chain.initMessage(_("Rescanning…").translated);
        walletInstance->WalletLogPrintf("Rescanning last %i blocks (from block %i)...\n", *tip_height - rescan_height, rescan_height);

        {
            WalletRescanReserver reserver(*walletInstance);
            if (!reserver.reserve() || (ScanResult::SUCCESS != walletInstance->ScanForWalletTransactions(chain.getBlockHash(rescan_height), rescan_height, /*max_height=*/{}, reserver, /*fUpdate=*/true, /*save_progress=*/true).status)) {
                error = _("Failed to rescan the wallet during initialization");
                return false;
            }
        }
        walletInstance->m_attaching_chain = false;
        walletInstance->chainStateFlushed(ChainstateRole::NORMAL, chain.getTipLocator());
        walletInstance->GetDatabase().IncrementUpdateCounter();
    }
    walletInstance->m_attaching_chain = false;

    return true;
}

const CAddressBookData* CWallet::FindAddressBookEntry(const CTxDestination& dest, bool allow_change) const
{
    const auto& address_book_it = m_address_book.find(dest);
    if (address_book_it == m_address_book.end()) return nullptr;
    if ((!allow_change) && address_book_it->second.IsChange()) {
        return nullptr;
    }
    return &address_book_it->second;
}

bool CWallet::UpgradeWallet(int version, bilingual_str& error)
{
    int prev_version = GetVersion();
    if (version == 0) {
        WalletLogPrintf("Performing wallet upgrade to %i\n", FEATURE_LATEST);
        version = FEATURE_LATEST;
    } else {
        WalletLogPrintf("Allowing wallet upgrade up to %i\n", version);
    }
    if (version < prev_version) {
        error = strprintf(_("Cannot downgrade wallet from version %i to version %i. Wallet version unchanged."), prev_version, version);
        return false;
    }

    LOCK(cs_wallet);

    // Do not upgrade versions to any version between HD_SPLIT and FEATURE_PRE_SPLIT_KEYPOOL unless already supporting HD_SPLIT
    if (!CanSupportFeature(FEATURE_HD_SPLIT) && version >= FEATURE_HD_SPLIT && version < FEATURE_PRE_SPLIT_KEYPOOL) {
        error = strprintf(_("Cannot upgrade a non HD split wallet from version %i to version %i without upgrading to support pre-split keypool. Please use version %i or no version specified."), prev_version, version, FEATURE_PRE_SPLIT_KEYPOOL);
        return false;
    }

    // Permanently upgrade to the version
    SetMinVersion(GetClosestWalletFeature(version));

    for (auto spk_man : GetActiveScriptPubKeyMans()) {
        if (!spk_man->Upgrade(prev_version, version, error)) {
            return false;
        }
    }
    return true;
}

void CWallet::postInitProcess()
{
    // Add wallet transactions that aren't already in a block to mempool
    // Do this here as mempool requires genesis block to be loaded
    ResubmitWalletTransactions(/*relay=*/false, /*force=*/true);

    // Update wallet transactions with current mempool transactions.
    WITH_LOCK(cs_wallet, chain().requestMempoolTransactions(*this));
}

bool CWallet::BackupWallet(const std::string& strDest) const
{
    return GetDatabase().Backup(strDest);
}

CKeyPool::CKeyPool()
{
    nTime = GetTime();
    fInternal = false;
    m_pre_split = false;
}

CKeyPool::CKeyPool(const CPubKey& vchPubKeyIn, bool internalIn)
{
    nTime = GetTime();
    vchPubKey = vchPubKeyIn;
    fInternal = internalIn;
    m_pre_split = false;
}

int CWallet::GetTxDepthInMainChain(const CWalletTx& wtx) const
{
    AssertLockHeld(cs_wallet);
    if (auto* conf = wtx.state<TxStateConfirmed>()) {
        assert(conf->confirmed_block_height >= 0);
        return GetLastBlockHeight() - conf->confirmed_block_height + 1;
    } else if (auto* conf = wtx.state<TxStateConflicted>()) {
        assert(conf->conflicting_block_height >= 0);
        return -1 * (GetLastBlockHeight() - conf->conflicting_block_height + 1);
    } else {
        return 0;
    }
}

int CWallet::GetTxBlocksToMaturity(const CWalletTx& wtx) const
{
    AssertLockHeld(cs_wallet);

    if (!wtx.IsCoinBase()) {
        return 0;
    }
    int chain_depth = GetTxDepthInMainChain(wtx);
    assert(chain_depth >= 0); // coinbase tx should not be conflicted
    return std::max(0, (COINBASE_MATURITY+1) - chain_depth);
}

bool CWallet::IsTxImmatureCoinBase(const CWalletTx& wtx) const
{
    AssertLockHeld(cs_wallet);

    // note GetBlocksToMaturity is 0 for non-coinbase tx
    return GetTxBlocksToMaturity(wtx) > 0;
}

bool CWallet::IsCrypted() const
{
    return HasEncryptionKeys();
}

bool CWallet::IsLocked() const
{
    if (!IsCrypted()) {
        return false;
    }
    LOCK(cs_wallet);
    return vMasterKey.empty();
}

bool CWallet::Lock()
{
    if (!IsCrypted())
        return false;

    {
        LOCK2(m_relock_mutex, cs_wallet);
        if (!vMasterKey.empty()) {
            // RCPU P2-4: capture unblinded confidential amounts before the
            // master key goes away, so the locked wallet still reports them.
            CacheCTUnblindedAmounts();
            if (!m_pq_seckey.empty()) {
                memory_cleanse(m_pq_seckey.data(), m_pq_seckey.size());
                m_pq_seckey.clear();
            }
            if (!m_pqct_note_seckey.empty()) {
                memory_cleanse(m_pqct_note_seckey.data(), m_pqct_note_seckey.size());
                m_pqct_note_seckey.clear();
            }
            if (!m_pq_seed.empty()) {
                memory_cleanse(m_pq_seed.data(), m_pq_seed.size());
                m_pq_seed.clear();
            }
            for (auto& entry : m_pq_extra_seckeys) {
                auto& secret = entry.second;
                if (!secret.empty()) {
                    memory_cleanse(secret.data(), secret.size());
                    secret.clear();
                }
            }
            m_pq_extra_seckeys.clear();
            for (auto& entry : m_pq_extra_note_seckeys) {
                auto& secret = entry.second;
                if (!secret.empty()) {
                    memory_cleanse(secret.data(), secret.size());
                    secret.clear();
                }
            }
            m_pq_extra_note_seckeys.clear();
            memory_cleanse(vMasterKey.data(), vMasterKey.size() * sizeof(decltype(vMasterKey)::value_type));
            vMasterKey.clear();
        }
    }

    NotifyStatusChanged(this);
    return true;
}

void CWallet::CacheCTUnblindedAmounts()
{
    LOCK(cs_wallet);
    // M-5: wallet encryption protects keys, not mapValue. Persisting CT
    // amounts in an encrypted wallet would leak every confidential amount to
    // anyone who obtains wallet.dat. Legacy entries are removed here; while
    // unlocked, UnblindConfidentialOutput() recomputes values on demand.
    if (IsCrypted()) {
        PurgeCTPlaintextMetadata();
        // M-5: no plaintext cache exists, so the in-memory amount caches must
        // be invalidated on every lock/unlock. Otherwise a locked wallet can
        // keep a stale 0 (or a value from the previous unlocked session) after
        // unlock, because CWalletTx::m_amounts would not be recomputed.
        for (auto& item : mapWallet) {
            item.second.MarkDirty();
        }
        return;
    }
    WalletBatch batch(GetDatabase());
    for (auto& [txid, wtx] : mapWallet) {
        bool changed = false;
        for (unsigned int i = 0; i < wtx.tx->vout.size(); ++i) {
            const CTxOut& txout = wtx.tx->vout[i];
            if (txout.nValue.IsExplicit()) continue;

            const std::string key = strprintf("ct_unblind_%u", i);
            if (wtx.mapValue.count(key)) continue;

            CAmount value{0};
            uint256 blind;
            if (!UnblindConfidentialOutput(*this, txout, value, blind)) continue;
            if (!MoneyRange(value)) continue;

            // Persist the plaintext amount so a later lock/restart can still
            // value this output. This is only allowed for unencrypted wallets;
            // encrypted wallets already returned above.
            wtx.mapValue[key] = std::to_string(value);
            changed = true;
        }
        if (changed) {
            wtx.MarkDirty();
            if (!batch.WriteTx(wtx)) {
                WalletLogPrintf("%s: Failed to persist ct_unblind_ cache for %s\n", __func__, txid.ToString());
            }
        }
    }
}

void CWallet::PurgeCTPlaintextMetadata()
{
    LOCK(cs_wallet);
    WalletBatch batch(GetDatabase());
    for (auto& item : mapWallet) {
        CWalletTx& wtx = item.second;
        bool changed = false;
        for (auto it = wtx.mapValue.begin(); it != wtx.mapValue.end();) {
            const bool sensitive = it->first.rfind("ct_unblind_", 0) == 0 ||
                                   it->first.rfind("vout_amount_", 0) == 0;
            if (sensitive) {
                it = wtx.mapValue.erase(it);
                changed = true;
            } else {
                ++it;
            }
        }
        if (changed) {
            wtx.MarkDirty();
            if (!batch.WriteTx(wtx)) {
                WalletLogPrintf("%s: Failed to purge plaintext CT metadata for %s\n",
                                __func__, item.first.ToString());
            }
        }
    }
}

bool CWallet::Unlock(const CKeyingMaterial& vMasterKeyIn, bool expand_pq_keys)
{
    {
        LOCK(cs_wallet);
        for (const auto& spk_man_pair : m_spk_managers) {
            if (!spk_man_pair.second->CheckDecryptionKey(vMasterKeyIn)) {
                return false;
            }
        }
        if (!DecryptPQKey(vMasterKeyIn)) {
            return false;
        }
        vMasterKey = vMasterKeyIn;
        const bool pq_seed_eligible =
            !IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS) &&
            !IsWalletFlagSet(WALLET_FLAG_BLANK_WALLET) &&
            !IsWalletFlagSet(WALLET_FLAG_EXTERNAL_SIGNER);
        if (pq_seed_eligible && expand_pq_keys) {
            const bool had_pq_seed = HasPQSeed();
            const bool has_pq_keys = HasPQKey() || !GetPQAddressIndexes().empty();
            if (had_pq_seed || has_pq_keys) {
                if (!EnsurePQSeed()) {
                    WalletLogPrintf("Warning: Unable to create or read the PQ recovery seed after unlock\n");
                } else if (had_pq_seed) {
                    const bool pq_key_usage =
                        !GetPQUsedIndexes().empty() ||
                        GetPQNextExternalIndex() > 1 ||
                        GetPQNextInternalIndex() > 1000;
                    bool derived_any = false;
                    if (has_pq_keys && pq_key_usage) {
                        if (!ExpandPQSeedKeys(derived_any)) {
                            WalletLogPrintf("Warning: Unable to expand all PQ addresses from the recovery seed\n");
                        }
                    } else {
                        if (!ExpandPQSeedWindow(derived_any)) {
                            WalletLogPrintf("Warning: Unable to expand the PQ recovery window from the seed\n");
                        } else if (derived_any) {
                            SetPQRescanRequired(true);
                        }
                    }
                }
            }
        }
    }
    NotifyStatusChanged(this);

    // RCPU CT: encrypted wallets are locked during load, so backfilling the
    // confidential (rcpux1) SPK managers could not happen in Create(); do it
    // now that the master key is available. No-op when already present.
    if (IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS)) {
        LOCK(cs_wallet);
        try {
            EnsureConfidentialScriptPubKeyMans();
        } catch (const std::exception& e) {
        WalletLogPrintf("Failed to add confidential SPK managers after unlock: %s\n", e.what());
        }
    }

    // RCPU CT: schedule delayed rescan for historical confidential outputs
    if (m_needs_confidential_rescan) {
        m_needs_confidential_rescan = false;
        WalletLogPrintf("RCPU CT: scheduling delayed full rescan after unlock\n");
        WalletRescanReserver reserver(*this);
        if (reserver.reserve()) {
            RescanFromTime(0, reserver, /*update=*/true);
        } else {
            m_needs_confidential_rescan = true; // retry next unlock
        }
    }

    // RCPU P2-4: persist the plaintext values of confidential outputs while
    // the keys are available. A later wallet lock or restart can then value
    // them from the mapValue cache instead of reporting a false zero balance.
    CacheCTUnblindedAmounts();

    return true;
}

std::set<ScriptPubKeyMan*> CWallet::GetActiveScriptPubKeyMans() const
{
    std::set<ScriptPubKeyMan*> spk_mans;
    for (bool internal : {false, true}) {
        for (OutputType t : OUTPUT_TYPES) {
            auto spk_man = GetScriptPubKeyMan(t, internal);
            if (spk_man) {
                spk_mans.insert(spk_man);
            }
        }
    }
    return spk_mans;
}

std::set<ScriptPubKeyMan*> CWallet::GetAllScriptPubKeyMans() const
{
    std::set<ScriptPubKeyMan*> spk_mans;
    for (const auto& spk_man_pair : m_spk_managers) {
        spk_mans.insert(spk_man_pair.second.get());
    }
    return spk_mans;
}

ScriptPubKeyMan* CWallet::GetScriptPubKeyMan(const OutputType& type, bool internal) const
{
    const std::map<OutputType, ScriptPubKeyMan*>& spk_managers = internal ? m_internal_spk_managers : m_external_spk_managers;
    std::map<OutputType, ScriptPubKeyMan*>::const_iterator it = spk_managers.find(type);
    if (it == spk_managers.end()) {
        return nullptr;
    }
    return it->second;
}

std::set<ScriptPubKeyMan*> CWallet::GetScriptPubKeyMans(const CScript& script) const
{
    std::set<ScriptPubKeyMan*> spk_mans;

    // Search the cache for relevant SPKMs instead of iterating m_spk_managers
    const auto& it = m_cached_spks.find(script);
    if (it != m_cached_spks.end()) {
        spk_mans.insert(it->second.begin(), it->second.end());
    }
    SignatureData sigdata;
    Assume(std::all_of(spk_mans.begin(), spk_mans.end(), [&script, &sigdata](ScriptPubKeyMan* spkm) { return spkm->CanProvide(script, sigdata); }));

    // Legacy wallet
    if (IsLegacy() && GetLegacyScriptPubKeyMan()->CanProvide(script, sigdata)) spk_mans.insert(GetLegacyScriptPubKeyMan());

    return spk_mans;
}

ScriptPubKeyMan* CWallet::GetScriptPubKeyMan(const uint256& id) const
{
    if (m_spk_managers.count(id) > 0) {
        return m_spk_managers.at(id).get();
    }
    return nullptr;
}

std::unique_ptr<SigningProvider> CWallet::GetSolvingProvider(const CScript& script) const
{
    SignatureData sigdata;
    return GetSolvingProvider(script, sigdata);
}

std::unique_ptr<SigningProvider> CWallet::GetSolvingProvider(const CScript& script, SignatureData& sigdata) const
{
    // Search the cache for relevant SPKMs instead of iterating m_spk_managers
    const auto& it = m_cached_spks.find(script);
    if (it != m_cached_spks.end()) {
        // All spkms for a given script must already be able to make a SigningProvider for the script, so just return the first one.
        Assume(it->second.at(0)->CanProvide(script, sigdata));
        return it->second.at(0)->GetSolvingProvider(script);
    }

    // Legacy wallet
    if (IsLegacy() && GetLegacyScriptPubKeyMan()->CanProvide(script, sigdata)) return GetLegacyScriptPubKeyMan()->GetSolvingProvider(script);

    return nullptr;
}

std::vector<WalletDescriptor> CWallet::GetWalletDescriptors(const CScript& script) const
{
    std::vector<WalletDescriptor> descs;
    for (const auto spk_man: GetScriptPubKeyMans(script)) {
        if (const auto desc_spk_man = dynamic_cast<DescriptorScriptPubKeyMan*>(spk_man)) {
            LOCK(desc_spk_man->cs_desc_man);
            descs.push_back(desc_spk_man->GetWalletDescriptor());
        }
    }
    return descs;
}

LegacyScriptPubKeyMan* CWallet::GetLegacyScriptPubKeyMan() const
{
    if (IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS)) {
        return nullptr;
    }
    // Legacy wallets only have one ScriptPubKeyMan which is a LegacyScriptPubKeyMan.
    // Everything in m_internal_spk_managers and m_external_spk_managers point to the same legacyScriptPubKeyMan.
    auto it = m_internal_spk_managers.find(OutputType::LEGACY);
    if (it == m_internal_spk_managers.end()) return nullptr;
    return dynamic_cast<LegacyScriptPubKeyMan*>(it->second);
}

LegacyScriptPubKeyMan* CWallet::GetOrCreateLegacyScriptPubKeyMan()
{
    SetupLegacyScriptPubKeyMan();
    return GetLegacyScriptPubKeyMan();
}

void CWallet::AddScriptPubKeyMan(const uint256& id, std::unique_ptr<ScriptPubKeyMan> spkm_man)
{
    // Add spkm_man to m_spk_managers before calling any method
    // that might access it.
    const auto& spkm = m_spk_managers[id] = std::move(spkm_man);

    // Update birth time if needed
    MaybeUpdateBirthTime(spkm->GetTimeFirstKey());
}

void CWallet::SetupLegacyScriptPubKeyMan()
{
    if (!m_internal_spk_managers.empty() || !m_external_spk_managers.empty() || !m_spk_managers.empty() || IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS)) {
        return;
    }

    auto spk_manager = std::unique_ptr<ScriptPubKeyMan>(new LegacyScriptPubKeyMan(*this, m_keypool_size));
    for (const auto& type : LEGACY_OUTPUT_TYPES) {
        m_internal_spk_managers[type] = spk_manager.get();
        m_external_spk_managers[type] = spk_manager.get();
    }
    uint256 id = spk_manager->GetID();
    AddScriptPubKeyMan(id, std::move(spk_manager));
}

bool CWallet::WithEncryptionKey(std::function<bool (const CKeyingMaterial&)> cb) const
{
    LOCK(cs_wallet);
    return cb(vMasterKey);
}

bool CWallet::HasEncryptionKeys() const
{
    return !mapMasterKeys.empty();
}

void CWallet::ConnectScriptPubKeyManNotifiers()
{
    for (const auto& spk_man : GetActiveScriptPubKeyMans()) {
        spk_man->NotifyWatchonlyChanged.connect(NotifyWatchonlyChanged);
        spk_man->NotifyCanGetAddressesChanged.connect(NotifyCanGetAddressesChanged);
        spk_man->NotifyFirstKeyTimeChanged.connect(std::bind(&CWallet::MaybeUpdateBirthTime, this, std::placeholders::_2));
    }
}

DescriptorScriptPubKeyMan& CWallet::LoadDescriptorScriptPubKeyMan(uint256 id, WalletDescriptor& desc)
{
    DescriptorScriptPubKeyMan* spk_manager;
    if (IsWalletFlagSet(WALLET_FLAG_EXTERNAL_SIGNER)) {
        spk_manager = new ExternalSignerScriptPubKeyMan(*this, desc, m_keypool_size);
    } else {
        spk_manager = new DescriptorScriptPubKeyMan(*this, desc, m_keypool_size);
    }
    AddScriptPubKeyMan(id, std::unique_ptr<ScriptPubKeyMan>(spk_manager));
    return *spk_manager;
}

void CWallet::SetupDescriptorScriptPubKeyMans(const CExtKey& master_key)
{
    AssertLockHeld(cs_wallet);

    // Create single batch txn
    WalletBatch batch(GetDatabase());
    if (!batch.TxnBegin()) throw std::runtime_error("Error: cannot create db transaction for descriptors setup");

    for (bool internal : {false, true}) {
        for (OutputType t : OUTPUT_TYPES) {
            auto spk_manager = std::unique_ptr<DescriptorScriptPubKeyMan>(new DescriptorScriptPubKeyMan(*this, m_keypool_size));
            if (IsCrypted()) {
                if (IsLocked()) {
                    throw std::runtime_error(std::string(__func__) + ": Wallet is locked, cannot setup new descriptors");
                }
                if (!spk_manager->CheckDecryptionKey(vMasterKey) && !spk_manager->Encrypt(vMasterKey, &batch)) {
                    throw std::runtime_error(std::string(__func__) + ": Could not encrypt new descriptors");
                }
            }
            spk_manager->SetupDescriptorGeneration(batch, master_key, t, internal);
            uint256 id = spk_manager->GetID();
            AddScriptPubKeyMan(id, std::move(spk_manager));
            AddActiveScriptPubKeyManWithDb(batch, id, t, internal);
        }
    }

    // Ensure information is committed to disk
    if (!batch.TxnCommit()) throw std::runtime_error("Error: cannot commit db transaction for descriptors setup");
}

void CWallet::SetupDescriptorScriptPubKeyMans()
{
    AssertLockHeld(cs_wallet);

    if (!IsWalletFlagSet(WALLET_FLAG_EXTERNAL_SIGNER)) {
        // Make a seed
        CKey seed_key = GenerateRandomKey();
        CPubKey seed = seed_key.GetPubKey();
        assert(seed_key.VerifyPubKey(seed));

        // Get the extended key
        CExtKey master_key;
        master_key.SetSeed(seed_key);

        SetupDescriptorScriptPubKeyMans(master_key);
    } else {
        ExternalSigner signer = ExternalSignerScriptPubKeyMan::GetExternalSigner();

        // TODO: add account parameter
        int account = 0;
        UniValue signer_res = signer.GetDescriptors(account);

        if (!signer_res.isObject()) throw std::runtime_error(std::string(__func__) + ": Unexpected result");

        WalletBatch batch(GetDatabase());
        if (!batch.TxnBegin()) throw std::runtime_error("Error: cannot create db transaction for descriptors import");

        for (bool internal : {false, true}) {
            const UniValue& descriptor_vals = signer_res.find_value(internal ? "internal" : "receive");
            if (!descriptor_vals.isArray()) throw std::runtime_error(std::string(__func__) + ": Unexpected result");
            for (const UniValue& desc_val : descriptor_vals.get_array().getValues()) {
                const std::string& desc_str = desc_val.getValStr();
                FlatSigningProvider keys;
                std::string desc_error;
                std::unique_ptr<Descriptor> desc = Parse(desc_str, keys, desc_error, false);
                if (desc == nullptr) {
                    throw std::runtime_error(std::string(__func__) + ": Invalid descriptor \"" + desc_str + "\" (" + desc_error + ")");
                }
                if (!desc->GetOutputType()) {
                    continue;
                }
                OutputType t =  *desc->GetOutputType();
                auto spk_manager = std::unique_ptr<ExternalSignerScriptPubKeyMan>(new ExternalSignerScriptPubKeyMan(*this, m_keypool_size));
                spk_manager->SetupDescriptor(batch, std::move(desc));
                uint256 id = spk_manager->GetID();
                AddScriptPubKeyMan(id, std::move(spk_manager));
                AddActiveScriptPubKeyManWithDb(batch, id, t, internal);
            }
        }

        // Ensure imported descriptors are committed to disk
        if (!batch.TxnCommit()) throw std::runtime_error("Error: cannot commit db transaction for descriptors import");
    }
}

void CWallet::EnsureConfidentialScriptPubKeyMans()
{
    AssertLockHeld(cs_wallet);

    // Only meaningful for descriptor wallets with private keys, and only when
    // the confidential (rcpux1) SPK managers are not already present.
    if (!IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS)) return;
    if (IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS)) return;
    if (GetScriptPubKeyMan(OutputType::CONFIDENTIAL, /*internal=*/false) != nullptr) return;

    // Recover the master key from an existing descriptor SPKM. Wallets created
    // before confidential address support only carry bech32 descriptors, so we
    // take the private form ("wpkh(xprv.../84h/0h/0/*)") and decode the xprv.
    CExtKey master_key;
    bool have_master_key = false;
    for (const auto& spk_man_pair : m_spk_managers) {
        auto* desc_spk_man = dynamic_cast<DescriptorScriptPubKeyMan*>(spk_man_pair.second.get());
        if (!desc_spk_man) continue;
        std::string desc_str;
        if (!desc_spk_man->GetDescriptorString(desc_str, /*priv=*/true)) continue;
        // Extract "xprv..." token: it sits right after the innermost '('
        // (nested descriptors such as sh(wpkh(...)) have several parens),
        // and ends at the first '/' of the account path.
        const size_t open = desc_str.find_last_of('(');
        if (open == std::string::npos) continue;
        const size_t slash = desc_str.find('/', open);
        if (slash == std::string::npos) continue;
        const std::string xprv_str = desc_str.substr(open + 1, slash - open - 1);
        master_key = DecodeExtKey(xprv_str);
        if (master_key.key.IsValid() && !master_key.chaincode.IsNull()) {
            have_master_key = true;
            break;
        }
    }
    if (!have_master_key) {
        // Likely a locked encrypted wallet; backfill happens on unlock.
        WalletLogPrintf("cannot recover master key to add confidential SPK managers\n");
        return;
    }

    // Create single batch txn
    WalletBatch batch(GetDatabase());
    if (!batch.TxnBegin()) throw std::runtime_error("Error: cannot create db transaction for confidential descriptors setup");

    for (bool internal : {false, true}) {
        auto spk_manager = std::unique_ptr<DescriptorScriptPubKeyMan>(new DescriptorScriptPubKeyMan(*this, m_keypool_size));
        if (IsCrypted()) {
            if (IsLocked()) {
                throw std::runtime_error(std::string(__func__) + ": Wallet is locked, cannot setup new descriptors");
            }
            if (!spk_manager->CheckDecryptionKey(vMasterKey) && !spk_manager->Encrypt(vMasterKey, &batch)) {
                throw std::runtime_error(std::string(__func__) + ": Could not encrypt new descriptors");
            }
        }
        spk_manager->SetupDescriptorGeneration(batch, master_key, OutputType::CONFIDENTIAL, internal);
        uint256 id = spk_manager->GetID();
        AddScriptPubKeyMan(id, std::move(spk_manager));
        AddActiveScriptPubKeyManWithDb(batch, id, OutputType::CONFIDENTIAL, internal);
    }

    // Ensure information is committed to disk
    if (!batch.TxnCommit()) throw std::runtime_error("Error: cannot commit db transaction for confidential descriptors setup");

    // RCPU: mark for full rescan to discover historical CT outputs
    m_needs_confidential_rescan = true;
    MaybeUpdateBirthTime(0);
    WalletLogPrintf("RCPU CT: confidential SPK managers added, full rescan scheduled\n");
}

void CWallet::AddActiveScriptPubKeyMan(uint256 id, OutputType type, bool internal)
{
    WalletBatch batch(GetDatabase());
    return AddActiveScriptPubKeyManWithDb(batch, id, type, internal);
}

void CWallet::AddActiveScriptPubKeyManWithDb(WalletBatch& batch, uint256 id, OutputType type, bool internal)
{
    if (!batch.WriteActiveScriptPubKeyMan(static_cast<uint8_t>(type), id, internal)) {
        throw std::runtime_error(std::string(__func__) + ": writing active ScriptPubKeyMan id failed");
    }
    LoadActiveScriptPubKeyMan(id, type, internal);
}

void CWallet::LoadActiveScriptPubKeyMan(uint256 id, OutputType type, bool internal)
{
    // Activating ScriptPubKeyManager for a given output and change type is incompatible with legacy wallets.
    // Legacy wallets have only one ScriptPubKeyManager and it's active for all output and change types.
    Assert(IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS));

    WalletLogPrintf("Setting spkMan to active: id = %s, type = %s, internal = %s\n", id.ToString(), FormatOutputType(type), internal ? "true" : "false");
    auto& spk_mans = internal ? m_internal_spk_managers : m_external_spk_managers;
    auto& spk_mans_other = internal ? m_external_spk_managers : m_internal_spk_managers;
    auto spk_man = m_spk_managers.at(id).get();
    spk_mans[type] = spk_man;

    const auto it = spk_mans_other.find(type);
    if (it != spk_mans_other.end() && it->second == spk_man) {
        spk_mans_other.erase(type);
    }

    NotifyCanGetAddressesChanged();
}

void CWallet::DeactivateScriptPubKeyMan(uint256 id, OutputType type, bool internal)
{
    auto spk_man = GetScriptPubKeyMan(type, internal);
    if (spk_man != nullptr && spk_man->GetID() == id) {
        WalletLogPrintf("Deactivate spkMan: id = %s, type = %s, internal = %s\n", id.ToString(), FormatOutputType(type), internal ? "true" : "false");
        WalletBatch batch(GetDatabase());
        if (!batch.EraseActiveScriptPubKeyMan(static_cast<uint8_t>(type), internal)) {
            throw std::runtime_error(std::string(__func__) + ": erasing active ScriptPubKeyMan id failed");
        }

        auto& spk_mans = internal ? m_internal_spk_managers : m_external_spk_managers;
        spk_mans.erase(type);
    }

    NotifyCanGetAddressesChanged();
}

bool CWallet::IsLegacy() const
{
    if (m_internal_spk_managers.count(OutputType::LEGACY) == 0) {
        return false;
    }
    auto spk_man = dynamic_cast<LegacyScriptPubKeyMan*>(m_internal_spk_managers.at(OutputType::LEGACY));
    return spk_man != nullptr;
}

DescriptorScriptPubKeyMan* CWallet::GetDescriptorScriptPubKeyMan(const WalletDescriptor& desc) const
{
    for (auto& spk_man_pair : m_spk_managers) {
        // Try to downcast to DescriptorScriptPubKeyMan then check if the descriptors match
        DescriptorScriptPubKeyMan* spk_manager = dynamic_cast<DescriptorScriptPubKeyMan*>(spk_man_pair.second.get());
        if (spk_manager != nullptr && spk_manager->HasWalletDescriptor(desc)) {
            return spk_manager;
        }
    }

    return nullptr;
}

std::optional<bool> CWallet::IsInternalScriptPubKeyMan(ScriptPubKeyMan* spk_man) const
{
    // Legacy script pubkey man can't be either external or internal
    if (IsLegacy()) {
        return std::nullopt;
    }

    // only active ScriptPubKeyMan can be internal
    if (!GetActiveScriptPubKeyMans().count(spk_man)) {
        return std::nullopt;
    }

    const auto desc_spk_man = dynamic_cast<DescriptorScriptPubKeyMan*>(spk_man);
    if (!desc_spk_man) {
        throw std::runtime_error(std::string(__func__) + ": unexpected ScriptPubKeyMan type.");
    }

    LOCK(desc_spk_man->cs_desc_man);
    const auto& type = desc_spk_man->GetWalletDescriptor().descriptor->GetOutputType();
    assert(type.has_value());

    return GetScriptPubKeyMan(*type, /* internal= */ true) == desc_spk_man;
}

ScriptPubKeyMan* CWallet::AddWalletDescriptor(WalletDescriptor& desc, const FlatSigningProvider& signing_provider, const std::string& label, bool internal)
{
    AssertLockHeld(cs_wallet);

    if (!IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS)) {
        WalletLogPrintf("Cannot add WalletDescriptor to a non-descriptor wallet\n");
        return nullptr;
    }

    auto spk_man = GetDescriptorScriptPubKeyMan(desc);
    if (spk_man) {
        WalletLogPrintf("Update existing descriptor: %s\n", desc.descriptor->ToString());
        spk_man->UpdateWalletDescriptor(desc);
    } else {
        auto new_spk_man = std::unique_ptr<DescriptorScriptPubKeyMan>(new DescriptorScriptPubKeyMan(*this, desc, m_keypool_size));
        spk_man = new_spk_man.get();

        // Save the descriptor to memory
        uint256 id = new_spk_man->GetID();
        AddScriptPubKeyMan(id, std::move(new_spk_man));
    }

    // Add the private keys to the descriptor
    for (const auto& entry : signing_provider.keys) {
        const CKey& key = entry.second;
        spk_man->AddDescriptorKey(key, key.GetPubKey());
    }

    // Top up key pool, the manager will generate new scriptPubKeys internally
    if (!spk_man->TopUp()) {
        WalletLogPrintf("Could not top up scriptPubKeys\n");
        return nullptr;
    }

    // Apply the label if necessary
    // Note: we disable labels for ranged descriptors
    if (!desc.descriptor->IsRange()) {
        auto script_pub_keys = spk_man->GetScriptPubKeys();
        if (script_pub_keys.empty()) {
            WalletLogPrintf("Could not generate scriptPubKeys (cache is empty)\n");
            return nullptr;
        }

        if (!internal) {
            for (const auto& script : script_pub_keys) {
                CTxDestination dest;
                if (ExtractDestination(script, dest)) {
                    SetAddressBook(dest, label, AddressPurpose::RECEIVE);
                }
            }
        }
    }

    // Save the descriptor to DB
    spk_man->WriteDescriptor();

    return spk_man;
}

bool CWallet::MigrateToSQLite(bilingual_str& error)
{
    AssertLockHeld(cs_wallet);

    WalletLogPrintf("Migrating wallet storage database from BerkeleyDB to SQLite.\n");

    if (m_database->Format() == "sqlite") {
        error = _("Error: This wallet already uses SQLite");
        return false;
    }

    // Get all of the records for DB type migration
    std::unique_ptr<DatabaseBatch> batch = m_database->MakeBatch();
    std::unique_ptr<DatabaseCursor> cursor = batch->GetNewCursor();
    std::vector<std::pair<SerializeData, SerializeData>> records;
    if (!cursor) {
        error = _("Error: Unable to begin reading all records in the database");
        return false;
    }
    DatabaseCursor::Status status = DatabaseCursor::Status::FAIL;
    while (true) {
        DataStream ss_key{};
        DataStream ss_value{};
        status = cursor->Next(ss_key, ss_value);
        if (status != DatabaseCursor::Status::MORE) {
            break;
        }
        SerializeData key(ss_key.begin(), ss_key.end());
        SerializeData value(ss_value.begin(), ss_value.end());
        records.emplace_back(key, value);
    }
    cursor.reset();
    batch.reset();
    if (status != DatabaseCursor::Status::DONE) {
        error = _("Error: Unable to read all records in the database");
        return false;
    }

    // Close this database and delete the file
    fs::path db_path = fs::PathFromString(m_database->Filename());
    m_database->Close();
    fs::remove(db_path);

    // Generate the path for the location of the migrated wallet
    // Wallets that are plain files rather than wallet directories will be migrated to be wallet directories.
    const fs::path wallet_path = fsbridge::AbsPathJoin(GetWalletDir(), fs::PathFromString(m_name));

    // Make new DB
    DatabaseOptions opts;
    opts.require_create = true;
    opts.require_format = DatabaseFormat::SQLITE;
    DatabaseStatus db_status;
    std::unique_ptr<WalletDatabase> new_db = MakeDatabase(wallet_path, opts, db_status, error);
    assert(new_db); // This is to prevent doing anything further with this wallet. The original file was deleted, but a backup exists.
    m_database.reset();
    m_database = std::move(new_db);

    // Write existing records into the new DB
    batch = m_database->MakeBatch();
    bool began = batch->TxnBegin();
    assert(began); // This is a critical error, the new db could not be written to. The original db exists as a backup, but we should not continue execution.
    for (const auto& [key, value] : records) {
        if (!batch->Write(Span{key}, Span{value})) {
            batch->TxnAbort();
            m_database->Close();
            fs::remove(m_database->Filename());
            assert(false); // This is a critical error, the new db could not be written to. The original db exists as a backup, but we should not continue execution.
        }
    }
    bool committed = batch->TxnCommit();
    assert(committed); // This is a critical error, the new db could not be written to. The original db exists as a backup, but we should not continue execution.
    return true;
}

std::optional<MigrationData> CWallet::GetDescriptorsForLegacy(bilingual_str& error) const
{
    AssertLockHeld(cs_wallet);

    LegacyScriptPubKeyMan* legacy_spkm = GetLegacyScriptPubKeyMan();
    if (!Assume(legacy_spkm)) {
        // This shouldn't happen
        error = Untranslated(STR_INTERNAL_BUG("Error: Legacy wallet data missing"));
        return std::nullopt;
    }

    std::optional<MigrationData> res = legacy_spkm->MigrateToDescriptor();
    if (res == std::nullopt) {
        error = _("Error: Unable to produce descriptors for this legacy wallet. Make sure to provide the wallet's passphrase if it is encrypted.");
        return std::nullopt;
    }
    return res;
}

bool CWallet::ApplyMigrationData(MigrationData& data, bilingual_str& error)
{
    AssertLockHeld(cs_wallet);

    LegacyScriptPubKeyMan* legacy_spkm = GetLegacyScriptPubKeyMan();
    if (!Assume(legacy_spkm)) {
        // This shouldn't happen
        error = Untranslated(STR_INTERNAL_BUG("Error: Legacy wallet data missing"));
        return false;
    }

    // Get all invalid or non-watched scripts that will not be migrated
    std::set<CTxDestination> not_migrated_dests;
    for (const auto& script : legacy_spkm->GetNotMineScriptPubKeys()) {
        CTxDestination dest;
        if (ExtractDestination(script, dest)) not_migrated_dests.emplace(dest);
    }

    Assume(!m_cached_spks.empty());

    for (auto& desc_spkm : data.desc_spkms) {
        if (m_spk_managers.count(desc_spkm->GetID()) > 0) {
            error = _("Error: Duplicate descriptors created during migration. Your wallet may be corrupted.");
            return false;
        }
        uint256 id = desc_spkm->GetID();
        AddScriptPubKeyMan(id, std::move(desc_spkm));
    }

    // Remove the LegacyScriptPubKeyMan from disk
    if (!legacy_spkm->DeleteRecords()) {
        return false;
    }

    // Remove the LegacyScriptPubKeyMan from memory
    m_spk_managers.erase(legacy_spkm->GetID());
    m_external_spk_managers.clear();
    m_internal_spk_managers.clear();

    // Setup new descriptors
    SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
    if (!IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS)) {
        // Use the existing master key if we have it
        if (data.master_key.key.IsValid()) {
            SetupDescriptorScriptPubKeyMans(data.master_key);
        } else {
            // Setup with a new seed if we don't.
            SetupDescriptorScriptPubKeyMans();
        }
    }

    // Get best block locator so that we can copy it to the watchonly and solvables
    CBlockLocator best_block_locator;
    if (!WalletBatch(GetDatabase()).ReadBestBlock(best_block_locator)) {
        error = _("Error: Unable to read wallet's best block locator record");
        return false;
    }

    // Check if the transactions in the wallet are still ours. Either they belong here, or they belong in the watchonly wallet.
    // We need to go through these in the tx insertion order so that lookups to spends works.
    std::vector<uint256> txids_to_delete;
    std::unique_ptr<WalletBatch> watchonly_batch;
    if (data.watchonly_wallet) {
        watchonly_batch = std::make_unique<WalletBatch>(data.watchonly_wallet->GetDatabase());
        // Copy the next tx order pos to the watchonly wallet
        LOCK(data.watchonly_wallet->cs_wallet);
        data.watchonly_wallet->nOrderPosNext = nOrderPosNext;
        watchonly_batch->WriteOrderPosNext(data.watchonly_wallet->nOrderPosNext);
        // Write the best block locator to avoid rescanning on reload
        if (!watchonly_batch->WriteBestBlock(best_block_locator)) {
            error = _("Error: Unable to write watchonly wallet best block locator record");
            return false;
        }
    }
    if (data.solvable_wallet) {
        // Write the best block locator to avoid rescanning on reload
        if (!WalletBatch(data.solvable_wallet->GetDatabase()).WriteBestBlock(best_block_locator)) {
            error = _("Error: Unable to write solvable wallet best block locator record");
            return false;
        }
    }
    for (const auto& [_pos, wtx] : wtxOrdered) {
        // Check it is the watchonly wallet's
        // solvable_wallet doesn't need to be checked because transactions for those scripts weren't being watched for
        bool is_mine = IsMine(*wtx->tx) || IsFromMe(*wtx->tx);
        if (data.watchonly_wallet) {
            LOCK(data.watchonly_wallet->cs_wallet);
            if (data.watchonly_wallet->IsMine(*wtx->tx) || data.watchonly_wallet->IsFromMe(*wtx->tx)) {
                // Add to watchonly wallet
                const uint256& hash = wtx->GetHash();
                const CWalletTx& to_copy_wtx = *wtx;
                if (!data.watchonly_wallet->LoadToWallet(hash, [&](CWalletTx& ins_wtx, bool new_tx) EXCLUSIVE_LOCKS_REQUIRED(data.watchonly_wallet->cs_wallet) {
                    if (!new_tx) return false;
                    ins_wtx.SetTx(to_copy_wtx.tx);
                    ins_wtx.CopyFrom(to_copy_wtx);
                    return true;
                })) {
                    error = strprintf(_("Error: Could not add watchonly tx %s to watchonly wallet"), wtx->GetHash().GetHex());
                    return false;
                }
                watchonly_batch->WriteTx(data.watchonly_wallet->mapWallet.at(hash));
                // Mark as to remove from the migrated wallet only if it does not also belong to it
                if (!is_mine) {
                    txids_to_delete.push_back(hash);
                }
                continue;
            }
        }
        if (!is_mine) {
            // Both not ours and not in the watchonly wallet
            error = strprintf(_("Error: Transaction %s in wallet cannot be identified to belong to migrated wallets"), wtx->GetHash().GetHex());
            return false;
        }
    }
    watchonly_batch.reset(); // Flush
    // Do the removes
    if (txids_to_delete.size() > 0) {
        if (auto res = RemoveTxs(txids_to_delete); !res) {
            error = _("Error: Could not delete watchonly transactions. ") + util::ErrorString(res);
            return false;
        }
    }

    // Pair external wallets with their corresponding db handler
    std::vector<std::pair<std::shared_ptr<CWallet>, std::unique_ptr<WalletBatch>>> wallets_vec;
    for (const auto& ext_wallet : {data.watchonly_wallet, data.solvable_wallet}) {
        if (!ext_wallet) continue;

        std::unique_ptr<WalletBatch> batch = std::make_unique<WalletBatch>(ext_wallet->GetDatabase());
        if (!batch->TxnBegin()) {
            error = strprintf(_("Error: database transaction cannot be executed for wallet %s"), ext_wallet->GetName());
            return false;
        }
        wallets_vec.emplace_back(ext_wallet, std::move(batch));
    }

    // Write address book entry to disk
    auto func_store_addr = [](WalletBatch& batch, const CTxDestination& dest, const CAddressBookData& entry) {
        auto address{EncodeDestination(dest)};
        if (entry.purpose) batch.WritePurpose(address, PurposeToString(*entry.purpose));
        if (entry.label) batch.WriteName(address, *entry.label);
        for (const auto& [id, request] : entry.receive_requests) {
            batch.WriteAddressReceiveRequest(dest, id, request);
        }
        if (entry.previously_spent) batch.WriteAddressPreviouslySpent(dest, true);
    };

    // Check the address book data in the same way we did for transactions
    std::vector<CTxDestination> dests_to_delete;
    for (const auto& [dest, record] : m_address_book) {
        // Ensure "receive" entries that are no longer part of the original wallet are transferred to another wallet
        // Entries for everything else ("send") will be cloned to all wallets.
        bool require_transfer = record.purpose == AddressPurpose::RECEIVE && !IsMine(dest);
        bool copied = false;
        for (auto& [wallet, batch] : wallets_vec) {
            LOCK(wallet->cs_wallet);
            if (require_transfer && !wallet->IsMine(dest)) continue;

            // Copy the entire address book entry
            wallet->m_address_book[dest] = record;
            func_store_addr(*batch, dest, record);

            copied = true;
            // Only delete 'receive' records that are no longer part of the original wallet
            if (require_transfer) {
                dests_to_delete.push_back(dest);
                break;
            }
        }

        // Fail immediately if we ever found an entry that was ours and cannot be transferred
        // to any of the created wallets (watch-only, solvable).
        // Means that no inferred descriptor maps to the stored entry. Which mustn't happen.
        if (require_transfer && !copied) {

            // Skip invalid/non-watched scripts that will not be migrated
            if (not_migrated_dests.count(dest) > 0) {
                dests_to_delete.push_back(dest);
                continue;
            }

            error = _("Error: Address book data in wallet cannot be identified to belong to migrated wallets");
            return false;
        }
    }

    // Persist external wallets address book entries
    for (auto& [wallet, batch] : wallets_vec) {
        if (!batch->TxnCommit()) {
            error = strprintf(_("Error: address book copy failed for wallet %s"), wallet->GetName());
            return false;
        }
    }

    // Remove the things to delete in this wallet
    WalletBatch local_wallet_batch(GetDatabase());
    local_wallet_batch.TxnBegin();
    if (dests_to_delete.size() > 0) {
        for (const auto& dest : dests_to_delete) {
            if (!DelAddressBookWithDB(local_wallet_batch, dest)) {
                error = _("Error: Unable to remove watchonly address book data");
                return false;
            }
        }
    }
    local_wallet_batch.TxnCommit();

    // Connect the SPKM signals
    ConnectScriptPubKeyManNotifiers();
    NotifyCanGetAddressesChanged();

    WalletLogPrintf("Wallet migration complete.\n");

    return true;
}

bool CWallet::CanGrindR() const
{
    return !IsWalletFlagSet(WALLET_FLAG_EXTERNAL_SIGNER);
}

bool DoMigration(CWallet& wallet, WalletContext& context, bilingual_str& error, MigrationResult& res) EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    AssertLockHeld(wallet.cs_wallet);

    // Get all of the descriptors from the legacy wallet
    std::optional<MigrationData> data = wallet.GetDescriptorsForLegacy(error);
    if (data == std::nullopt) return false;

    // Create the watchonly and solvable wallets if necessary
    if (data->watch_descs.size() > 0 || data->solvable_descs.size() > 0) {
        DatabaseOptions options;
        options.require_existing = false;
        options.require_create = true;
        options.require_format = DatabaseFormat::SQLITE;

        WalletContext empty_context;
        empty_context.args = context.args;

        // Make the wallets
        options.create_flags = WALLET_FLAG_DISABLE_PRIVATE_KEYS | WALLET_FLAG_BLANK_WALLET | WALLET_FLAG_DESCRIPTORS;
        if (wallet.IsWalletFlagSet(WALLET_FLAG_AVOID_REUSE)) {
            options.create_flags |= WALLET_FLAG_AVOID_REUSE;
        }
        if (wallet.IsWalletFlagSet(WALLET_FLAG_KEY_ORIGIN_METADATA)) {
            options.create_flags |= WALLET_FLAG_KEY_ORIGIN_METADATA;
        }
        if (data->watch_descs.size() > 0) {
            wallet.WalletLogPrintf("Making a new watchonly wallet containing the watched scripts\n");

            DatabaseStatus status;
            std::vector<bilingual_str> warnings;
            std::string wallet_name = wallet.GetName() + "_watchonly";
            std::unique_ptr<WalletDatabase> database = MakeWalletDatabase(wallet_name, options, status, error);
            if (!database) {
                error = strprintf(_("Wallet file creation failed: %s"), error);
                return false;
            }

            data->watchonly_wallet = CWallet::Create(empty_context, wallet_name, std::move(database), options.create_flags, error, warnings);
            if (!data->watchonly_wallet) {
                error = _("Error: Failed to create new watchonly wallet");
                return false;
            }
            res.watchonly_wallet = data->watchonly_wallet;
            LOCK(data->watchonly_wallet->cs_wallet);

            // Parse the descriptors and add them to the new wallet
            for (const auto& [desc_str, creation_time] : data->watch_descs) {
                // Parse the descriptor
                FlatSigningProvider keys;
                std::string parse_err;
                std::unique_ptr<Descriptor> desc = Parse(desc_str, keys, parse_err, /* require_checksum */ true);
                assert(desc); // It shouldn't be possible to have the LegacyScriptPubKeyMan make an invalid descriptor
                assert(!desc->IsRange()); // It shouldn't be possible to have LegacyScriptPubKeyMan make a ranged watchonly descriptor

                // Add to the wallet
                WalletDescriptor w_desc(std::move(desc), creation_time, 0, 0, 0);
                data->watchonly_wallet->AddWalletDescriptor(w_desc, keys, "", false);
            }

            // Add the wallet to settings
            UpdateWalletSetting(*context.chain, wallet_name, /*load_on_startup=*/true, warnings);
        }
        if (data->solvable_descs.size() > 0) {
            wallet.WalletLogPrintf("Making a new watchonly wallet containing the unwatched solvable scripts\n");

            DatabaseStatus status;
            std::vector<bilingual_str> warnings;
            std::string wallet_name = wallet.GetName() + "_solvables";
            std::unique_ptr<WalletDatabase> database = MakeWalletDatabase(wallet_name, options, status, error);
            if (!database) {
                error = strprintf(_("Wallet file creation failed: %s"), error);
                return false;
            }

            data->solvable_wallet = CWallet::Create(empty_context, wallet_name, std::move(database), options.create_flags, error, warnings);
            if (!data->solvable_wallet) {
                error = _("Error: Failed to create new watchonly wallet");
                return false;
            }
            res.solvables_wallet = data->solvable_wallet;
            LOCK(data->solvable_wallet->cs_wallet);

            // Parse the descriptors and add them to the new wallet
            for (const auto& [desc_str, creation_time] : data->solvable_descs) {
                // Parse the descriptor
                FlatSigningProvider keys;
                std::string parse_err;
                std::unique_ptr<Descriptor> desc = Parse(desc_str, keys, parse_err, /* require_checksum */ true);
                assert(desc); // It shouldn't be possible to have the LegacyScriptPubKeyMan make an invalid descriptor
                assert(!desc->IsRange()); // It shouldn't be possible to have LegacyScriptPubKeyMan make a ranged watchonly descriptor

                // Add to the wallet
                WalletDescriptor w_desc(std::move(desc), creation_time, 0, 0, 0);
                data->solvable_wallet->AddWalletDescriptor(w_desc, keys, "", false);
            }

            // Add the wallet to settings
            UpdateWalletSetting(*context.chain, wallet_name, /*load_on_startup=*/true, warnings);
        }
    }

    // Add the descriptors to wallet, remove LegacyScriptPubKeyMan, and cleanup txs and address book data
    if (!wallet.ApplyMigrationData(*data, error)) {
        return false;
    }
    return true;
}

util::Result<MigrationResult> MigrateLegacyToDescriptor(const std::string& wallet_name, const SecureString& passphrase, WalletContext& context)
{
    MigrationResult res;
    bilingual_str error;
    std::vector<bilingual_str> warnings;

    // If the wallet is still loaded, unload it so that nothing else tries to use it while we're changing it
    bool was_loaded = false;
    if (auto wallet = GetWallet(context, wallet_name)) {
        if (!RemoveWallet(context, wallet, /*load_on_start=*/std::nullopt, warnings)) {
            return util::Error{_("Unable to unload the wallet before migrating")};
        }
        UnloadWallet(std::move(wallet));
        was_loaded = true;
    }

    // Load the wallet but only in the context of this function.
    // No signals should be connected nor should anything else be aware of this wallet
    WalletContext empty_context;
    empty_context.args = context.args;
    DatabaseOptions options;
    options.require_existing = true;
    DatabaseStatus status;
    std::unique_ptr<WalletDatabase> database = MakeWalletDatabase(wallet_name, options, status, error);
    if (!database) {
        return util::Error{Untranslated("Wallet file verification failed.") + Untranslated(" ") + error};
    }

    // Make the local wallet
    std::shared_ptr<CWallet> local_wallet = CWallet::Create(empty_context, wallet_name, std::move(database), options.create_flags, error, warnings);
    if (!local_wallet) {
        return util::Error{Untranslated("Wallet loading failed.") + Untranslated(" ") + error};
    }

    // Helper to reload as normal for some of our exit scenarios
    const auto& reload_wallet = [&](std::shared_ptr<CWallet>& to_reload) {
        assert(to_reload.use_count() == 1);
        std::string name = to_reload->GetName();
        to_reload.reset();
        to_reload = LoadWallet(context, name, /*load_on_start=*/std::nullopt, options, status, error, warnings);
        return to_reload != nullptr;
    };

    // Before anything else, check if there is something to migrate.
    if (local_wallet->IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS)) {
        if (was_loaded) {
            reload_wallet(local_wallet);
        }
        return util::Error{_("Error: This wallet is already a descriptor wallet")};
    }

    // Make a backup of the DB
    fs::path this_wallet_dir = fs::absolute(fs::PathFromString(local_wallet->GetDatabase().Filename())).parent_path();
    fs::path backup_filename = fs::PathFromString(strprintf("%s-%d.legacy.bak", wallet_name, GetTime()));
    fs::path backup_path = this_wallet_dir / backup_filename;
    if (!local_wallet->BackupWallet(fs::PathToString(backup_path))) {
        if (was_loaded) {
            reload_wallet(local_wallet);
        }
        return util::Error{_("Error: Unable to make a backup of your wallet")};
    }
    res.backup_path = backup_path;

    bool success = false;

    // Unlock the wallet if needed
    if (local_wallet->IsLocked() && !local_wallet->Unlock(passphrase, /*expand_pq_keys=*/false)) {
        if (was_loaded) {
            reload_wallet(local_wallet);
        }
        if (passphrase.find('\0') == std::string::npos) {
            return util::Error{Untranslated("Error: Wallet decryption failed, the wallet passphrase was not provided or was incorrect.")};
        } else {
            return util::Error{Untranslated("Error: Wallet decryption failed, the wallet passphrase entered was incorrect. "
                                            "The passphrase contains a null character (ie - a zero byte). "
                                            "If this passphrase was set with a version of this software prior to 25.0, "
                                            "please try again with only the characters up to — but not including — "
                                            "the first null character.")};
        }
    }

    {
        LOCK(local_wallet->cs_wallet);
        // First change to using SQLite
        if (!local_wallet->MigrateToSQLite(error)) return util::Error{error};

        // Do the migration of keys and scripts for non-blank wallets, and cleanup if it fails
        success = local_wallet->IsWalletFlagSet(WALLET_FLAG_BLANK_WALLET);
        if (!success) {
            success = DoMigration(*local_wallet, context, error, res);
        } else {
            // Make sure that descriptors flag is actually set
            local_wallet->SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
        }
    }

    // In case of reloading failure, we need to remember the wallet dirs to remove
    // Set is used as it may be populated with the same wallet directory paths multiple times,
    // both before and after reloading. This ensures the set is complete even if one of the wallets
    // fails to reload.
    std::set<fs::path> wallet_dirs;
    if (success) {
        // Migration successful, unload all wallets locally, then reload them.
        // Reload the main wallet
        wallet_dirs.insert(fs::PathFromString(local_wallet->GetDatabase().Filename()).parent_path());
        success = reload_wallet(local_wallet);
        res.wallet = local_wallet;
        res.wallet_name = wallet_name;
        if (success && res.watchonly_wallet) {
            // Reload watchonly
            wallet_dirs.insert(fs::PathFromString(res.watchonly_wallet->GetDatabase().Filename()).parent_path());
            success = reload_wallet(res.watchonly_wallet);
        }
        if (success && res.solvables_wallet) {
            // Reload solvables
            wallet_dirs.insert(fs::PathFromString(res.solvables_wallet->GetDatabase().Filename()).parent_path());
            success = reload_wallet(res.solvables_wallet);
        }
    }
    if (!success) {
        // Migration failed, cleanup
        // Copy the backup to the actual wallet dir
        fs::path temp_backup_location = fsbridge::AbsPathJoin(GetWalletDir(), backup_filename);
        fs::copy_file(backup_path, temp_backup_location, fs::copy_options::none);

        // Make list of wallets to cleanup
        std::vector<std::shared_ptr<CWallet>> created_wallets;
        if (local_wallet) created_wallets.push_back(std::move(local_wallet));
        if (res.watchonly_wallet) created_wallets.push_back(std::move(res.watchonly_wallet));
        if (res.solvables_wallet) created_wallets.push_back(std::move(res.solvables_wallet));

        // Get the directories to remove after unloading
        for (std::shared_ptr<CWallet>& w : created_wallets) {
            wallet_dirs.emplace(fs::PathFromString(w->GetDatabase().Filename()).parent_path());
        }

        // Unload the wallets
        for (std::shared_ptr<CWallet>& w : created_wallets) {
            if (w->HaveChain()) {
                // Unloading for wallets that were loaded for normal use
                if (!RemoveWallet(context, w, /*load_on_start=*/false)) {
                    error += _("\nUnable to cleanup failed migration");
                    return util::Error{error};
                }
                UnloadWallet(std::move(w));
            } else {
                // Unloading for wallets in local context
                assert(w.use_count() == 1);
                w.reset();
            }
        }

        // Delete the wallet directories
        for (const fs::path& dir : wallet_dirs) {
            fs::remove_all(dir);
        }

        // Restore the backup
        DatabaseStatus status;
        std::vector<bilingual_str> warnings;
        if (!RestoreWallet(context, temp_backup_location, wallet_name, /*load_on_start=*/std::nullopt, status, error, warnings)) {
            error += _("\nUnable to restore backup of wallet.");
            return util::Error{error};
        }

        // Move the backup to the wallet dir
        fs::copy_file(temp_backup_location, backup_path, fs::copy_options::none);
        fs::remove(temp_backup_location);

        return util::Error{error};
    }
    return res;
}

void CWallet::CacheNewScriptPubKeys(const std::set<CScript>& spks, ScriptPubKeyMan* spkm)
{
    for (const auto& script : spks) {
        m_cached_spks[script].push_back(spkm);
    }
}

void CWallet::TopUpCallback(const std::set<CScript>& spks, ScriptPubKeyMan* spkm)
{
    // Update scriptPubKey cache
    CacheNewScriptPubKeys(spks, spkm);
}
} // namespace wallet
