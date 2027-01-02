// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#include <chainparams.h>
#include <core_io.h>
#include <crypto/sha256.h>
#include <key_io.h>
#include <pq/pq_script.h>
#include <pqct/address.h>
#include <rpc/util.h>
#include <support/cleanse.h>
#include <univalue.h>
#include <util/chaintype.h>
#include <util/strencodings.h>
#include <wallet/coincontrol.h>
#include <wallet/receive.h>
#include <wallet/rpc/util.h>
#include <wallet/spend.h>
#include <wallet/wallet.h>

#include <limits>
#include <set>

namespace wallet {

static bool PQActiveForWallet(const CWallet& wallet, int& height, int& activation)
{
    height = wallet.GetLastBlockHeight();
    activation = Params().GetConsensus().nPQActivationHeight;
    return Params().GetChainType() == ChainType::RCPUREGTEST || height >= activation;
}

static std::string PQGenerateError(const CWallet& wallet)
{
    if (wallet.IsPQRescanPending()) {
        return "PQ recovery rescan is pending; wait for it to complete and retry";
    }
    return "Unable to generate PQ key; unlock the wallet and retry";
}

static int PQCTEffectiveActivationHeight()
{
    const auto& consensus = Params().GetConsensus();
    return consensus.nPQCTActivationHeight < consensus.nPQCTV5ActivationHeight
        ? consensus.nPQCTActivationHeight
        : consensus.nPQCTV5ActivationHeight;
}

static bool PQCTActiveForWallet(const CWallet& wallet, int& height, int& activation)
{
    height = wallet.GetLastBlockHeight();
    activation = PQCTEffectiveActivationHeight();
    return Params().GetChainType() == ChainType::RCPUREGTEST || height >= activation;
}

static std::string PQCTNotActiveMessage(int activation, int height)
{
    if (activation == std::numeric_limits<int>::max()) {
        return "PQ CT is not scheduled on this chain";
    }
    return strprintf("PQ CT is not active until block %d (current height %d)", activation, height);
}

RPCHelpMan getpqaddress()
{
    return RPCHelpMan{
        "getpqaddress",
        "Returns a wallet-custodied ML-DSA-65 PQ P2WSH receive address.\n"
        "With no arguments, returns the legacy index-0 address, creating it on first use.\n",
        {
            {"index", RPCArg::Type::NUM, RPCArg::Default{-1}, "Return the address at this index instead of the default."},
            {"new", RPCArg::Type::BOOL, RPCArg::Default{false}, "Allocate a new external receive address."},
        },
        RPCResult{RPCResult::Type::STR, "address", "The PQ P2WSH address"},
        RPCExamples{HelpExampleCli("getpqaddress", "") + HelpExampleCli("getpqaddress", "new=true") + HelpExampleRpc("getpqaddress", "")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const std::shared_ptr<CWallet> wallet = GetWalletForJSONRPCRequest(request);
            if (!wallet) return UniValue::VNULL;
            LOCK(wallet->cs_wallet);
            int height{0};
            int activation{0};
            if (!PQActiveForWallet(*wallet, height, activation)) {
                throw JSONRPCError(RPC_WALLET_ERROR,
                    strprintf("PQ is not active until block %d (current height %d)", activation, height));
            }
            const int index = self.Arg<int>(0);
            const bool make_new = self.Arg<bool>(1);
            if (index >= 0 && make_new) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "index and new=true cannot be used together");
            }
            if (make_new) {
                std::string address;
                if (!wallet->GenerateNextPQKey(0, address)) {
                    throw JSONRPCError(RPC_WALLET_ERROR, PQGenerateError(*wallet));
                }
                return address;
            }
            if (index >= 0) {
                if (!wallet->HasPQKey(static_cast<uint32_t>(index))) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Unknown PQ address index");
                }
                return wallet->GetPQAddress(static_cast<uint32_t>(index));
            }
            if (!wallet->HasPQKey() && !wallet->GeneratePQKey()) {
                throw JSONRPCError(RPC_WALLET_ERROR, "Unable to generate PQ key; unlock the wallet and retry");
            }
            return wallet->GetPQAddress();
        },
    };
}

RPCHelpMan getpqctaddress()
{
    return RPCHelpMan{
        "getpqctaddress",
        "Returns a wallet-custodied PQ CT v2 receive address, creating the ML-KEM note key on first use.\n",
        {
            {"index", RPCArg::Type::NUM, RPCArg::Default{-1}, "Return the PQ CT address at this index."},
            {"new", RPCArg::Type::BOOL, RPCArg::Default{false}, "Allocate a new external PQ address and return its PQ CT address."},
        },
        RPCResult{RPCResult::Type::STR, "address", "The PQ CT v2 address"},
        RPCExamples{HelpExampleCli("getpqctaddress", "") + HelpExampleCli("getpqctaddress", "new=true") + HelpExampleRpc("getpqctaddress", "")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const std::shared_ptr<CWallet> wallet = GetWalletForJSONRPCRequest(request);
            if (!wallet) return UniValue::VNULL;
            LOCK(wallet->cs_wallet);
            int height{0};
            int activation{0};
            if (!PQCTActiveForWallet(*wallet, height, activation)) {
                throw JSONRPCError(RPC_WALLET_ERROR, PQCTNotActiveMessage(activation, height));
            }
            const int index = self.Arg<int>(0);
            const bool make_new = self.Arg<bool>(1);
            if (index >= 0 && make_new) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "index and new=true cannot be used together");
            }
            if (make_new) {
                std::string address;
                if (!wallet->GenerateNextPQKey(0, address)) {
                    throw JSONRPCError(RPC_WALLET_ERROR, PQGenerateError(*wallet));
                }
                const uint32_t next_index = wallet->GetPQNextExternalIndex() - 1;
                if (!wallet->HasPQCTKey(next_index)) {
                    throw JSONRPCError(RPC_WALLET_ERROR, "Unable to generate PQ CT note key; unlock the wallet and retry");
                }
                return wallet->GetPQCTAddress(next_index);
            }
            if (index >= 0) {
                if (!wallet->HasPQCTKey(static_cast<uint32_t>(index))) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Unknown PQ CT address index");
                }
                return wallet->GetPQCTAddress(static_cast<uint32_t>(index));
            }
            if (!wallet->HasPQKey() && !wallet->GeneratePQKey()) {
                throw JSONRPCError(RPC_WALLET_ERROR, "Unable to generate PQ key; unlock the wallet and retry");
            }
            if (!wallet->HasPQCTKey() && !wallet->GeneratePQCTNoteKey()) {
                throw JSONRPCError(RPC_WALLET_ERROR, "Unable to generate PQ CT note key; unlock the wallet and retry");
            }
            return wallet->GetPQCTAddress();
        },
    };
}

RPCHelpMan getpqctbalance()
{
    return RPCHelpMan{
        "getpqctbalance",
        "Returns the total known, unspent PQ CT v4 balance held by this wallet.\n",
        {},
        RPCResult{RPCResult::Type::STR_AMOUNT, "amount", "The total PQ CT balance"},
        RPCExamples{HelpExampleCli("getpqctbalance", "") + HelpExampleRpc("getpqctbalance", "")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const std::shared_ptr<CWallet> wallet = GetWalletForJSONRPCRequest(request);
            if (!wallet) return UniValue::VNULL;
            LOCK(wallet->cs_wallet);
            return ValueFromAmount(GetPqctBalance(*wallet));
        },
    };
}

RPCHelpMan listpqctunspent()
{
    return RPCHelpMan{
        "listpqctunspent",
        "Returns wallet-owned, unspent PQ CT v4 outputs with decrypted amounts.\n",
        {},
        RPCResult{
            RPCResult::Type::ARR, "", "",
            {
                {RPCResult::Type::OBJ, "", "",
                {
                    {RPCResult::Type::STR_HEX, "txid", "the transaction id"},
                    {RPCResult::Type::NUM, "vout", "the vout value"},
                    {RPCResult::Type::STR_AMOUNT, "amount", "the transaction output amount"},
                    {RPCResult::Type::NUM, "confirmations", "the number of confirmations"},
                    {RPCResult::Type::BOOL, "spendable", "whether the wallet has the keys to spend this output"},
                }},
            }
        },
        RPCExamples{HelpExampleCli("listpqctunspent", "") + HelpExampleRpc("listpqctunspent", "")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const std::shared_ptr<CWallet> wallet = GetWalletForJSONRPCRequest(request);
            if (!wallet) return UniValue::VNULL;
            LOCK(wallet->cs_wallet);
            if (wallet->IsCrypted() && wallet->IsLocked()) {
                throw JSONRPCError(RPC_WALLET_UNLOCK_NEEDED, "Wallet is locked.");
            }

            UniValue result(UniValue::VARR);
            for (const auto& entry : wallet->mapWallet) {
                const CWalletTx& wtx = entry.second;
                const int confirmations = wallet->GetTxDepthInMainChain(wtx);
                if (confirmations < 0) continue;
                for (uint32_t i = 0; i < wtx.tx->vout.size(); ++i) {
                    const CTxOut& output = wtx.tx->vout[i];
                    const bool is_confidential = output.nValue.IsPqctCommitment();
                    const bool is_deposit = output.nValue.IsExplicit() &&
                        output.vchRangeproof.empty() && output.nNonce.IsNull() &&
                        wallet->IsPQCTScript(output.scriptPubKey);
                    if (!is_confidential && !is_deposit) continue;
                    if (!(wallet->IsMine(output) & ISMINE_SPENDABLE)) continue;
                    const COutPoint outpoint(Txid::FromUint256(entry.first), i);
                    if (wallet->IsSpent(outpoint) || wallet->IsLockedCoin(outpoint)) continue;
                    CAmount value = 0;
                    uint256 blind;
                    if (!UnblindConfidentialOutput(*wallet, output, value, blind)) continue;
                    UniValue item(UniValue::VOBJ);
                    item.pushKV("txid", wtx.GetHash().ToString());
                    item.pushKV("vout", static_cast<uint64_t>(i));
                    item.pushKV("amount", ValueFromAmount(value));
                    item.pushKV("confirmations", confirmations);
                    item.pushKV("spendable", true);
                    result.push_back(std::move(item));
                }
            }
            return result;
        },
    };
}

RPCHelpMan depositpqct()
{
    return RPCHelpMan{
        "depositpqct",
        "Converts transparent wallet funds into an explicit public deposit output for a PQ CT address. WARNING: v4 transactions have no withdrawal path to transparent outputs; use v5 withdrawpqct for an exit.\n",
        {
            {"amount", RPCArg::Type::AMOUNT, RPCArg::Optional::NO, "The public deposit amount."},
            {"address", RPCArg::Type::STR, RPCArg::Default{""}, "The destination PQ CT address; defaults to this wallet's address."},
        },
        RPCResult{RPCResult::Type::STR_HEX, "txid", "The transaction id"},
        RPCExamples{HelpExampleCli("depositpqct", "1.0") + HelpExampleRpc("depositpqct", "1.0")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const std::shared_ptr<CWallet> wallet = GetWalletForJSONRPCRequest(request);
            if (!wallet) return UniValue::VNULL;
            const CAmount amount = AmountFromValue(request.params[0]);
            if (amount <= 0) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Deposit amount must be positive");
            }

            {
                LOCK(wallet->cs_wallet);
                int height{0};
                int activation{0};
                if (!PQCTActiveForWallet(*wallet, height, activation)) {
                    throw JSONRPCError(RPC_WALLET_ERROR, PQCTNotActiveMessage(activation, height));
                }
            }

            std::string address;
            if (request.params.size() > 1 && !request.params[1].isNull()) {
                address = request.params[1].get_str();
            } else {
                address = wallet->GetPQCTAddress();
            }
            pqct::PqctAddress pqct_address;
            if (!pqct::DecodePqctAddressString(address, pqct_address)) {
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid PQ CT address");
            }
            const std::vector<unsigned char> script_bytes =
                pqct::SerializePqctScriptPubKey(pqct_address);
            const CScript script(script_bytes.begin(), script_bytes.end());

            LOCK(wallet->cs_wallet);
            CCoinControl coin_control;
            const CRecipient recipient{CNoDestination{}, amount, false, script};
            auto created = CreateTransaction(*wallet, {recipient}, std::nullopt,
                                             coin_control, /*sign=*/true);
            if (!created) {
                throw JSONRPCError(RPC_WALLET_ERROR, util::ErrorString(created).original);
            }
            if (auto error = wallet->CommitTransaction(created->tx, {}, {}); error) {
                throw JSONRPCError(RPC_WALLET_ERROR,
                                   "Broadcast failed: " + error->original);
            }
            return created->tx->GetHash().ToString();
        },
    };
}

RPCHelpMan sendpqct()
{
    return RPCHelpMan{
        "sendpqct",
        "Builds, proves, signs and broadcasts a PQ CT v4/v5 private transfer. Use withdrawpqct for a v5 exit to a transparent address.\n",
        {
            {"address", RPCArg::Type::STR, RPCArg::Optional::NO, "The PQ CT v2 destination address."},
            {"amount", RPCArg::Type::AMOUNT, RPCArg::Optional::NO, "The amount to send."},
            {"fee", RPCArg::Type::AMOUNT, RPCArg::Optional::NO, "The public PQ CT fee."},
        },
        RPCResult{RPCResult::Type::STR, "txid", "The transaction id"},
        RPCExamples{HelpExampleCli("sendpqct", "\"pqct1...\" 1.0 0.00001") + HelpExampleRpc("sendpqct", "\"pqct1...\", 1.0, 0.00001")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const std::shared_ptr<CWallet> wallet = GetWalletForJSONRPCRequest(request);
            if (!wallet) return UniValue::VNULL;
            const std::string address = request.params[0].get_str();
            const CAmount amount = AmountFromValue(request.params[1]);
            const CAmount fee = AmountFromValue(request.params[2]);

            LOCK(wallet->cs_wallet);
            const int height = wallet->GetLastBlockHeight();
            const int activation = PQCTEffectiveActivationHeight();
            if (height + 1 < activation) {
                throw JSONRPCError(RPC_WALLET_ERROR, PQCTNotActiveMessage(activation, height));
            }
            const bool use_v5 = height + 1 >= Params().GetConsensus().nPQCTV5ActivationHeight;

            CTransactionRef tx;
            CAmount change{0};
            std::string error;
            if (!wallet->CreatePqctTransaction(address, amount, fee, tx, change, error, use_v5)) {
                throw JSONRPCError(RPC_WALLET_ERROR, error);
            }
            if (auto commit_error = wallet->CommitTransaction(tx, {}, {}); commit_error) {
                throw JSONRPCError(RPC_WALLET_ERROR, "Broadcast failed: " + commit_error->original);
            }
            return tx->GetHash().ToString();
        },
    };
}

RPCHelpMan withdrawpqct()
{
    return RPCHelpMan{
        "withdrawpqct",
        "Builds, proves, signs and broadcasts a PQ CT v5 withdraw/exit transaction to a transparent address. The transparent output amount is public and this transaction is not private on the transparent side.\n",
        {
            {"address", RPCArg::Type::STR, RPCArg::Optional::NO, "The transparent destination address."},
            {"amount", RPCArg::Type::AMOUNT, RPCArg::Optional::NO, "The amount to withdraw."},
            {"fee", RPCArg::Type::AMOUNT, RPCArg::Optional::NO, "The public PQ CT fee."},
        },
        RPCResult{RPCResult::Type::STR_HEX, "txid", "The transaction id"},
        RPCExamples{HelpExampleCli("withdrawpqct", "\"bcrt1...\" 1.0 0.00001") + HelpExampleRpc("withdrawpqct", "\"bcrt1...\", 1.0, 0.00001")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const std::shared_ptr<CWallet> wallet = GetWalletForJSONRPCRequest(request);
            if (!wallet) return UniValue::VNULL;
            const std::string address = request.params[0].get_str();
            const CAmount amount = AmountFromValue(request.params[1]);
            const CAmount fee = AmountFromValue(request.params[2]);

            const CTxDestination dest = DecodeDestination(address);
            if (!IsValidDestination(dest)) {
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid address");
            }
            if (std::holds_alternative<WitnessV1Taproot>(dest) ||
                std::holds_alternative<PubKeyDestination>(dest)) {
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY,
                    "Withdraw destination cannot be a P2TR/P2PK output after PQ activation");
            }

            LOCK(wallet->cs_wallet);
            const int height = wallet->GetLastBlockHeight();
            const auto& consensus = Params().GetConsensus();
            if (height + 1 >= consensus.nECDSASunsetHeight &&
                (std::holds_alternative<PKHash>(dest) ||
                 std::holds_alternative<WitnessV0KeyHash>(dest))) {
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY,
                    "Withdraw destination cannot be an ECDSA-only output after the ECDSA sunset height");
            }
            const int activation = consensus.nPQCTV5ActivationHeight;
            if (height + 1 < activation) {
                throw JSONRPCError(RPC_WALLET_ERROR,
                    activation == std::numeric_limits<int>::max()
                        ? "PQ CT v5 is not scheduled on this chain"
                        : strprintf("PQ CT v5 is not active until block %d (current height %d)", activation, height));
            }

            CTransactionRef tx;
            CAmount change{0};
            std::string error;
            if (!wallet->CreatePqctTransaction(address, amount, fee, tx, change, error,
                                               /*use_v5=*/true, /*withdraw=*/true)) {
                throw JSONRPCError(RPC_WALLET_ERROR, error);
            }
            if (auto commit_error = wallet->CommitTransaction(tx, {}, {}); commit_error) {
                throw JSONRPCError(RPC_WALLET_ERROR, "Broadcast failed: " + commit_error->original);
            }
            return tx->GetHash().ToString();
        },
    };
}

RPCHelpMan getpqinfo()
{
    return RPCHelpMan{
        "getpqinfo",
        "Returns PQ wallet custody status without exposing secret material.\n",
        {},
        RPCResult{RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::BOOL, "has_key", "whether a PQ key is stored"},
                {RPCResult::Type::STR, "address", /*optional=*/true, "PQ P2WSH address, if a key exists"},
                {RPCResult::Type::NUM, "activation_height", "PQ activation height"},
                {RPCResult::Type::NUM, "height", "current wallet height"},
                {RPCResult::Type::BOOL, "activated", "whether PQ is active for this chain at the current height"},
                {RPCResult::Type::NUM, "created_height", /*optional=*/true, "height at which the key was created"},
                {RPCResult::Type::BOOL, "encrypted", "whether the stored secret is encrypted"},
                {RPCResult::Type::BOOL, "has_seed", "whether a deterministic PQ recovery seed is stored"},
                {RPCResult::Type::BOOL, "pq_rescan_pending", "whether a seed-expansion recovery rescan is still pending"},
                {RPCResult::Type::BOOL, "seed_legacy_keys", "whether legacy PQ keys existed before the seed was established"},
                {RPCResult::Type::BOOL, "has_pqct_key", "whether an ML-KEM note key is stored"},
                {RPCResult::Type::STR, "pqct_address", /*optional=*/true, "PQ CT v2 receive address, if a note key exists"},
                {RPCResult::Type::NUM, "pqct_activation_height", "Effective PQCT activation height, the earlier of v4 and v5 (INT_MAX means not scheduled)"},
                {RPCResult::Type::BOOL, "pqct_activated", "whether PQ CT is active for this chain at the current height"},
                {RPCResult::Type::NUM, "pqct_v5_activation_height", "PQ CT v5 transaction-format activation height (INT_MAX means not scheduled)"},
                {RPCResult::Type::BOOL, "pqct_v5_scheduled", "whether the v5 transaction format has a scheduled activation height on this chain"},
                {RPCResult::Type::BOOL, "pqct_v5_activated", "whether the v5 transaction format is required for the next block"},
                {RPCResult::Type::NUM, "next_external", "next external PQ address index"},
                {RPCResult::Type::NUM, "next_internal", "next internal PQ address index"},
                {RPCResult::Type::ARR, "addresses", "allocated or used wallet PQ addresses",
                    {
                        {RPCResult::Type::OBJ, "", "",
                            {
                                {RPCResult::Type::NUM, "index", "address index"},
                                {RPCResult::Type::NUM, "purpose", "0=receive, 1=change"},
                                {RPCResult::Type::BOOL, "used", "whether an output for this address appears in wallet transactions"},
                                {RPCResult::Type::STR, "address", "PQ P2WSH address"},
                                {RPCResult::Type::STR, "pqct_address", /*optional=*/true, "PQ CT v2 address"},
                                {RPCResult::Type::NUM, "created_height", "creation height"},
                            }},
                    }},
            }},
        RPCExamples{HelpExampleCli("getpqinfo", "") + HelpExampleRpc("getpqinfo", "")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const std::shared_ptr<CWallet> wallet = GetWalletForJSONRPCRequest(request);
            if (!wallet) return UniValue::VNULL;
            LOCK(wallet->cs_wallet);
            int height{0};
            int activation{0};
            int pqct_height{0};
            int pqct_activation{0};
            const bool active = PQActiveForWallet(*wallet, height, activation);
            const bool pqct_active = PQCTActiveForWallet(*wallet, pqct_height, pqct_activation);
            const int pqct_v5_activation = Params().GetConsensus().nPQCTV5ActivationHeight;
            const bool pqct_v5_scheduled = pqct_v5_activation != std::numeric_limits<int>::max();
            const bool pqct_v5_active = pqct_height + 1 >= pqct_v5_activation;
            UniValue result{UniValue::VOBJ};
            result.pushKV("has_key", wallet->HasPQKey());
            result.pushKV("activation_height", activation);
            result.pushKV("height", height);
            result.pushKV("activated", active);
            result.pushKV("encrypted", wallet->IsCrypted());
            result.pushKV("has_seed", wallet->HasPQSeed());
            result.pushKV("pq_rescan_pending", wallet->IsPQRescanPending());
            result.pushKV("seed_legacy_keys", wallet->HasPQSeedLegacyKeys());
            result.pushKV("has_pqct_key", wallet->HasPQCTKey());
            result.pushKV("pqct_activation_height", pqct_activation);
            result.pushKV("pqct_activated", pqct_active);
            result.pushKV("pqct_v5_activation_height", pqct_v5_activation);
            result.pushKV("pqct_v5_scheduled", pqct_v5_scheduled);
            result.pushKV("pqct_v5_activated", pqct_v5_active);
            const uint32_t next_external = wallet->GetPQNextExternalIndex();
            const uint32_t next_internal = wallet->GetPQNextInternalIndex();
            const std::set<uint32_t> used_indexes = wallet->GetPQUsedIndexes();
            result.pushKV("next_external", next_external);
            result.pushKV("next_internal", next_internal);
            UniValue addresses(UniValue::VARR);
            for (const uint32_t index : wallet->GetPQAddressIndexes()) {
                const bool allocated = index == 0 ||
                    (index < 1000 && index < next_external) ||
                    (index >= 1000 && index < next_internal);
                if (!allocated && used_indexes.count(index) == 0) continue;
                UniValue entry(UniValue::VOBJ);
                entry.pushKV("index", index);
                entry.pushKV("purpose", index >= 1000 ? 1 : 0);
                entry.pushKV("used", used_indexes.count(index) != 0);
                entry.pushKV("address", wallet->GetPQAddress(index));
                if (wallet->HasPQCTKey(index)) entry.pushKV("pqct_address", wallet->GetPQCTAddress(index));
                entry.pushKV("created_height", wallet->GetPQKeyCreatedHeight(index));
                addresses.push_back(entry);
            }
            result.pushKV("addresses", addresses);
            if (wallet->HasPQKey()) {
                result.pushKV("address", wallet->GetPQAddress());
                result.pushKV("created_height", wallet->GetPQKeyCreatedHeight());
            }
            if (wallet->HasPQCTKey()) {
                result.pushKV("pqct_address", wallet->GetPQCTAddress());
            }
            return result;
        },
    };
}

RPCHelpMan createpqmultisig()
{
    return RPCHelpMan{
        "createpqmultisig",
        "Creates a transparent PQ M-of-N witness script and P2WSH address.\n",
        {
            {"required", RPCArg::Type::NUM, RPCArg::Optional::NO, "Number of required signatures."},
            {"pubkeys", RPCArg::Type::ARR, RPCArg::Optional::NO, "ML-DSA-65 public keys, hex encoded.",
                {
                    {"pubkey", RPCArg::Type::STR_HEX, RPCArg::Optional::OMITTED, "ML-DSA-65 public key"},
                }},
        },
        RPCResult{RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::STR, "address", "P2WSH address"},
                {RPCResult::Type::STR_HEX, "witnessScript", "witnessScript hex"},
                {RPCResult::Type::STR_HEX, "scriptPubKey", "scriptPubKey hex"},
                {RPCResult::Type::NUM, "required", "required signatures"},
                {RPCResult::Type::NUM, "total", "total keys"},
            }},
        RPCExamples{HelpExampleCli("createpqmultisig", "2 \"pubkey1\" \"pubkey2\" \"pubkey3\"")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const int required = self.Arg<int>(0);
            const UniValue pubkeys = request.params[1].get_array();
            const int total = pubkeys.size();
            if (total < 1 || total > static_cast<int>(pq::PQ_MULTISIG_MAX_KEYS)) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "total must be between 1 and 5");
            }
            if (required < 1 || required > total || required > 3) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "required must be between 1 and min(total, 3)");
            }
            std::vector<uint256> hashes;
            std::set<uint256> unique;
            for (size_t i = 0; i < pubkeys.size(); ++i) {
                const std::vector<unsigned char> pubkey = ParseHex(pubkeys[i].get_str());
                if (pubkey.size() != pq::MLDSA65_PUBKEY_SIZE) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "public key must be exactly 1952 bytes");
                }
                uint256 hash;
                CSHA256().Write(pubkey.data(), pubkey.size()).Finalize(hash.begin());
                if (!unique.insert(hash).second) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "duplicate public key");
                }
                hashes.push_back(hash);
            }
            const CScript witness_script = pq::BuildPQMultisigWitnessScript(required, hashes);
            if (witness_script.empty()) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "could not build PQ multisig witness script");
            }
            uint256 witness_hash;
            CSHA256().Write(witness_script.data(), witness_script.size()).Finalize(witness_hash.begin());
            const std::string address = EncodeDestination(WitnessV0ScriptHash(witness_hash));
            const CScript script_pub_key = CScript() << OP_0 << ToByteVector(witness_hash);
            UniValue result(UniValue::VOBJ);
            result.pushKV("address", address);
            result.pushKV("witnessScript", HexStr(witness_script));
            result.pushKV("scriptPubKey", HexStr(script_pub_key));
            result.pushKV("required", required);
            result.pushKV("total", total);
            return result;
        },
    };
}

RPCHelpMan getpqpubkey()
{
    return RPCHelpMan{
        "getpqpubkey",
        "Returns the ML-DSA-65 public key for a wallet PQ address index.\n",
        {
            {"index", RPCArg::Type::NUM, RPCArg::Default{0}, "PQ address index"},
        },
        RPCResult{RPCResult::Type::STR_HEX, "pubkey", "ML-DSA-65 public key"},
        RPCExamples{HelpExampleCli("getpqpubkey", "0")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const std::shared_ptr<CWallet> wallet = GetWalletForJSONRPCRequest(request);
            if (!wallet) return UniValue::VNULL;
            std::vector<unsigned char> pubkey;
            if (!wallet->GetPQPublicKey(static_cast<uint32_t>(self.Arg<int>(0)), pubkey)) {
                throw JSONRPCError(RPC_WALLET_ERROR, "PQ public key not found");
            }
            return HexStr(pubkey);
        },
    };
}

RPCHelpMan dumppqseed()
{
    return RPCHelpMan{
        "dumppqseed",
        "Returns the wallet's 32-byte deterministic PQ recovery seed as 64 hex characters.\n"
        "The seed regenerates PQ keys created after the seed was established. If legacy_keys is true, keys created before the seed are not recoverable from it; keep a wallet.dat backup made after the seed was created. Keep the seed offline; anyone with it can spend seed-derived PQ funds.\n",
        {},
        RPCResult{RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::STR_HEX, "seed", "32-byte PQ recovery seed, 64 hex characters"},
                {RPCResult::Type::BOOL, "legacy_keys", "whether independently generated PQ keys predated this seed"},
                {RPCResult::Type::BOOL, "backup_required", "whether a wallet.dat backup is required in addition to the seed"},
                {RPCResult::Type::STR, "warning", "coverage and storage warning"},
            }},
        RPCExamples{HelpExampleCli("dumppqseed", "")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const std::shared_ptr<CWallet> wallet = GetWalletForJSONRPCRequest(request);
            if (!wallet) return UniValue::VNULL;
            LOCK(wallet->cs_wallet);
            if (wallet->IsCrypted() && wallet->IsLocked()) {
                throw JSONRPCError(RPC_WALLET_UNLOCK_NEEDED, "Error: Please enter the wallet passphrase with walletpassphrase first.");
            }
            if (!wallet->HasPQSeed()) {
                throw JSONRPCError(RPC_WALLET_ERROR, "No PQ recovery seed exists in this wallet; generate a new PQ address first");
            }
            std::vector<unsigned char> seed;
            if (!wallet->GetPQSeed(seed)) {
                throw JSONRPCError(RPC_WALLET_ERROR, "PQ recovery seed is not available");
            }
            const bool legacy = wallet->HasPQSeedLegacyKeys();
            UniValue result(UniValue::VOBJ);
            result.pushKV("seed", HexStr(seed));
            result.pushKV("legacy_keys", legacy);
            result.pushKV("backup_required", legacy);
            result.pushKV("warning", legacy
                ? "This seed does not reconstruct legacy PQ keys created before the seed. Keep the wallet.dat backup made after the seed was created."
                : "Store the seed offline. Anyone with it can spend seed-derived PQ funds.");
            memory_cleanse(seed.data(), seed.size());
            return result;
        },
    };
}

RPCHelpMan importpqseed()
{
    return RPCHelpMan{
        "importpqseed",
        "Imports a 32-byte deterministic PQ recovery seed and derives all missing PQ keys.\n"
        "This is intended for recovering a seed-based wallet. By default the wallet is rescanned so historic outputs on the derived addresses become visible. Existing keys created before the seed are not derivable from the seed and still require a wallet backup.\n",
        {
            {"seed", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "32-byte PQ recovery seed, 64 hex characters"},
            {"rescan", RPCArg::Type::BOOL, RPCArg::Default{true}, "Rescan the chain after importing to find historic outputs"},
        },
        RPCResult{RPCResult::Type::BOOL, "", "true when the seed was imported and missing PQ keys were derived"},
        RPCExamples{HelpExampleCli("importpqseed", "\"<64-hex-seed>\"")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const std::shared_ptr<CWallet> wallet = GetWalletForJSONRPCRequest(request);
            if (!wallet) return UniValue::VNULL;
            const std::string seed_hex = self.Arg<std::string>(0);
            if (seed_hex.size() != 64 || !IsHex(seed_hex)) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "seed must be exactly 64 hex characters");
            }
            std::vector<unsigned char> seed = ParseHex(seed_hex);
            std::string error;
            const bool imported = wallet->ImportPQSeed(seed, error);
            memory_cleanse(seed.data(), seed.size());
            if (!imported) {
                throw JSONRPCError(RPC_WALLET_ERROR, error);
            }
            if (self.Arg<bool>(1)) {
                if (!wallet->RescanPQSeedKeysIfNeeded()) {
                    throw JSONRPCError(RPC_WALLET_ERROR,
                        "PQ recovery seed was imported, but the recovery rescan did not complete; "
                        "it remains pending and will be retried. A non-pruned, fully synced node is required.");
                }
            }
            return true;
        },
    };
}

RPCHelpMan importpqmultisig()
{
    return RPCHelpMan{
        "importpqmultisig",
        "Imports a transparent PQ M-of-N witness script for spending or watch-only monitoring.\n",
        {
            {"witnessScript", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Witness script hex"},
        },
        RPCResult{RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::STR, "address", "P2WSH address"},
                {RPCResult::Type::STR_HEX, "witnessScript", "witnessScript hex"},
                {RPCResult::Type::STR_HEX, "scriptPubKey", "scriptPubKey hex"},
                {RPCResult::Type::BOOL, "spendable", "whether this wallet holds a matching private key"},
            }},
        RPCExamples{HelpExampleCli("importpqmultisig", "\"witnessscript\"")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const std::shared_ptr<CWallet> wallet = GetWalletForJSONRPCRequest(request);
            if (!wallet) return UniValue::VNULL;
            const std::vector<unsigned char> script_bytes = ParseHex(self.Arg<std::string>(0));
            const CScript witness_script(script_bytes.begin(), script_bytes.end());
            std::string error;
            if (!wallet->ImportPQMultisig(witness_script, error)) {
                throw JSONRPCError(RPC_WALLET_ERROR, error);
            }
            const CScript script_pub_key = wallet->GetPQMultisigScriptPubKey(witness_script);
            UniValue result(UniValue::VOBJ);
            result.pushKV("address", wallet->GetPQMultisigAddress(witness_script));
            result.pushKV("witnessScript", HexStr(witness_script));
            result.pushKV("scriptPubKey", HexStr(script_pub_key));
            result.pushKV("spendable", wallet->CanSpendPQMultisig(witness_script));
            return result;
        },
    };
}

} // namespace wallet
