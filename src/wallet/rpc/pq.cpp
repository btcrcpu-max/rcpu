// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#include <chainparams.h>
#include <rpc/util.h>
#include <univalue.h>
#include <util/chaintype.h>
#include <wallet/rpc/util.h>
#include <wallet/wallet.h>

namespace wallet {

static bool PQActiveForWallet(const CWallet& wallet, int& height, int& activation)
{
    height = wallet.GetLastBlockHeight();
    activation = Params().GetConsensus().nPQActivationHeight;
    return Params().GetChainType() == ChainType::RCPUREGTEST || height >= activation;
}

static bool PQCTActiveForWallet(const CWallet& wallet, int& height, int& activation)
{
    height = wallet.GetLastBlockHeight();
    activation = Params().GetConsensus().nPQCTActivationHeight;
    return Params().GetChainType() == ChainType::RCPUREGTEST || height >= activation;
}

RPCHelpMan getpqaddress()
{
    return RPCHelpMan{
        "getpqaddress",
        "Returns this wallet's ML-DSA-65 PQ P2WSH receive address, creating the wallet-custodied key on first use.\n",
        {},
        RPCResult{RPCResult::Type::STR, "address", "The PQ P2WSH address"},
        RPCExamples{HelpExampleCli("getpqaddress", "") + HelpExampleRpc("getpqaddress", "")},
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
        "Returns this wallet's PQ CT v2 receive address, creating the wallet-custodied ML-KEM note key on first use.\n",
        {},
        RPCResult{RPCResult::Type::STR, "address", "The PQ CT v2 address"},
        RPCExamples{HelpExampleCli("getpqctaddress", "") + HelpExampleRpc("getpqctaddress", "")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const std::shared_ptr<CWallet> wallet = GetWalletForJSONRPCRequest(request);
            if (!wallet) return UniValue::VNULL;
            LOCK(wallet->cs_wallet);
            int height{0};
            int activation{0};
            if (!PQCTActiveForWallet(*wallet, height, activation)) {
                throw JSONRPCError(RPC_WALLET_ERROR,
                    strprintf("PQ CT is not active until block %d (current height %d)", activation, height));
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
                {RPCResult::Type::BOOL, "has_pqct_key", "whether an ML-KEM note key is stored"},
                {RPCResult::Type::STR, "pqct_address", /*optional=*/true, "PQ CT v2 receive address, if a note key exists"},
                {RPCResult::Type::NUM, "pqct_activation_height", "PQ CT activation height"},
                {RPCResult::Type::BOOL, "pqct_activated", "whether PQ CT is active for this chain at the current height"},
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
            UniValue result{UniValue::VOBJ};
            result.pushKV("has_key", wallet->HasPQKey());
            result.pushKV("activation_height", activation);
            result.pushKV("height", height);
            result.pushKV("activated", active);
            result.pushKV("encrypted", wallet->IsCrypted());
            result.pushKV("has_pqct_key", wallet->HasPQCTKey());
            result.pushKV("pqct_activation_height", pqct_activation);
            result.pushKV("pqct_activated", pqct_active);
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

} // namespace wallet
