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
            }},
        RPCExamples{HelpExampleCli("getpqinfo", "") + HelpExampleRpc("getpqinfo", "")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const std::shared_ptr<CWallet> wallet = GetWalletForJSONRPCRequest(request);
            if (!wallet) return UniValue::VNULL;
            LOCK(wallet->cs_wallet);
            int height{0};
            int activation{0};
            const bool active = PQActiveForWallet(*wallet, height, activation);
            UniValue result{UniValue::VOBJ};
            result.pushKV("has_key", wallet->HasPQKey());
            result.pushKV("activation_height", activation);
            result.pushKV("height", height);
            result.pushKV("activated", active);
            result.pushKV("encrypted", wallet->IsCrypted());
            if (wallet->HasPQKey()) {
                result.pushKV("address", wallet->GetPQAddress());
                result.pushKV("created_height", wallet->GetPQKeyCreatedHeight());
            }
            return result;
        },
    };
}

} // namespace wallet
