// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2021 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_KEY_IO_H
#define BITCOIN_KEY_IO_H

#include <addresstype.h>
#include <chainparams.h>
#include <key.h>
#include <pubkey.h>

#include <string>

CKey DecodeSecret(const std::string& str);
std::string EncodeSecret(const CKey& key);

CExtKey DecodeExtKey(const std::string& str);
std::string EncodeExtKey(const CExtKey& extkey);
CExtPubKey DecodeExtPubKey(const std::string& str);
std::string EncodeExtPubKey(const CExtPubKey& extpubkey);

std::string EncodeDestination(const CTxDestination& dest);
CTxDestination DecodeDestination(const std::string& str);
CTxDestination DecodeDestination(const std::string& str, std::string& error_msg, std::vector<int>* error_locations = nullptr);
bool IsValidDestinationString(const std::string& str);
bool IsValidDestinationString(const std::string& str, const CChainParams& params);

// RCPU CT: confidential addresses ("rcpux1..."). A confidential address
// encodes the witness program of the spend script together with the
// recipient's (compressed) public key used for ECDH blinding (path B),
// so senders never need to ask for a separate blinding key.
//
// Common payload layout (before bech32m conversion):
//   [0]               address version
//   [1..20]           P2WPKH witness program
//   [21..53]          compressed recipient view/blinding public key
//
// Version 0x00 uses the spend key as the view key. Version 0x01 carries an
// independent, legacy unbound view key. Version 0x02 appends a 65-byte compact
// recoverable ECDSA signature by the spend key over a domain-separated hash of
// the spend program and view key. Decoding 0x02 verifies the recovered public
// key hash against the spend program; 0x01 remains supported for compatibility
// and is explicitly reported as unbound.
std::string EncodeConfidentialAddress(const CTxDestination& dest, const CPubKey& pubkey, const CChainParams& params);
std::string EncodeConfidentialAddress(const ConfidentialKeyHash& dest, const CChainParams& params);
bool DecodeConfidentialAddress(const std::string& str, const CChainParams& params, CTxDestination& dest, CPubKey& pubkey, std::string& error_str);
bool IsConfidentialAddress(const std::string& str, const CChainParams& params);

#endif // BITCOIN_KEY_IO_H
