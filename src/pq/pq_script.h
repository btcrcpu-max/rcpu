// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#ifndef RCPU_PQ_SCRIPT_H
#define RCPU_PQ_SCRIPT_H

#include <pq/mldsa65/mldsa65.h>
#include <script/script.h>
#include <span.h>
#include <uint256.h>

namespace pq {

/** Consensus witness layout for OP_CHECKPQCSIG: 80-byte shards. */
inline constexpr size_t PQ_SHARD_SIZE{80};
inline constexpr size_t PQ_PUBKEY_SHARDS{
    (MLDSA65_PUBKEY_SIZE + PQ_SHARD_SIZE - 1) / PQ_SHARD_SIZE};
inline constexpr size_t PQ_SIGNATURE_SHARDS{
    (MLDSA65_SIGNATURE_SIZE + PQ_SHARD_SIZE - 1) / PQ_SHARD_SIZE};
inline constexpr size_t PQ_CHECKPQCSIG_STACK_ITEMS{
    PQ_PUBKEY_SHARDS + PQ_SIGNATURE_SHARDS + 1};
static_assert(PQ_CHECKPQCSIG_STACK_ITEMS == 68,
              "OP_CHECKPQCSIG witness layout must remain 68 stack items");

/** Maximum number of keys in a transparent PQ M-of-N template. */
inline constexpr size_t PQ_MULTISIG_MAX_KEYS{5};
/** Witness stack items contributed by one signer (pubkey + signature shards). */
inline constexpr size_t PQ_MULTISIG_SIGNER_STACK_ITEMS{
    PQ_PUBKEY_SHARDS + PQ_SIGNATURE_SHARDS};
static_assert(PQ_MULTISIG_SIGNER_STACK_ITEMS == 67,
              "OP_CHECKPQMULTISIG signer layout must remain 67 stack items");

/** Parsed transparent PQ M-of-N witness script. */
struct PQMultisigScript
{
    uint8_t m{0};
    uint8_t n{0};
    std::vector<uint256> hashes;
};

/**
 * Build the PQ transparent-output witness template for an ML-DSA-65 pubkey:
 * <SHA256(pubkey)> OP_CHECKPQCSIG.
 *
 * Returns an empty script if the pubkey is not exactly ML-DSA-65 sized.
 */
CScript BuildPQWitnessScript(Span<const unsigned char> pubkey);

/**
 * Return true iff the script is exactly the PQ transparent-output witness
 * template: <32-byte ML-DSA public-key hash> OP_CHECKPQCSIG.
 *
 * This is a parser only. It does not activate the template or change any
 * consensus rule; EvalScript still treats OP_CHECKPQCSIG as BAD_OPCODE.
 */
bool IsPQWitnessScript(const CScript& script);

/** Build a canonical transparent PQ M-of-N witness script. */
CScript BuildPQMultisigWitnessScript(uint8_t m, const std::vector<uint256>& hashes);

/** Parse a canonical transparent PQ M-of-N witness script. */
bool ParsePQMultisigWitnessScript(const CScript& script, PQMultisigScript& parsed);

/** Return true iff the script is a canonical PQ M-of-N witness template. */
bool IsPQMultisigWitnessScript(const CScript& script);

/** Count OP_CHECKPQCSIG opcodes in a script. Used by mempool policy to
 *  account for expensive ML-DSA-65 verifications, including scripts that
 *  execute the opcode outside the canonical template. OP_CHECKPQMULTISIG is
 *  counted conservatively as PQ_MULTISIG_MAX_KEYS until a canonical template
 *  can be parsed by the caller. */
size_t CountPQCheckOpcodes(const CScript& script);

} // namespace pq

#endif // RCPU_PQ_SCRIPT_H
