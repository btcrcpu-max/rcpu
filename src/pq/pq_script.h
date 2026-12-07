// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#ifndef RCPU_PQ_SCRIPT_H
#define RCPU_PQ_SCRIPT_H

#include <script/script.h>
#include <span.h>

namespace pq {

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

/** Count OP_CHECKPQCSIG opcodes in a script. Used by mempool policy to
 *  account for expensive ML-DSA-65 verifications, including scripts that
 *  execute the opcode outside the canonical template. */
size_t CountPQCheckOpcodes(const CScript& script);

} // namespace pq

#endif // RCPU_PQ_SCRIPT_H
