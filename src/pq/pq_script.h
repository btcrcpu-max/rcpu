// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#ifndef RCPU_PQ_SCRIPT_H
#define RCPU_PQ_SCRIPT_H

class CScript;

namespace pq {

/**
 * Return true iff the script is exactly the PQ transparent-output witness
 * template: <32-byte ML-DSA public-key hash> OP_CHECKPQCSIG.
 *
 * This is a parser only. It does not activate the template or change any
 * consensus rule; EvalScript still treats OP_CHECKPQCSIG as BAD_OPCODE.
 */
bool IsPQWitnessScript(const CScript& script);

} // namespace pq

#endif // RCPU_PQ_SCRIPT_H
