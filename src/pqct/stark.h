// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#ifndef RCPU_PQCT_STARK_H
#define RCPU_PQCT_STARK_H

#include <pqct/fri.h>
#include <pqct/merkle.h>
#include <pqct/statement.h>
#include <pqct/tx_context.h>

#include <cstddef>
#include <vector>

namespace pqct {

inline constexpr size_t STARK_EXTENSION_FACTOR = 512;
inline constexpr size_t STARK_FRI_DEGREE_FACTOR = 16;
inline constexpr size_t STARK_FRI_FINAL_LAYER_SIZE = STARK_EXTENSION_FACTOR / STARK_FRI_DEGREE_FACTOR;

struct PqctStarkQuery {
    size_t index{0};
    std::vector<Goldilocks> trace_here;
    std::vector<Hash256> trace_here_path;
    std::vector<Goldilocks> trace_next;
    std::vector<Hash256> trace_next_path;
    Goldilocks quotient{};
    std::vector<Hash256> quotient_path;
};

/**
 * Prototype STARK proof for the PQ CT AIR.
 *
 * The prover masks private trace columns with independent polynomials that
 * vanish on the trace domain, randomizes the quotient polynomial, and requires
 * a caller-supplied 32-byte seed for that randomness. The seed must be fresh
 * and unpredictable for every proof; reusing it destroys privacy. The masking
 * and parameter choices are a prototype and have not been independently
 * audited.
 */
struct PqctStarkProof {
    size_t trace_length{0};
    Hash256 trace_root{};
    Hash256 quotient_root{};
    Hash256 l_root{};
    std::vector<PqctStarkQuery> queries;
    FriProof fri;
};

/**
 * v5 candidate: two independent STARK/FRI proofs of the same statement.
 *
 * The two proofs use independent mask seeds, transcripts and FRI domains, and
 * the verifier requires both to pass.
 *
 * No single security level is established here. Each instance is capped at
 * roughly 2^-64 by the 64-bit Goldilocks field, as recorded with the parameter
 * notes in stark.cpp; a second instance does not move that cap per instance.
 * The ~2^-128 figure is the product of the two per-instance bounds *under a
 * parallel-repetition assumption*, not a proven level: parallel repetition only
 * composes if the underlying argument is round-by-round sound, which is the part
 * the open FRI soundness analysis (H-2) has to establish. Do not cite v5 as
 * "128-bit" until that analysis exists.
 *
 * The current review is an AI-assisted internal soundness/ZK review, not a
 * formal proof; the testnet rehearsal is not a substitute for the internal
 * review or for a later formal proof. Mainnet v5 at 60000 is a project-owner
 * risk-accepted schedule.
 */
struct PqctStarkProofV5 {
    PqctStarkProof first;
    PqctStarkProof second;
};

/**
 * Prove the PQ CT statement. The proof uses the wide-row AIR, a coset
 * evaluation domain, a quotient polynomial, a boundary polynomial for the
 * prefix accumulator, and FRI for the low-degree test. The transaction context
 * digest is absorbed into the STARK transcript.
 *
 * Requires at least one input or output, a valid witness/statement, a context
 * matching the statement, and a fresh unpredictable randomness seed.
 */
bool ProvePqctStark(const PqctStatement& statement,
                    const PqctWitness& witness,
                    const PqctTxContext& context,
                    const Hash256& randomness_seed,
                    PqctStarkProof& proof);

/**
 * Verify a prototype PQ CT STARK proof. The verifier checks the context,
 * public statement shape, Merkle openings, AIR constraints, boundary relation,
 * linear-combination consistency, and the FRI proof.
 */
bool VerifyPqctStark(const PqctStatement& statement,
                     const PqctTxContext& context,
                     const PqctStarkProof& proof);

/** Prove the v5 candidate as two independent STARK/FRI instances. */
bool ProvePqctStarkV5(const PqctStatement& statement,
                      const PqctWitness& witness,
                      const PqctTxContext& context,
                      const Hash256& randomness_seed,
                      PqctStarkProofV5& proof);

/** Verify both independent v5 STARK/FRI instances. */
bool VerifyPqctStarkV5(const PqctStatement& statement,
                       const PqctTxContext& context,
                       const PqctStarkProofV5& proof);

} // namespace pqct

#endif // RCPU_PQCT_STARK_H
