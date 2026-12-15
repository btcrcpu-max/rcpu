// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#ifndef RCPU_PQCT_STARK_H
#define RCPU_PQCT_STARK_H

#include <pqct/fri.h>
#include <pqct/merkle.h>
#include <pqct/statement.h>

#include <cstddef>
#include <vector>

namespace pqct {

struct PqctStarkSpot {
    size_t index{0};
    std::vector<Goldilocks> trace_here;
    std::vector<Hash256> trace_here_path;
    std::vector<Goldilocks> trace_next;
    std::vector<Hash256> trace_next_path;
    Goldilocks quotient{};
    std::vector<Hash256> quotient_path;
    Goldilocks l_value{};
    std::vector<Hash256> l_path;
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
    std::vector<PqctStarkSpot> spots;
    FriProof fri;
};

/**
 * Prove the PQ CT statement. The proof uses the wide-row AIR, a coset
 * evaluation domain, a quotient polynomial, a boundary polynomial for the
 * prefix accumulator, and FRI for the low-degree test.
 *
 * Requires at least one input or output, a valid witness/statement, and a
 * fresh unpredictable randomness seed.
 */
bool ProvePqctStark(const PqctStatement& statement,
                    const PqctWitness& witness,
                    const Hash256& randomness_seed,
                    PqctStarkProof& proof);

/**
 * Verify a prototype PQ CT STARK proof. The verifier checks the public
 * statement shape, Merkle openings, AIR constraints, boundary relation,
 * linear-combination consistency, and the FRI proof.
 */
bool VerifyPqctStark(const PqctStatement& statement, const PqctStarkProof& proof);

} // namespace pqct

#endif // RCPU_PQCT_STARK_H
