// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#ifndef RCPU_PQCT_STATEMENT_H
#define RCPU_PQCT_STATEMENT_H

#include <pqct/commitment.h>
#include <pqct/params.h>

#include <cstdint>
#include <vector>

namespace pqct {

/** Public PQ CT statement: commitments and the explicit fee. */
struct PqctStatement {
    std::vector<Commitment> inputs;
    std::vector<Commitment> outputs;
    uint64_t fee{0};
};

/** Private witness: the amounts and blindings behind every commitment. */
struct PqctWitness {
    std::vector<Goldilocks> input_amounts;
    std::vector<Goldilocks> input_blindings;
    std::vector<Goldilocks> output_amounts;
    std::vector<Goldilocks> output_blindings;
};

enum class PqctValidationError {
    None,
    TooManyInputs,
    TooManyOutputs,
    WitnessSizeMismatch,
    FeeOutOfRange,
    AmountOutOfRange,
    InputCommitmentMismatch,
    OutputCommitmentMismatch,
    BalanceMismatch,
    InvalidTraceShape,
    InvalidTraceConstraint,
};

/**
 * Validate the non-proof part of the PQ CT statement. This is useful to the
 * wallet and to AIR trace construction; it is not a zero-knowledge proof.
 */
bool ValidatePqctWitness(const PqctStatement& statement,
                         const PqctWitness& witness,
                         PqctValidationError& error);

const char* PqctValidationErrorString(PqctValidationError error);

} // namespace pqct

#endif // RCPU_PQCT_STATEMENT_H
