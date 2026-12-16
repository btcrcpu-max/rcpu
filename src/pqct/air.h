// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#ifndef RCPU_PQCT_AIR_H
#define RCPU_PQCT_AIR_H

#include <pqct/poseidon2.h>
#include <pqct/statement.h>

#include <cstddef>
#include <vector>

namespace pqct {

/** Column-major PQ CT AIR trace. */
struct PqctTrace {
    size_t rows{0};
    std::vector<std::vector<Goldilocks>> columns;

    const Goldilocks& At(size_t column, size_t row) const { return columns[column][row]; }
    Goldilocks& At(size_t column, size_t row) { return columns[column][row]; }
};

/**
 * Draft wide-row PQ CT AIR layout: one row per input/output item.
 *
 * Rows 0..num_inputs-1 are inputs, the next num_outputs rows are outputs, and
 * the remaining rows are dummy rows. Row K = num_inputs + num_outputs is the
 * balance sentinel; the trace length is a power of two at least K + 1.
 */
class PqctAir
{
public:
    static constexpr size_t COLUMN_IS_INPUT = 0;
    static constexpr size_t COLUMN_IS_OUTPUT = 1;
    static constexpr size_t COLUMN_AMOUNT = 2;
    static constexpr size_t COLUMN_BLINDING = 3;
    static constexpr size_t COLUMN_BITS = 4;
    static constexpr size_t COLUMN_COMMITMENT = COLUMN_BITS + PQCT_AMOUNT_BITS;
    static constexpr size_t COLUMN_PREFIX = COLUMN_COMMITMENT + PQCT_COMMITMENT_WORDS;
    static constexpr size_t COLUMN_STATE = COLUMN_PREFIX + 1;
    static constexpr size_t NUM_COLUMNS = COLUMN_STATE + Poseidon2::TRACE_STATES * Poseidon2::WIDTH;
    static constexpr size_t SENTINEL_ROW_OFFSET = 1;

    static constexpr size_t StateColumn(size_t state, size_t word)
    {
        return COLUMN_STATE + state * Poseidon2::WIDTH + word;
    }

    /** Smallest power of two >= active_items + 1, and at least 2. */
    static size_t TraceLength(size_t active_items);

    /**
     * Validate the witness, then build the trace. The public statement is used
     * for commitments, the fee, and the layout.
     */
    static bool BuildTrace(const PqctStatement& statement,
                           const PqctWitness& witness,
                           PqctTrace& trace,
                           PqctValidationError& error,
                           size_t min_rows = 0);

    /**
     * Check the trace's local constraints and boundaries. This is a
     * deterministic trace validator, not a STARK proof and not zero-knowledge.
     */
    static bool CheckTrace(const PqctTrace& trace,
                           const PqctStatement& statement,
                           PqctValidationError& error);
};

} // namespace pqct

#endif // RCPU_PQCT_AIR_H
