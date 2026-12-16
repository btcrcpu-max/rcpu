// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#include <pqct/air.h>

#include <pqct/params.h>

namespace pqct {
namespace {

bool IsPowerOfTwo(size_t value)
{
    return value != 0 && (value & (value - 1)) == 0;
}

size_t NextPowerOfTwo(size_t value)
{
    size_t result = 1;
    while (result < value) {
        result <<= 1;
    }
    return result;
}

bool IsBoolean(const Goldilocks& value)
{
    return value.Value() == 0 || value.Value() == 1;
}

Poseidon2::State CommitmentInput(const Goldilocks& amount, const Goldilocks& blinding)
{
    Poseidon2::State input{};
    input[0] = Goldilocks::FromU64(PQCT_DOMAIN_COMMIT_V1);
    input[1] = amount;
    input[2] = blinding;
    input[3] = Goldilocks::FromU64(1);
    return input;
}

void FillCommitment(PqctTrace& trace, size_t row, const Commitment& commitment)
{
    for (size_t word = 0; word < PQCT_COMMITMENT_WORDS; ++word) {
        trace.At(PqctAir::COLUMN_COMMITMENT + word, row) = commitment.lanes[word];
    }
}

} // namespace

size_t PqctAir::TraceLength(size_t active_items)
{
    size_t length = NextPowerOfTwo(active_items + SENTINEL_ROW_OFFSET);
    if (length < 2) {
        length = 2;
    }
    return length;
}

bool PqctAir::BuildTrace(const PqctStatement& statement,
                         const PqctWitness& witness,
                         PqctTrace& trace,
                         PqctValidationError& error,
                         size_t min_rows)
{
    if (!ValidatePqctWitness(statement, witness, error)) {
        return false;
    }

    const size_t input_count = statement.inputs.size();
    const size_t output_count = statement.outputs.size();
    const size_t active_items = input_count + output_count;
    size_t rows = TraceLength(active_items);
    while (rows < min_rows) {
        rows <<= 1;
    }

    trace = PqctTrace{};
    trace.rows = rows;
    trace.columns.assign(NUM_COLUMNS, std::vector<Goldilocks>(rows));

    uint64_t running_value = 0;
    for (size_t row = 0; row < active_items; ++row) {
        const bool is_input = row < input_count;
        const bool is_output = !is_input;
        const Goldilocks amount = is_input ? witness.input_amounts[row]
                                           : witness.output_amounts[row - input_count];
        const Goldilocks blinding = is_input ? witness.input_blindings[row]
                                             : witness.output_blindings[row - input_count];
        const Commitment& commitment = is_input ? statement.inputs[row]
                                                : statement.outputs[row - input_count];

        trace.At(COLUMN_IS_INPUT, row) = Goldilocks::FromU64(is_input ? 1 : 0);
        trace.At(COLUMN_IS_OUTPUT, row) = Goldilocks::FromU64(is_output ? 1 : 0);
        trace.At(COLUMN_AMOUNT, row) = amount;
        trace.At(COLUMN_BLINDING, row) = blinding;

        uint64_t bits = amount.Value();
        for (size_t bit = 0; bit < PQCT_AMOUNT_BITS; ++bit) {
            trace.At(COLUMN_BITS + bit, row) = Goldilocks::FromU64((bits >> bit) & 1);
        }

        FillCommitment(trace, row, commitment);

        const Poseidon2::Trace hash = Poseidon2::PermuteWithTrace(CommitmentInput(amount, blinding));
        for (size_t state = 0; state < Poseidon2::TRACE_STATES; ++state) {
            for (size_t word = 0; word < Poseidon2::WIDTH; ++word) {
                trace.At(StateColumn(state, word), row) = hash.states[state][word];
            }
        }

        trace.At(COLUMN_PREFIX, row) = Goldilocks::FromU64(running_value);
        if (is_input) {
            running_value += amount.Value();
        } else {
            // ValidatePqctWitness guarantees the total does not underflow.
            running_value -= amount.Value();
        }
    }

    trace.At(COLUMN_PREFIX, active_items) = Goldilocks::FromU64(statement.fee);
    for (size_t row = active_items + 1; row < rows; ++row) {
        trace.At(COLUMN_PREFIX, row) = Goldilocks::FromU64(statement.fee);
    }

    return true;
}

bool PqctAir::CheckTrace(const PqctTrace& trace,
                         const PqctStatement& statement,
                         PqctValidationError& error)
{
    const size_t input_count = statement.inputs.size();
    const size_t output_count = statement.outputs.size();
    if (input_count > PQCT_MAX_INPUTS) {
        error = PqctValidationError::TooManyInputs;
        return false;
    }
    if (output_count > PQCT_MAX_OUTPUTS) {
        error = PqctValidationError::TooManyOutputs;
        return false;
    }
    if (statement.fee >= PQCT_MAX_FEE) {
        error = PqctValidationError::FeeOutOfRange;
        return false;
    }

    const size_t active_items = input_count + output_count;
    if (!IsPowerOfTwo(trace.rows) || trace.rows < 2 || trace.rows < active_items + 1) {
        error = PqctValidationError::InvalidTraceShape;
        return false;
    }
    if (trace.columns.size() != NUM_COLUMNS) {
        error = PqctValidationError::InvalidTraceShape;
        return false;
    }
    for (const auto& column : trace.columns) {
        if (column.size() != trace.rows) {
            error = PqctValidationError::InvalidTraceShape;
            return false;
        }
    }

    for (size_t row = 0; row < trace.rows; ++row) {
        const bool expected_input = row < input_count;
        const bool expected_output = row >= input_count && row < active_items;
        const bool active = expected_input || expected_output;

        const Goldilocks& is_input = trace.At(COLUMN_IS_INPUT, row);
        const Goldilocks& is_output = trace.At(COLUMN_IS_OUTPUT, row);
        if (!IsBoolean(is_input) || !IsBoolean(is_output) || is_input.Value() != (expected_input ? 1 : 0) ||
            is_output.Value() != (expected_output ? 1 : 0)) {
            error = PqctValidationError::InvalidTraceShape;
            return false;
        }

        const Goldilocks& amount = trace.At(COLUMN_AMOUNT, row);
        Goldilocks bit_sum = Goldilocks::FromU64(0);
        for (size_t bit = 0; bit < PQCT_AMOUNT_BITS; ++bit) {
            const Goldilocks& bit_value = trace.At(COLUMN_BITS + bit, row);
            if (!IsBoolean(bit_value)) {
                error = PqctValidationError::InvalidTraceConstraint;
                return false;
            }
            bit_sum += bit_value * Goldilocks::FromU64(uint64_t{1} << bit);
        }

        if (!active) {
            if (amount.Value() != 0 || bit_sum.Value() != 0) {
                error = PqctValidationError::InvalidTraceConstraint;
                return false;
            }
            for (size_t word = 0; word < PQCT_COMMITMENT_WORDS; ++word) {
                if (trace.At(COLUMN_COMMITMENT + word, row).Value() != 0) {
                    error = PqctValidationError::InvalidTraceConstraint;
                    return false;
                }
            }
            continue;
        }

        if (bit_sum != amount) {
            error = PqctValidationError::InvalidTraceConstraint;
            return false;
        }

        const Commitment& public_commitment = expected_input
                                                  ? statement.inputs[row]
                                                  : statement.outputs[row - input_count];
        const Goldilocks& blinding = trace.At(COLUMN_BLINDING, row);
        const Poseidon2::Trace expected_hashes =
            Poseidon2::PermuteWithTrace(CommitmentInput(amount, blinding));

        for (size_t state = 0; state < Poseidon2::TRACE_STATES; ++state) {
            for (size_t word = 0; word < Poseidon2::WIDTH; ++word) {
                if (trace.At(StateColumn(state, word), row) != expected_hashes.states[state][word]) {
                    error = PqctValidationError::InvalidTraceConstraint;
                    return false;
                }
            }
        }

        for (size_t word = 0; word < PQCT_COMMITMENT_WORDS; ++word) {
            if (trace.At(COLUMN_COMMITMENT + word, row) != public_commitment.lanes[word] ||
                expected_hashes.states.back()[word] != public_commitment.lanes[word]) {
                error = expected_input ? PqctValidationError::InputCommitmentMismatch
                                       : PqctValidationError::OutputCommitmentMismatch;
                return false;
            }
        }
    }

    if (trace.At(COLUMN_PREFIX, 0).Value() != 0) {
        error = PqctValidationError::InvalidTraceConstraint;
        return false;
    }
    for (size_t row = 0; row + 1 < trace.rows; ++row) {
        Goldilocks expected = trace.At(COLUMN_PREFIX, row);
        const Goldilocks& amount = trace.At(COLUMN_AMOUNT, row);
        if (trace.At(COLUMN_IS_INPUT, row).Value() == 1) {
            expected += amount;
        } else if (trace.At(COLUMN_IS_OUTPUT, row).Value() == 1) {
            expected -= amount;
        }
        if (expected != trace.At(COLUMN_PREFIX, row + 1)) {
            error = PqctValidationError::InvalidTraceConstraint;
            return false;
        }
    }
    if (trace.At(COLUMN_PREFIX, active_items) != Goldilocks::FromU64(statement.fee)) {
        error = PqctValidationError::InvalidTraceConstraint;
        return false;
    }

    error = PqctValidationError::None;
    return true;
}

} // namespace pqct
