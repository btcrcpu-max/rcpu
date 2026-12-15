// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#include <pqct/statement.h>

namespace pqct {

bool ValidatePqctWitness(const PqctStatement& statement,
                         const PqctWitness& witness,
                         PqctValidationError& error)
{
    if (statement.inputs.size() > PQCT_MAX_INPUTS) {
        error = PqctValidationError::TooManyInputs;
        return false;
    }
    if (statement.outputs.size() > PQCT_MAX_OUTPUTS) {
        error = PqctValidationError::TooManyOutputs;
        return false;
    }
    if (witness.input_amounts.size() != statement.inputs.size() ||
        witness.input_blindings.size() != statement.inputs.size() ||
        witness.output_amounts.size() != statement.outputs.size() ||
        witness.output_blindings.size() != statement.outputs.size()) {
        error = PqctValidationError::WitnessSizeMismatch;
        return false;
    }
    if (statement.fee >= PQCT_MAX_FEE) {
        error = PqctValidationError::FeeOutOfRange;
        return false;
    }

    uint64_t input_sum = 0;
    for (const Goldilocks& amount : witness.input_amounts) {
        if (amount.Value() >= PQCT_MAX_AMOUNT) {
            error = PqctValidationError::AmountOutOfRange;
            return false;
        }
        input_sum += amount.Value();
    }

    uint64_t output_sum = 0;
    for (const Goldilocks& amount : witness.output_amounts) {
        if (amount.Value() >= PQCT_MAX_AMOUNT) {
            error = PqctValidationError::AmountOutOfRange;
            return false;
        }
        output_sum += amount.Value();
    }

    for (size_t i = 0; i < statement.inputs.size(); ++i) {
        if (CommitAmount(witness.input_amounts[i], witness.input_blindings[i]) != statement.inputs[i]) {
            error = PqctValidationError::InputCommitmentMismatch;
            return false;
        }
    }
    for (size_t i = 0; i < statement.outputs.size(); ++i) {
        if (CommitAmount(witness.output_amounts[i], witness.output_blindings[i]) != statement.outputs[i]) {
            error = PqctValidationError::OutputCommitmentMismatch;
            return false;
        }
    }

    if (input_sum != output_sum + statement.fee) {
        error = PqctValidationError::BalanceMismatch;
        return false;
    }

    error = PqctValidationError::None;
    return true;
}

const char* PqctValidationErrorString(PqctValidationError error)
{
    switch (error) {
    case PqctValidationError::None: return "none";
    case PqctValidationError::TooManyInputs: return "too many inputs";
    case PqctValidationError::TooManyOutputs: return "too many outputs";
    case PqctValidationError::WitnessSizeMismatch: return "witness size mismatch";
    case PqctValidationError::FeeOutOfRange: return "fee out of range";
    case PqctValidationError::AmountOutOfRange: return "amount out of range";
    case PqctValidationError::InputCommitmentMismatch: return "input commitment mismatch";
    case PqctValidationError::OutputCommitmentMismatch: return "output commitment mismatch";
    case PqctValidationError::BalanceMismatch: return "balance mismatch";
    case PqctValidationError::InvalidTraceShape: return "invalid trace shape";
    case PqctValidationError::InvalidTraceConstraint: return "invalid trace constraint";
    }
    return "unknown";
}

} // namespace pqct
