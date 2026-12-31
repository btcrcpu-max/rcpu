// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#include <pqct/air.h>
#include <pqct/statement.h>

#include <boost/test/unit_test.hpp>

#include <cstdint>
#include <utility>

namespace {

struct ValidFixture {
    pqct::PqctStatement statement;
    pqct::PqctWitness witness;
};

ValidFixture MakeValidFixture()
{
    using pqct::CommitAmount;
    using pqct::Goldilocks;

    ValidFixture fixture;
    fixture.statement.fee = 100;
    fixture.statement.inputs.push_back(CommitAmount(Goldilocks::FromU64(1000), Goldilocks::FromU64(11)));
    fixture.statement.inputs.push_back(CommitAmount(Goldilocks::FromU64(2000), Goldilocks::FromU64(12)));
    fixture.statement.outputs.push_back(CommitAmount(Goldilocks::FromU64(2500), Goldilocks::FromU64(13)));
    fixture.statement.outputs.push_back(CommitAmount(Goldilocks::FromU64(400), Goldilocks::FromU64(14)));

    fixture.witness.input_amounts = {Goldilocks::FromU64(1000), Goldilocks::FromU64(2000)};
    fixture.witness.input_blindings = {Goldilocks::FromU64(11), Goldilocks::FromU64(12)};
    fixture.witness.output_amounts = {Goldilocks::FromU64(2500), Goldilocks::FromU64(400)};
    fixture.witness.output_blindings = {Goldilocks::FromU64(13), Goldilocks::FromU64(14)};
    return fixture;
}

} // namespace

BOOST_AUTO_TEST_SUITE(pqct_air_tests)

BOOST_AUTO_TEST_CASE(trace_length_is_power_of_two_with_sentinel)
{
    using pqct::PqctAir;

    BOOST_CHECK_EQUAL(PqctAir::TraceLength(0), 2U);
    BOOST_CHECK_EQUAL(PqctAir::TraceLength(1), 2U);
    BOOST_CHECK_EQUAL(PqctAir::TraceLength(2), 4U);
    BOOST_CHECK_EQUAL(PqctAir::TraceLength(3), 4U);
    BOOST_CHECK_EQUAL(PqctAir::TraceLength(4), 8U);
    BOOST_CHECK_EQUAL(PqctAir::TraceLength(100), 128U);
}

BOOST_AUTO_TEST_CASE(air_trace_build_and_check)
{
    using pqct::Goldilocks;
    using pqct::PqctAir;
    using pqct::PqctTrace;
    using pqct::PqctValidationError;

    auto fixture = MakeValidFixture();
    PqctTrace trace;
    PqctValidationError error = PqctValidationError::InvalidTraceShape;
    BOOST_REQUIRE(PqctAir::BuildTrace(fixture.statement, fixture.witness, trace, error));
    BOOST_CHECK(error == PqctValidationError::None);
    BOOST_CHECK_EQUAL(trace.rows, 8U);
    BOOST_CHECK_EQUAL(trace.columns.size(), PqctAir::NUM_COLUMNS);

    BOOST_CHECK(PqctAir::CheckTrace(trace, fixture.statement, error));
    BOOST_CHECK(error == PqctValidationError::None);

    // Prefix values: 0, after input 1000, after input 2000, after output 2500,
    // after output 400 == fee.
    BOOST_CHECK_EQUAL(trace.At(PqctAir::COLUMN_PREFIX, 0).Value(), 0U);
    BOOST_CHECK_EQUAL(trace.At(PqctAir::COLUMN_PREFIX, 1).Value(), 1000U);
    BOOST_CHECK_EQUAL(trace.At(PqctAir::COLUMN_PREFIX, 2).Value(), 3000U);
    BOOST_CHECK_EQUAL(trace.At(PqctAir::COLUMN_PREFIX, 3).Value(), 500U);
    BOOST_CHECK_EQUAL(trace.At(PqctAir::COLUMN_PREFIX, 4).Value(), 100U);
    BOOST_CHECK_EQUAL(trace.At(PqctAir::COLUMN_AMOUNT, 5).Value(), 0U);
}

BOOST_AUTO_TEST_CASE(air_trace_rejects_mutations)
{
    using pqct::Goldilocks;
    using pqct::PqctAir;
    using pqct::PqctTrace;
    using pqct::PqctValidationError;

    auto fixture = MakeValidFixture();
    PqctTrace trace;
    PqctValidationError error;
    BOOST_REQUIRE(PqctAir::BuildTrace(fixture.statement, fixture.witness, trace, error));
    BOOST_REQUIRE(PqctAir::CheckTrace(trace, fixture.statement, error));

    {
        PqctTrace bad = trace;
        bad.At(PqctAir::COLUMN_BITS, 0) = Goldilocks::FromU64(2);
        BOOST_CHECK(!PqctAir::CheckTrace(bad, fixture.statement, error));
        BOOST_CHECK(error == PqctValidationError::InvalidTraceConstraint);
    }
    {
        PqctTrace bad = trace;
        bad.At(PqctAir::COLUMN_AMOUNT, 0) += Goldilocks::FromU64(1);
        BOOST_CHECK(!PqctAir::CheckTrace(bad, fixture.statement, error));
        BOOST_CHECK(error == PqctValidationError::InvalidTraceConstraint);
    }
    {
        PqctTrace bad = trace;
        bad.At(PqctAir::StateColumn(0, 0), 0) += Goldilocks::FromU64(1);
        BOOST_CHECK(!PqctAir::CheckTrace(bad, fixture.statement, error));
        BOOST_CHECK(error == PqctValidationError::InvalidTraceConstraint);
    }
    {
        PqctTrace bad = trace;
        bad.At(PqctAir::COLUMN_BLINDING, 0) += Goldilocks::FromU64(1);
        BOOST_CHECK(!PqctAir::CheckTrace(bad, fixture.statement, error));
        BOOST_CHECK(error == PqctValidationError::InvalidTraceConstraint);
    }
    {
        PqctTrace bad = trace;
        bad.At(PqctAir::COLUMN_PREFIX, 1) += Goldilocks::FromU64(1);
        BOOST_CHECK(!PqctAir::CheckTrace(bad, fixture.statement, error));
        BOOST_CHECK(error == PqctValidationError::InvalidTraceConstraint);
    }
    {
        PqctTrace bad = trace;
        bad.At(PqctAir::COLUMN_IS_INPUT, 0) = Goldilocks::FromU64(0);
        BOOST_CHECK(!PqctAir::CheckTrace(bad, fixture.statement, error));
        BOOST_CHECK(error == PqctValidationError::InvalidTraceShape);
    }
    {
        PqctTrace bad = trace;
        bad.At(PqctAir::COLUMN_AMOUNT, 5) = Goldilocks::FromU64(1);
        BOOST_CHECK(!PqctAir::CheckTrace(bad, fixture.statement, error));
        BOOST_CHECK(error == PqctValidationError::InvalidTraceConstraint);
    }
    {
        PqctTrace bad = trace;
        bad.At(PqctAir::COLUMN_COMMITMENT, 0) += Goldilocks::FromU64(1);
        BOOST_CHECK(!PqctAir::CheckTrace(bad, fixture.statement, error));
        BOOST_CHECK(error == PqctValidationError::InputCommitmentMismatch);
    }
    {
        PqctTrace bad = trace;
        bad.At(PqctAir::COLUMN_PREFIX, 4) += Goldilocks::FromU64(1);
        BOOST_CHECK(!PqctAir::CheckTrace(bad, fixture.statement, error));
        BOOST_CHECK(error == PqctValidationError::InvalidTraceConstraint);
    }
}

BOOST_AUTO_TEST_CASE(air_trace_zero_items)
{
    using pqct::PqctAir;
    using pqct::PqctTrace;
    using pqct::PqctValidationError;

    pqct::PqctStatement statement;
    pqct::PqctWitness witness;
    PqctTrace trace;
    PqctValidationError error;
    BOOST_REQUIRE(PqctAir::BuildTrace(statement, witness, trace, error));
    BOOST_CHECK_EQUAL(trace.rows, 2U);
    BOOST_CHECK(PqctAir::CheckTrace(trace, statement, error));
}

BOOST_AUTO_TEST_SUITE_END()
