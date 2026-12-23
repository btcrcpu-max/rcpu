// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#include <pqct/stark.h>

#include <pqct/air.h>
#include <pqct/ntt.h>
#include <pqct/params.h>
#include <pqct/poseidon2.h>
#include <pqct/transcript.h>

#include <array>
#include <cassert>
#include <cstdint>
#include <utility>
#include <vector>

namespace pqct {
namespace {

static constexpr size_t STARK_AMOUNT_COLUMN = 0;
static constexpr size_t STARK_BLINDING_COLUMN = 1;
static constexpr size_t STARK_BITS_COLUMN = 2;
static constexpr size_t STARK_PREFIX_COLUMN = STARK_BITS_COLUMN + PQCT_AMOUNT_BITS;
static constexpr size_t STARK_BOUNDARY_COLUMN = STARK_PREFIX_COLUMN + 1;
static constexpr size_t STARK_STATE_COLUMN = STARK_BOUNDARY_COLUMN + 1;
static constexpr size_t STARK_RANDOMIZER_COLUMN = STARK_STATE_COLUMN + Poseidon2::TRACE_STATES * Poseidon2::WIDTH;
static constexpr size_t STARK_TRACE_COLUMNS = STARK_RANDOMIZER_COLUMN + 1;

static constexpr size_t STARK_INITIAL_CONSTRAINTS = Poseidon2::WIDTH;
static constexpr size_t STARK_HASH_CONSTRAINTS = Poseidon2::TRACE_STEPS * Poseidon2::WIDTH;
static constexpr size_t STARK_BIT_CONSTRAINTS = PQCT_AMOUNT_BITS;
static constexpr size_t STARK_AMOUNT_CONSTRAINTS = 1;
static constexpr size_t STARK_FINAL_COMMITMENT_CONSTRAINTS = PQCT_COMMITMENT_WORDS;
static constexpr size_t STARK_PREFIX_CONSTRAINT_COUNT = 1;
static constexpr size_t STARK_CONSTRAINT_COUNT =
    STARK_INITIAL_CONSTRAINTS + STARK_HASH_CONSTRAINTS + STARK_BIT_CONSTRAINTS +
    STARK_AMOUNT_CONSTRAINTS + STARK_FINAL_COMMITMENT_CONSTRAINTS + STARK_PREFIX_CONSTRAINT_COUNT;

// Current risk-accepted 64-bit profile: degree/domain ratio 1/32 and 26 FRI
// queries. The Goldilocks field is about 64 bits, so one batching/lincomb
// challenge caps the algebraic soundness term at about 2^-64 regardless of the
// query count. This is not a 128-bit claim. The query term is at best
// 26 * 5 = 130 bits under the optimistic gap-is-the-rate heuristic and about
// 26 * 2.5 = 65 bits under the conservative list-decoding gap (sqrt(rate)), so
// either way the 64-bit field term is what binds. The FRI terminal layer is
// committed and checked constant; a formal FRI soundness/ZK analysis remains
// open (H-2).
static constexpr size_t STARK_FRI_QUERIES = 26;
static constexpr size_t STARK_MIN_TRACE_LENGTH = 128;
static constexpr size_t STARK_MASK_DEGREE = 128;

// Parameter fence for the current internal-audit heuristic: rate 1/32, 26
// queries, and a mask degree that covers the trace rows opened by every
// query (two rows per query). The field-size batching cap still applies.
static_assert(STARK_EXTENSION_FACTOR / STARK_FRI_DEGREE_FACTOR == 32);
static_assert(STARK_FRI_QUERIES * 5 >= 128,
              "FRI query heuristic margin only; the 64-bit field caps algebraic soundness, not a 128-bit proof");
static_assert(STARK_MASK_DEGREE > 2 * STARK_FRI_QUERIES,
              "mask degree must cover both opened trace rows per query");

// Exact-value fences: a retune must deliberately update these together with
// the soundness/ZK review. They do not replace the formal analysis.
static_assert(STARK_EXTENSION_FACTOR == 512, "review required before changing extension factor");
static_assert(STARK_FRI_DEGREE_FACTOR == 16, "review required before changing FRI degree factor");
static_assert(STARK_FRI_QUERIES == 26, "review required before changing FRI query count");
static_assert(STARK_MIN_TRACE_LENGTH == 128, "review required before changing minimum trace length");
static_assert(STARK_MASK_DEGREE == 128, "review required before changing mask degree");

static constexpr uint64_t STARK_TRACE_LEAF_DOMAIN = 0x53545201ULL;
static constexpr uint64_t STARK_QUOTIENT_LEAF_DOMAIN = 0x53545202ULL;
static constexpr const char* STARK_TRANSCRIPT_DOMAIN = "pqct-stark-v1";
static constexpr const char* STARK_FRI_DOMAIN = "pqct-stark-fri-v1";
static constexpr const char* STARK_V5_FIRST_TRANSCRIPT_DOMAIN = "pqct-stark-v5-a";
static constexpr const char* STARK_V5_FIRST_FRI_DOMAIN = "pqct-stark-v5-fri-a";
static constexpr const char* STARK_V5_SECOND_TRANSCRIPT_DOMAIN = "pqct-stark-v5-b";
static constexpr const char* STARK_V5_SECOND_FRI_DOMAIN = "pqct-stark-v5-fri-b";
static constexpr const char* STARK_WEIGHT_LABEL = "pqct-stark-constraint-v1";
static constexpr const char* STARK_LINCOMB_LABEL = "pqct-stark-lincomb-v1";
static constexpr const char* STARK_MASK_DOMAIN = "pqct-stark-mask-v1";
static constexpr const char* STARK_FRI_BINDING_LABEL = "pqct-stark-fri-binding-v1";
static constexpr const char* STARK_MASK_LABEL = "pqct-stark-mask-field-v1";
static constexpr const char* STARK_QUOTIENT_MASK_LABEL = "pqct-stark-quotient-mask-v1";

size_t Log2(size_t value)
{
    size_t result = 0;
    while (value > 1) {
        value >>= 1;
        ++result;
    }
    return result;
}

size_t StarkTraceLength(size_t active_items)
{
    const size_t length = PqctAir::TraceLength(active_items);
    return length < STARK_MIN_TRACE_LENGTH ? STARK_MIN_TRACE_LENGTH : length;
}

struct TraceRow {
    Goldilocks amount{};
    Goldilocks blinding{};
    std::array<Goldilocks, PQCT_AMOUNT_BITS> bits{};
    Goldilocks prefix{};
    Goldilocks boundary{};
    std::array<Poseidon2::State, Poseidon2::TRACE_STATES> states{};
    Goldilocks quotient_randomizer{};
};

std::vector<Goldilocks> SerializeTraceRow(const TraceRow& row)
{
    std::vector<Goldilocks> result;
    result.reserve(STARK_TRACE_COLUMNS);
    result.push_back(row.amount);
    result.push_back(row.blinding);
    for (const Goldilocks& bit : row.bits) {
        result.push_back(bit);
    }
    result.push_back(row.prefix);
    result.push_back(row.boundary);
    for (const auto& state : row.states) {
        for (const Goldilocks& word : state) {
            result.push_back(word);
        }
    }
    result.push_back(row.quotient_randomizer);
    return result;
}

bool DeserializeTraceRow(const std::vector<Goldilocks>& values, TraceRow& row)
{
    if (values.size() != STARK_TRACE_COLUMNS) {
        return false;
    }
    size_t index = 0;
    row.amount = values[index++];
    row.blinding = values[index++];
    for (Goldilocks& bit : row.bits) {
        bit = values[index++];
    }
    row.prefix = values[index++];
    row.boundary = values[index++];
    for (auto& state : row.states) {
        for (Goldilocks& word : state) {
            word = values[index++];
        }
    }
    row.quotient_randomizer = values[index++];
    return index == values.size();
}

struct PublicAtPoint {
    Goldilocks is_input{};
    Goldilocks is_output{};
    std::array<Goldilocks, PQCT_COMMITMENT_WORDS> commitment{};
};

struct PublicData {
    size_t trace_length{0};
    size_t input_count{0};
    size_t output_count{0};
    size_t active_items{0};
    uint64_t fee{0};
    std::vector<Goldilocks> is_input;
    std::vector<Goldilocks> is_output;
    std::array<std::vector<Goldilocks>, PQCT_COMMITMENT_WORDS> commitment;

    std::vector<Goldilocks> is_input_coeff;
    std::vector<Goldilocks> is_output_coeff;
    std::array<std::vector<Goldilocks>, PQCT_COMMITMENT_WORDS> commitment_coeff;
};

bool BuildPublicData(const PqctStatement& statement, size_t trace_length, PublicData& data)
{
    const size_t input_count = statement.inputs.size();
    const size_t output_count = statement.outputs.size();
    if (input_count == 0 && output_count == 0) {
        return false;
    }
    if (input_count > PQCT_MAX_INPUTS || output_count > PQCT_MAX_OUTPUTS) {
        return false;
    }
    if (statement.fee >= PQCT_MAX_FEE) {
        return false;
    }
    if (trace_length != StarkTraceLength(input_count + output_count)) {
        return false;
    }

    data = PublicData{};
    data.trace_length = trace_length;
    data.input_count = input_count;
    data.output_count = output_count;
    data.active_items = input_count + output_count;
    data.fee = statement.fee;

    data.is_input.assign(trace_length, Goldilocks::FromU64(0));
    data.is_output.assign(trace_length, Goldilocks::FromU64(0));
    for (auto& lanes : data.commitment) {
        lanes.assign(trace_length, Goldilocks::FromU64(0));
    }

    for (size_t row = 0; row < data.active_items; ++row) {
        const bool input = row < input_count;
        data.is_input[row] = Goldilocks::FromU64(input ? 1 : 0);
        data.is_output[row] = Goldilocks::FromU64(input ? 0 : 1);
        const Commitment& commitment = input ? statement.inputs[row]
                                             : statement.outputs[row - input_count];
        for (size_t word = 0; word < PQCT_COMMITMENT_WORDS; ++word) {
            data.commitment[word][row] = commitment.lanes[word];
        }
    }

    data.is_input_coeff = Interpolate(data.is_input);
    data.is_output_coeff = Interpolate(data.is_output);
    for (size_t word = 0; word < PQCT_COMMITMENT_WORDS; ++word) {
        data.commitment_coeff[word] = Interpolate(data.commitment[word]);
    }
    return true;
}

void AbsorbPublicData(Transcript& transcript, const PublicData& data)
{
    transcript.Absorb(Goldilocks::FromU64(data.trace_length));
    transcript.Absorb(Goldilocks::FromU64(data.input_count));
    transcript.Absorb(Goldilocks::FromU64(data.output_count));
    transcript.Absorb(Goldilocks::FromU64(data.fee));
    for (size_t row = 0; row < data.trace_length; ++row) {
        transcript.Absorb(data.is_input[row]);
        transcript.Absorb(data.is_output[row]);
        for (size_t word = 0; word < PQCT_COMMITMENT_WORDS; ++word) {
            transcript.Absorb(data.commitment[word][row]);
        }
    }
}

PublicAtPoint EvaluatePublicAt(const PublicData& data, const Goldilocks& x)
{
    PublicAtPoint point;
    point.is_input = EvaluatePolynomial(data.is_input_coeff, x);
    point.is_output = EvaluatePolynomial(data.is_output_coeff, x);
    for (size_t word = 0; word < PQCT_COMMITMENT_WORDS; ++word) {
        point.commitment[word] = EvaluatePolynomial(data.commitment_coeff[word], x);
    }
    return point;
}

std::vector<PublicAtPoint> EvaluatePublicOnCoset(const PublicData& data, size_t domain_size, const Goldilocks& shift)
{
    const std::vector<Goldilocks> is_input = EvaluateOnCoset(data.is_input_coeff, domain_size, shift);
    const std::vector<Goldilocks> is_output = EvaluateOnCoset(data.is_output_coeff, domain_size, shift);
    std::array<std::vector<Goldilocks>, PQCT_COMMITMENT_WORDS> commitment;
    for (size_t word = 0; word < PQCT_COMMITMENT_WORDS; ++word) {
        commitment[word] = EvaluateOnCoset(data.commitment_coeff[word], domain_size, shift);
    }

    std::vector<PublicAtPoint> result(domain_size);
    for (size_t i = 0; i < domain_size; ++i) {
        result[i].is_input = is_input[i];
        result[i].is_output = is_output[i];
        for (size_t word = 0; word < PQCT_COMMITMENT_WORDS; ++word) {
            result[i].commitment[word] = commitment[word][i];
        }
    }
    return result;
}

Goldilocks EvaluateConstraints(const TraceRow& current,
                               const Goldilocks& prefix_next,
                               const PublicAtPoint& public_point,
                               const std::vector<Goldilocks>& weights)
{
    assert(weights.size() == STARK_CONSTRAINT_COUNT);
    size_t weight_index = 0;
    const Goldilocks active = public_point.is_input + public_point.is_output;
    Goldilocks total = Goldilocks::FromU64(0);

    std::array<Goldilocks, Poseidon2::WIDTH> initial{};
    initial[0] = Goldilocks::FromU64(PQCT_DOMAIN_COMMIT_V1);
    initial[1] = current.amount;
    initial[2] = current.blinding;
    initial[3] = Goldilocks::FromU64(1);
    for (size_t word = 0; word < Poseidon2::WIDTH; ++word) {
        total += weights[weight_index++] * active * (current.states[0][word] - initial[word]);
    }

    for (size_t step = 0; step < Poseidon2::TRACE_STEPS; ++step) {
        const Poseidon2::State expected = Poseidon2::ApplyStep(current.states[step], step);
        for (size_t word = 0; word < Poseidon2::WIDTH; ++word) {
            total += weights[weight_index++] * active *
                     (current.states[step + 1][word] - expected[word]);
        }
    }

    Goldilocks bit_sum = Goldilocks::FromU64(0);
    for (size_t bit = 0; bit < PQCT_AMOUNT_BITS; ++bit) {
        total += weights[weight_index++] * active *
                 (current.bits[bit] * current.bits[bit] - current.bits[bit]);
        bit_sum += current.bits[bit] * Goldilocks::FromU64(uint64_t{1} << bit);
    }
    total += weights[weight_index++] * active * (current.amount - bit_sum);

    for (size_t word = 0; word < PQCT_COMMITMENT_WORDS; ++word) {
        total += weights[weight_index++] * active *
                 (current.states.back()[word] - public_point.commitment[word]);
    }

    total += weights[weight_index++] *
             (prefix_next - current.prefix -
              (public_point.is_input - public_point.is_output) * current.amount);

    assert(weight_index == weights.size());
    return total;
}

bool BuildPrivateTraceEvaluations(const PqctTrace& trace,
                                  size_t domain_size,
                                  const Goldilocks& shift,
                                  std::vector<std::vector<Goldilocks>>& evaluations)
{
    const size_t trace_length = trace.rows;
    evaluations.assign(STARK_TRACE_COLUMNS, {});
    for (size_t column = 0; column < STARK_TRACE_COLUMNS; ++column) {
        if (column == STARK_BOUNDARY_COLUMN || column == STARK_RANDOMIZER_COLUMN) {
            continue;
        }

        size_t trace_column = 0;
        if (column == STARK_AMOUNT_COLUMN) {
            trace_column = PqctAir::COLUMN_AMOUNT;
        } else if (column == STARK_BLINDING_COLUMN) {
            trace_column = PqctAir::COLUMN_BLINDING;
        } else if (column >= STARK_BITS_COLUMN && column < STARK_PREFIX_COLUMN) {
            trace_column = PqctAir::COLUMN_BITS + (column - STARK_BITS_COLUMN);
        } else if (column == STARK_PREFIX_COLUMN) {
            trace_column = PqctAir::COLUMN_PREFIX;
        } else if (column >= STARK_STATE_COLUMN && column < STARK_RANDOMIZER_COLUMN) {
            const size_t state_index = column - STARK_STATE_COLUMN;
            trace_column = PqctAir::StateColumn(state_index / Poseidon2::WIDTH,
                                                state_index % Poseidon2::WIDTH);
        } else {
            return false;
        }

        std::vector<Goldilocks> values(trace_length);
        for (size_t row = 0; row < trace_length; ++row) {
            values[row] = trace.At(trace_column, row);
        }
        evaluations[column] = EvaluateOnCoset(Interpolate(values), domain_size, shift);
    }

    evaluations[STARK_BOUNDARY_COLUMN].resize(domain_size);
    evaluations[STARK_RANDOMIZER_COLUMN].resize(domain_size);
    return true;
}

TraceRow RowAt(const std::vector<std::vector<Goldilocks>>& evaluations, size_t index)
{
    TraceRow row;
    row.amount = evaluations[STARK_AMOUNT_COLUMN][index];
    row.blinding = evaluations[STARK_BLINDING_COLUMN][index];
    for (size_t bit = 0; bit < PQCT_AMOUNT_BITS; ++bit) {
        row.bits[bit] = evaluations[STARK_BITS_COLUMN + bit][index];
    }
    row.prefix = evaluations[STARK_PREFIX_COLUMN][index];
    row.boundary = evaluations[STARK_BOUNDARY_COLUMN][index];
    for (size_t state = 0; state < Poseidon2::TRACE_STATES; ++state) {
        for (size_t word = 0; word < Poseidon2::WIDTH; ++word) {
            row.states[state][word] = evaluations[STARK_STATE_COLUMN + state * Poseidon2::WIDTH + word][index];
        }
    }
    row.quotient_randomizer = evaluations[STARK_RANDOMIZER_COLUMN][index];
    return row;
}

} // namespace

static bool ProvePqctStarkWithDomains(const PqctStatement& statement,
                                      const PqctWitness& witness,
                                      const PqctTxContext& context,
                                      const Hash256& randomness_seed,
                                      const char* transcript_domain,
                                      const char* fri_domain,
                                      bool bind_fri,
                                      PqctStarkProof& proof)
{
    if (!PqctContextMatchesStatement(context, statement)) {
        return false;
    }

    PqctTrace trace;
    PqctValidationError validation_error;
    if (!PqctAir::BuildTrace(statement, witness, trace, validation_error, STARK_MIN_TRACE_LENGTH)) {
        return false;
    }

    const size_t trace_length = trace.rows;
    const size_t active_items = statement.inputs.size() + statement.outputs.size();
    if (active_items == 0) {
        return false;
    }

    PublicData public_data;
    if (!BuildPublicData(statement, trace_length, public_data)) {
        return false;
    }

    const size_t domain_size = trace_length * STARK_EXTENSION_FACTOR;
    const size_t degree_bound = trace_length * STARK_FRI_DEGREE_FACTOR;
    const Goldilocks shift = Goldilocks::FromU64(7);

    std::vector<std::vector<Goldilocks>> evaluations;
    if (!BuildPrivateTraceEvaluations(trace, domain_size, shift, evaluations)) {
        return false;
    }

    std::vector<Goldilocks> xs(domain_size);
    {
        const Goldilocks omega = RootOfUnity(domain_size);
        Goldilocks x = shift;
        for (size_t i = 0; i < domain_size; ++i) {
            xs[i] = x;
            x *= omega;
        }
    }

    std::vector<Goldilocks> z_values(domain_size);
    for (size_t i = 0; i < domain_size; ++i) {
        z_values[i] = xs[i].Pow(trace_length) - Goldilocks::FromU64(1);
        // The quotient is divided by Z_T(x). A zero on the coset would make
        // that quotient undefined; fail closed instead of silently using 0^-1.
        if (z_values[i].IsZero()) {
            return false;
        }
    }

    Transcript mask_rng(STARK_MASK_DOMAIN);
    mask_rng.Absorb(randomness_seed);
    for (size_t column = 0; column < STARK_TRACE_COLUMNS; ++column) {
        if (column == STARK_BOUNDARY_COLUMN || column == STARK_RANDOMIZER_COLUMN) {
            continue;
        }
        std::vector<Goldilocks> mask_coefficients(STARK_MASK_DEGREE);
        for (Goldilocks& coefficient : mask_coefficients) {
            coefficient = mask_rng.SqueezeField(STARK_MASK_LABEL);
        }
        const std::vector<Goldilocks> mask_evaluations =
            EvaluateOnCoset(mask_coefficients, domain_size, shift);
        for (size_t i = 0; i < domain_size; ++i) {
            evaluations[column][i] += mask_evaluations[i] * z_values[i];
        }
    }

    std::vector<Goldilocks> randomizer_coefficients(STARK_MASK_DEGREE);
    for (Goldilocks& coefficient : randomizer_coefficients) {
        coefficient = mask_rng.SqueezeField(STARK_QUOTIENT_MASK_LABEL);
    }
    evaluations[STARK_RANDOMIZER_COLUMN] =
        EvaluateOnCoset(randomizer_coefficients, domain_size, shift);

    const Goldilocks x_last = RootOfUnity(trace_length).Pow(trace_length - 1);
    const Goldilocks x_boundary = RootOfUnity(trace_length).Pow(active_items);
    const Goldilocks fee = Goldilocks::FromU64(statement.fee);
    const Goldilocks inv_boundary_denominator = (x_boundary - Goldilocks::FromU64(1)).Inverse();
    for (size_t i = 0; i < domain_size; ++i) {
        const Goldilocks interpolant = fee * (xs[i] - Goldilocks::FromU64(1)) * inv_boundary_denominator;
        const Goldilocks boundary_poly =
            (xs[i] - Goldilocks::FromU64(1)) * (xs[i] - x_boundary);
        evaluations[STARK_BOUNDARY_COLUMN][i] =
            (evaluations[STARK_PREFIX_COLUMN][i] - interpolant) * boundary_poly.Inverse();
    }

    std::vector<TraceRow> rows(domain_size);
    for (size_t i = 0; i < domain_size; ++i) {
        rows[i] = RowAt(evaluations, i);
    }

    std::vector<Hash256> trace_leaves(domain_size);
    for (size_t i = 0; i < domain_size; ++i) {
        trace_leaves[i] = HashLeaf(SerializeTraceRow(rows[i]), STARK_TRACE_LEAF_DOMAIN);
    }
    MerkleTree trace_tree(std::move(trace_leaves));
    const Hash256 trace_root = trace_tree.Root();

    Transcript transcript(transcript_domain);
    AbsorbPublicData(transcript, public_data);
    transcript.Absorb(ComputePqctContextDigest(context));
    transcript.Absorb(trace_root);

    std::vector<Goldilocks> weights(STARK_CONSTRAINT_COUNT);
    for (Goldilocks& weight : weights) {
        weight = transcript.SqueezeField(STARK_WEIGHT_LABEL);
    }

    const std::vector<PublicAtPoint> public_at =
        EvaluatePublicOnCoset(public_data, domain_size, shift);
    std::vector<Goldilocks> quotient(domain_size);
    const size_t row_stride = domain_size / trace_length;
    for (size_t i = 0; i < domain_size; ++i) {
        const size_t next = (i + row_stride) % domain_size;
        const Goldilocks c = EvaluateConstraints(rows[i], rows[next].prefix, public_at[i], weights);
        const Goldilocks c_total = c + z_values[i] * rows[i].quotient_randomizer;
        quotient[i] = c_total * (xs[i] - x_last) * z_values[i].Inverse();
    }

    std::vector<Hash256> quotient_leaves(domain_size);
    for (size_t i = 0; i < domain_size; ++i) {
        quotient_leaves[i] = HashLeaf({quotient[i]}, STARK_QUOTIENT_LEAF_DOMAIN);
    }
    MerkleTree quotient_tree(std::move(quotient_leaves));
    const Hash256 quotient_root = quotient_tree.Root();
    transcript.Absorb(quotient_root);

    std::vector<Goldilocks> l_coefficients(STARK_TRACE_COLUMNS + 1);
    for (Goldilocks& coefficient : l_coefficients) {
        coefficient = transcript.SqueezeField(STARK_LINCOMB_LABEL);
    }

    std::vector<Goldilocks> l_values(domain_size);
    for (size_t i = 0; i < domain_size; ++i) {
        Goldilocks value = l_coefficients[STARK_TRACE_COLUMNS] * quotient[i];
        for (size_t column = 0; column < STARK_TRACE_COLUMNS; ++column) {
            value += l_coefficients[column] * evaluations[column][i];
        }
        l_values[i] = value;
    }

    std::vector<Hash256> l_leaves(domain_size);
    for (size_t i = 0; i < domain_size; ++i) {
        l_leaves[i] = FriLeafHash(l_values[i]);
    }
    MerkleTree l_tree(std::move(l_leaves));
    const Hash256 l_root = l_tree.Root();
    transcript.Absorb(l_root);

    proof = PqctStarkProof{};
    proof.trace_length = trace_length;
    proof.trace_root = trace_root;
    proof.quotient_root = quotient_root;
    proof.l_root = l_root;

    std::optional<Hash256> fri_binding;
    if (bind_fri) {
        fri_binding = transcript.SqueezeHash(STARK_FRI_BINDING_LABEL);
    }
    proof.fri = FriProve(l_values, degree_bound, STARK_FRI_QUERIES, fri_domain, fri_binding);
    if (proof.fri.roots.empty() || proof.fri.roots[0] != l_root) {
        return false;
    }

    proof.queries.reserve(proof.fri.queries.size());
    for (const FriQueryProof& fri_query : proof.fri.queries) {
        const size_t index = fri_query.index;
        const size_t next = (index + row_stride) % domain_size;
        PqctStarkQuery query;
        query.index = index;
        query.trace_here = SerializeTraceRow(rows[index]);
        query.trace_next = SerializeTraceRow(rows[next]);
        bool opened = trace_tree.Open(index, query.trace_here_path);
        opened = opened && trace_tree.Open(next, query.trace_next_path);
        query.quotient = quotient[index];
        opened = opened && quotient_tree.Open(index, query.quotient_path);
        if (!opened) {
            return false;
        }
        proof.queries.push_back(std::move(query));
    }
    return true;
}

static bool VerifyPqctStarkWithDomains(const PqctStatement& statement,
                                       const PqctTxContext& context,
                                       const PqctStarkProof& proof,
                                       const char* transcript_domain,
                                       const char* fri_domain,
                                       bool bind_fri)
{
    if (!PqctContextMatchesStatement(context, statement)) {
        return false;
    }
    const size_t input_count = statement.inputs.size();
    const size_t output_count = statement.outputs.size();
    if (input_count > PQCT_MAX_INPUTS || output_count > PQCT_MAX_OUTPUTS ||
        input_count + output_count == 0 || statement.fee >= PQCT_MAX_FEE) {
        return false;
    }
    const size_t trace_length = StarkTraceLength(input_count + output_count);
    if (proof.trace_length != trace_length) {
        return false;
    }

    PublicData public_data;
    if (!BuildPublicData(statement, trace_length, public_data)) {
        return false;
    }

    const size_t domain_size = trace_length * STARK_EXTENSION_FACTOR;
    const size_t degree_bound = trace_length * STARK_FRI_DEGREE_FACTOR;
    if (proof.fri.domain_size != domain_size || proof.fri.degree_bound != degree_bound ||
        proof.fri.num_queries != STARK_FRI_QUERIES) {
        return false;
    }

    Transcript transcript(transcript_domain);
    AbsorbPublicData(transcript, public_data);
    transcript.Absorb(ComputePqctContextDigest(context));
    transcript.Absorb(proof.trace_root);

    std::vector<Goldilocks> weights(STARK_CONSTRAINT_COUNT);
    for (Goldilocks& weight : weights) {
        weight = transcript.SqueezeField(STARK_WEIGHT_LABEL);
    }

    transcript.Absorb(proof.quotient_root);
    std::vector<Goldilocks> l_coefficients(STARK_TRACE_COLUMNS + 1);
    for (Goldilocks& coefficient : l_coefficients) {
        coefficient = transcript.SqueezeField(STARK_LINCOMB_LABEL);
    }

    transcript.Absorb(proof.l_root);
    if (proof.fri.roots.empty() || proof.fri.roots[0] != proof.l_root) {
        return false;
    }
    std::optional<Hash256> fri_binding;
    if (bind_fri) {
        fri_binding = transcript.SqueezeHash(STARK_FRI_BINDING_LABEL);
    }
    if (!FriVerify(proof.fri, fri_domain, fri_binding)) {
        return false;
    }

    if (proof.queries.size() != proof.fri.queries.size()) {
        return false;
    }

    const size_t depth = Log2(domain_size);
    const size_t row_stride = domain_size / trace_length;
    const Goldilocks shift = Goldilocks::FromU64(7);
    const Goldilocks x_last = RootOfUnity(trace_length).Pow(trace_length - 1);
    const Goldilocks x_boundary = RootOfUnity(trace_length).Pow(public_data.active_items);
    const Goldilocks fee = Goldilocks::FromU64(statement.fee);
    const Goldilocks inv_boundary_denominator = (x_boundary - Goldilocks::FromU64(1)).Inverse();

    for (size_t query_number = 0; query_number < proof.queries.size(); ++query_number) {
        const PqctStarkQuery& query = proof.queries[query_number];
        const FriQueryProof& fri_query = proof.fri.queries[query_number];
        if (query.index != fri_query.index || fri_query.layers.empty()) {
            return false;
        }
        const Goldilocks l_value = fri_query.layers[0].first;

        const size_t next = (query.index + row_stride) % domain_size;
        if (query.trace_here.size() != STARK_TRACE_COLUMNS ||
            query.trace_next.size() != STARK_TRACE_COLUMNS ||
            query.trace_here_path.size() != depth ||
            query.trace_next_path.size() != depth ||
            query.quotient_path.size() != depth) {
            return false;
        }

        if (!MerkleTree::Verify(proof.trace_root, query.index,
                                HashLeaf(query.trace_here, STARK_TRACE_LEAF_DOMAIN),
                                query.trace_here_path) ||
            !MerkleTree::Verify(proof.trace_root, next,
                                HashLeaf(query.trace_next, STARK_TRACE_LEAF_DOMAIN),
                                query.trace_next_path) ||
            !MerkleTree::Verify(proof.quotient_root, query.index,
                                HashLeaf({query.quotient}, STARK_QUOTIENT_LEAF_DOMAIN),
                                query.quotient_path)) {
            return false;
        }

        TraceRow current;
        TraceRow next_row;
        if (!DeserializeTraceRow(query.trace_here, current) ||
            !DeserializeTraceRow(query.trace_next, next_row)) {
            return false;
        }

        const Goldilocks x = shift * RootOfUnity(domain_size).Pow(query.index);
        const PublicAtPoint public_point = EvaluatePublicAt(public_data, x);

        const Goldilocks interpolant = fee * (x - Goldilocks::FromU64(1)) * inv_boundary_denominator;
        const Goldilocks boundary_poly = (x - Goldilocks::FromU64(1)) * (x - x_boundary);
        if (current.prefix - interpolant - current.boundary * boundary_poly != Goldilocks::FromU64(0)) {
            return false;
        }

        const Goldilocks c = EvaluateConstraints(current, next_row.prefix, public_point, weights);
        const Goldilocks z_mask = x.Pow(trace_length) - Goldilocks::FromU64(1);
        if (z_mask.IsZero()) {
            // Z_T(x) must be invertible at every coset query point. The current
            // T=128, shift=7 parameters satisfy this, but keep the check for
            // future parameter changes and reject malformed proofs explicitly.
            return false;
        }
        const Goldilocks c_total = c + z_mask * current.quotient_randomizer;
        if (c_total * (x - x_last) != z_mask * query.quotient) {
            return false;
        }

        Goldilocks expected_l = l_coefficients[STARK_TRACE_COLUMNS] * query.quotient;
        for (size_t column = 0; column < STARK_TRACE_COLUMNS; ++column) {
            expected_l += l_coefficients[column] * query.trace_here[column];
        }
        if (expected_l != l_value) {
            return false;
        }
    }

    return true;
}

bool ProvePqctStark(const PqctStatement& statement,
                    const PqctWitness& witness,
                    const PqctTxContext& context,
                    const Hash256& randomness_seed,
                    PqctStarkProof& proof)
{
    return ProvePqctStarkWithDomains(statement, witness, context, randomness_seed,
                                     STARK_TRANSCRIPT_DOMAIN, STARK_FRI_DOMAIN, false, proof);
}

bool VerifyPqctStark(const PqctStatement& statement,
                     const PqctTxContext& context,
                     const PqctStarkProof& proof)
{
    return VerifyPqctStarkWithDomains(statement, context, proof,
                                      STARK_TRANSCRIPT_DOMAIN, STARK_FRI_DOMAIN, false);
}

bool ProvePqctStarkV5(const PqctStatement& statement,
                      const PqctWitness& witness,
                      const PqctTxContext& context,
                      const Hash256& randomness_seed,
                      PqctStarkProofV5& proof)
{
    Transcript seed_rng("pqct-stark-v5-seed");
    seed_rng.Absorb(randomness_seed);
    const Hash256 first_seed = seed_rng.SqueezeHash("pqct-stark-v5-seed-a");
    const Hash256 second_seed = seed_rng.SqueezeHash("pqct-stark-v5-seed-b");

    if (!ProvePqctStarkWithDomains(statement, witness, context, first_seed,
                                   STARK_V5_FIRST_TRANSCRIPT_DOMAIN,
                                   STARK_V5_FIRST_FRI_DOMAIN, true, proof.first)) {
        return false;
    }
    return ProvePqctStarkWithDomains(statement, witness, context, second_seed,
                                     STARK_V5_SECOND_TRANSCRIPT_DOMAIN,
                                     STARK_V5_SECOND_FRI_DOMAIN, true, proof.second);
}

bool VerifyPqctStarkV5(const PqctStatement& statement,
                       const PqctTxContext& context,
                       const PqctStarkProofV5& proof)
{
    if (proof.first.trace_length != proof.second.trace_length) {
        return false;
    }
    return VerifyPqctStarkWithDomains(statement, context, proof.first,
                                      STARK_V5_FIRST_TRANSCRIPT_DOMAIN,
                                      STARK_V5_FIRST_FRI_DOMAIN, true) &&
           VerifyPqctStarkWithDomains(statement, context, proof.second,
                                      STARK_V5_SECOND_TRANSCRIPT_DOMAIN,
                                      STARK_V5_SECOND_FRI_DOMAIN, true);
}

} // namespace pqct
