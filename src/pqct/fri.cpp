// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#include <pqct/fri.h>

#include <pqct/ntt.h>
#include <pqct/transcript.h>

#include <algorithm>
#include <cassert>
#include <utility>

namespace pqct {
namespace {

static constexpr uint64_t FRI_LEAF_DOMAIN = 0x46524901ULL;
static constexpr const char* FRI_FOLD_LABEL = "pqct-fri-fold-v1";
static constexpr const char* FRI_QUERY_LABEL = "pqct-fri-query-v1";

bool IsPowerOfTwo(size_t value)
{
    return value != 0 && (value & (value - 1)) == 0;
}

size_t Log2(size_t value)
{
    size_t result = 0;
    while (value > 1) {
        value >>= 1;
        ++result;
    }
    return result;
}

Hash256 FriLeaf(const Goldilocks& value)
{
    return HashLeaf(std::vector<Goldilocks>{value}, FRI_LEAF_DOMAIN);
}

MerkleTree BuildTree(const std::vector<Goldilocks>& evaluations)
{
    std::vector<Hash256> leaves;
    leaves.reserve(evaluations.size());
    for (const Goldilocks& value : evaluations) {
        leaves.push_back(FriLeaf(value));
    }
    return MerkleTree(std::move(leaves));
}

std::vector<Goldilocks> Fold(const std::vector<Goldilocks>& evaluations,
                             const Goldilocks& challenge)
{
    const size_t size = evaluations.size();
    const size_t half = size / 2;
    const Goldilocks root = RootOfUnity(size);
    const Goldilocks inv_two = Goldilocks::FromU64(2).Inverse();

    std::vector<Goldilocks> next(half);
    Goldilocks x = Goldilocks::FromU64(1);
    for (size_t i = 0; i < half; ++i) {
        const Goldilocks f_x = evaluations[i];
        const Goldilocks f_minus_x = evaluations[i + half];
        const Goldilocks even = (f_x + f_minus_x) * inv_two;
        const Goldilocks odd = (f_x - f_minus_x) * inv_two * x.Inverse();
        next[i] = even + challenge * odd;
        x *= root;
    }
    return next;
}

std::vector<size_t> GenerateQueries(Transcript& transcript, size_t domain_size, size_t count)
{
    assert(count > 0);
    assert(count <= domain_size);
    std::vector<size_t> indices;
    indices.reserve(count);
    while (indices.size() < count) {
        const size_t candidate = static_cast<size_t>(transcript.SqueezeU64(FRI_QUERY_LABEL) % domain_size);
        if (std::find(indices.begin(), indices.end(), candidate) == indices.end()) {
            indices.push_back(candidate);
        }
    }
    return indices;
}

} // namespace

Hash256 FriLeafHash(const Goldilocks& value)
{
    return FriLeaf(value);
}

FriProof FriProve(const std::vector<Goldilocks>& evaluations,
                  size_t degree_bound,
                  size_t num_queries,
                  const std::string& domain,
                  const std::optional<Hash256>& statement_binding)
{
    const size_t domain_size = evaluations.size();
    assert(IsPowerOfTwo(domain_size));
    assert(degree_bound > 1 && IsPowerOfTwo(degree_bound));
    assert(domain_size > degree_bound && domain_size % degree_bound == 0);
    assert(IsPowerOfTwo(domain_size / degree_bound));
    assert(num_queries > 0 && num_queries <= domain_size);

    const size_t rounds = Log2(degree_bound);

    FriProof proof;
    proof.domain_size = domain_size;
    proof.degree_bound = degree_bound;
    proof.num_queries = num_queries;
    proof.roots.reserve(rounds);
    proof.queries.reserve(num_queries);

    Transcript transcript(domain);
    if (statement_binding.has_value()) {
        transcript.Absorb(*statement_binding);
    }
    std::vector<std::vector<Goldilocks>> layers;
    std::vector<MerkleTree> trees;
    layers.reserve(rounds);
    trees.reserve(rounds);

    std::vector<Goldilocks> current = evaluations;
    for (size_t layer = 0; layer < rounds; ++layer) {
        layers.push_back(current);
        MerkleTree tree = BuildTree(current);
        proof.roots.push_back(tree.Root());
        transcript.Absorb(proof.roots.back());
        const Goldilocks challenge = transcript.SqueezeField(FRI_FOLD_LABEL);
        current = Fold(current, challenge);
        trees.push_back(std::move(tree));
    }

    proof.final_layer = current;
    proof.final_value = current[0];
    const MerkleTree final_tree = BuildTree(current);
    proof.final_root = final_tree.Root();
    transcript.Absorb(proof.final_root);
    transcript.Absorb(proof.final_value);

    const std::vector<size_t> query_indices = GenerateQueries(transcript, domain_size, num_queries);
    for (const size_t index : query_indices) {
        FriQueryProof query;
        query.index = index;
        query.layers.reserve(rounds);
        for (size_t layer = 0; layer < rounds; ++layer) {
            const size_t layer_size = domain_size >> layer;
            const size_t first_index = index & (layer_size - 1);
            const size_t second_index = (first_index + layer_size / 2) % layer_size;

            FriLayerOpening opening;
            opening.first = layers[layer][first_index];
            opening.second = layers[layer][second_index];
            bool opened = trees[layer].Open(first_index, opening.first_path);
            opened = opened && trees[layer].Open(second_index, opening.second_path);
            assert(opened);
            (void)opened;
            query.layers.push_back(std::move(opening));
        }
        proof.queries.push_back(std::move(query));
    }

    return proof;
}

bool FriVerify(const FriProof& proof,
               const std::string& domain,
               const std::optional<Hash256>& statement_binding)
{
    if (!IsPowerOfTwo(proof.domain_size) || !IsPowerOfTwo(proof.degree_bound)) {
        return false;
    }
    if (proof.degree_bound <= 1 || proof.domain_size <= proof.degree_bound) {
        return false;
    }
    if (proof.domain_size % proof.degree_bound != 0 ||
        !IsPowerOfTwo(proof.domain_size / proof.degree_bound)) {
        return false;
    }
    if (proof.num_queries == 0 || proof.num_queries > proof.domain_size) {
        return false;
    }

    const size_t rounds = Log2(proof.degree_bound);
    if (proof.roots.size() != rounds || proof.queries.size() != proof.num_queries) {
        return false;
    }

    Transcript transcript(domain);
    if (statement_binding.has_value()) {
        transcript.Absorb(*statement_binding);
    }
    std::vector<Goldilocks> challenges;
    challenges.reserve(rounds);
    for (const Hash256& root : proof.roots) {
        transcript.Absorb(root);
        challenges.push_back(transcript.SqueezeField(FRI_FOLD_LABEL));
    }
    const size_t final_layer_size = proof.domain_size / proof.degree_bound;
    if (proof.final_layer.size() != final_layer_size) {
        return false;
    }
    const MerkleTree final_tree = BuildTree(proof.final_layer);
    if (final_tree.Root() != proof.final_root) {
        return false;
    }
    for (const Goldilocks& value : proof.final_layer) {
        if (value != proof.final_value) {
            return false;
        }
    }
    transcript.Absorb(proof.final_root);
    transcript.Absorb(proof.final_value);

    const std::vector<size_t> query_indices = GenerateQueries(transcript, proof.domain_size, proof.num_queries);
    const Goldilocks inv_two = Goldilocks::FromU64(2).Inverse();

    for (size_t query_number = 0; query_number < proof.num_queries; ++query_number) {
        const FriQueryProof& query = proof.queries[query_number];
        if (query.index != query_indices[query_number] || query.layers.size() != rounds) {
            return false;
        }

        Goldilocks expected{};
        bool has_expected = false;
        for (size_t layer = 0; layer < rounds; ++layer) {
            const size_t layer_size = proof.domain_size >> layer;
            const size_t first_index = query.index & (layer_size - 1);
            const size_t second_index = (first_index + layer_size / 2) % layer_size;
            const FriLayerOpening& opening = query.layers[layer];

            const size_t expected_depth = Log2(layer_size);
            if (opening.first_path.size() != expected_depth ||
                opening.second_path.size() != expected_depth) {
                return false;
            }

            if (!MerkleTree::Verify(proof.roots[layer], first_index, FriLeaf(opening.first), opening.first_path)) {
                return false;
            }
            if (!MerkleTree::Verify(proof.roots[layer], second_index, FriLeaf(opening.second), opening.second_path)) {
                return false;
            }

            if (has_expected && opening.first != expected) {
                return false;
            }

            const Goldilocks x = RootOfUnity(layer_size).Pow(first_index);
            const Goldilocks even = (opening.first + opening.second) * inv_two;
            const Goldilocks odd = (opening.first - opening.second) * inv_two * x.Inverse();
            expected = even + challenges[layer] * odd;
            has_expected = true;
        }

        if (!has_expected || expected != proof.final_value) {
            return false;
        }
    }

    return true;
}

} // namespace pqct
