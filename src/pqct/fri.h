// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#ifndef RCPU_PQCT_FRI_H
#define RCPU_PQCT_FRI_H

#include <pqct/goldilocks.h>
#include <pqct/merkle.h>

#include <cstddef>
#include <optional>
#include <string>
#include <vector>

namespace pqct {

/** Leaf hash used by the FRI L-tree; exposed so the STARK spot checks use the same tree. */
Hash256 FriLeafHash(const Goldilocks& value);

/**
 * One FRI query opening for one folded layer. `first` is the value at the
 * queried index and `second` is the value at its additive inverse in the
 * layer's multiplicative domain.
 */
struct FriLayerOpening {
    Goldilocks first{};
    Goldilocks second{};
    std::vector<Hash256> first_path;
    std::vector<Hash256> second_path;
};

struct FriQueryProof {
    size_t index{0};
    std::vector<FriLayerOpening> layers;
};

/**
 * A FRI low-degree-test proof for a polynomial whose evaluations are on a
 * power-of-two subgroup. `roots[0]` is the initial evaluation commitment.
 *
 * This is a prototype with caller-selected parameters. It is not a
 * zero-knowledge proof: it opens evaluations of the committed vector. The
 * terminal layer is committed in `final_root` and every terminal value must be
 * equal to `final_value`. It also does not by itself bind `roots[0]` to an
 * external STARK trace commitment; the STARK layer must do that and must choose
 * production soundness parameters.
 */
struct FriProof {
    size_t domain_size{0};
    size_t degree_bound{0};
    size_t num_queries{0};
    std::vector<Hash256> roots;
    Hash256 final_root{};
    Goldilocks final_value{};
    std::vector<Goldilocks> final_layer;
    std::vector<FriQueryProof> queries;
};

/**
 * Prove that `evaluations` (on the `domain_size` power-of-two subgroup) are
 * close to a polynomial of degree < `degree_bound`.
 *
 * `degree_bound` and `domain_size` must be powers of two, degree_bound > 1,
 * and domain_size must be a multiple of degree_bound.
 *
 * `statement_binding` is an optional exact digest of the outer STARK
 * transcript. v5 supplies it so the FRI query challenge is attached to the
 * statement, context and trace/L commitments. Legacy v4 callers leave it
 * empty, preserving the old proof format.
 */
FriProof FriProve(const std::vector<Goldilocks>& evaluations,
                  size_t degree_bound,
                  size_t num_queries,
                  const std::string& domain,
                  const std::optional<Hash256>& statement_binding = std::nullopt);

/**
 * Verify a FRI proof. The caller must separately check that
 * `proof.roots[0]` is the commitment it expects and that the parameters are
 * the ones mandated by the protocol.
 */
bool FriVerify(const FriProof& proof,
               const std::string& domain,
               const std::optional<Hash256>& statement_binding = std::nullopt);

} // namespace pqct

#endif // RCPU_PQCT_FRI_H
