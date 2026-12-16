// Copyright (c) 2026 The RCPU developers
// Distributed under the MIT software license.

#ifndef RCPU_PQCT_MERKLE_H
#define RCPU_PQCT_MERKLE_H

#include <pqct/goldilocks.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <vector>

namespace pqct {

using Hash256 = std::array<unsigned char, 32>;

/** SHA-256 over an arbitrary byte range. */
Hash256 Sha256(const unsigned char* data, size_t len);

/**
 * Hash a leaf as:
 *   SHA256(0x00 || domain_le64 || value_count_le64 || value_0_le64 || ...)
 */
Hash256 HashLeaf(const std::vector<Goldilocks>& values, uint64_t domain);

/** Hash two child digests as SHA256(0x01 || left || right). */
Hash256 HashNode(const Hash256& left, const Hash256& right);

/**
 * A binary Merkle tree over pre-hashed leaves. If a layer has an odd number
 * of nodes, the last node is paired with itself.
 */
class MerkleTree
{
public:
    explicit MerkleTree(std::vector<Hash256> leaves);

    const Hash256& Root() const;
    size_t Size() const;
    size_t Depth() const;

    /** Fill path with siblings from leaf level to root level. */
    bool Open(size_t index, std::vector<Hash256>& path) const;

    static bool Verify(const Hash256& root, size_t index, const Hash256& leaf,
                       const std::vector<Hash256>& path);

private:
    std::vector<std::vector<Hash256>> m_layers;
};

} // namespace pqct

#endif // RCPU_PQCT_MERKLE_H
