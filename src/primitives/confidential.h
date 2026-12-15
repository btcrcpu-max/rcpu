// Copyright (c) 2015 Gregory Maxwell
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PRIMITIVES_CONFIDENTIAL_H
#define BITCOIN_PRIMITIVES_CONFIDENTIAL_H

#include <consensus/amount.h>
#include <crypto/common.h>
#include <serialize.h>
#include <span.h>
#include <util/strencodings.h>

#include <cstddef>
#include <cstring>
#include <vector>

/** Global flag: confidential-transaction mode (Elements-style g_con_elementsmode). */
extern bool g_con_elementsmode;

/**
 * Confidential values and nonces share enough code in common that it makes
 * sense to define a common abstract base class.
 *
 * Serialization layout:
 *   byte 0            : version/prefix
 *     0x00            : null (no data follows)
 *     0x01            : explicit value (nExplicitSize-1 bytes follow)
 *     PrefixA/PrefixB : committed value (33-byte compressed EC point follows)
 *     PrefixC         : committed value (33-byte X-only / HKDF path follows)
 */
// Default PrefixC=0xFF avoids duplicate-case with 0/1/PrefixA/PrefixB
// in Unserialize when a specialization does not supply a PrefixC.
template<size_t ExplicitSize, unsigned char PrefixA, unsigned char PrefixB, unsigned char PrefixC = 0xFF>
class CConfidentialCommitment
{
public:
    static const size_t nExplicitSize = ExplicitSize;
    static const size_t nCommittedSize = 33;

    std::vector<unsigned char> vchCommitment;

    CConfidentialCommitment() { SetNull(); }

    template <typename Stream>
    inline void Serialize(Stream& s) const {
        unsigned char version = vchCommitment.empty()? 0: vchCommitment[0];
        s << version;
        if (vchCommitment.size() > 1) {
            for (size_t i = 0; i < vchCommitment.size() - 1; i++) {
                s << vchCommitment[i + 1];
            }
        }
    }

    template <typename Stream>
    inline void Unserialize(Stream& s) {
        unsigned char version{0};
        s >> version;
        switch (version) {
            /* Null */
            case 0:
                vchCommitment.clear();
                return;
            /* Explicit value */
            case 1:
                vchCommitment.resize(nExplicitSize);
                break;
            /* Confidential commitment */
            case PrefixA:
            case PrefixB:
            case PrefixC:
                vchCommitment.resize(nCommittedSize);
                break;
            /* Invalid serialization! */
            default:
                throw std::ios_base::failure("Unrecognized serialization prefix");
        }
        vchCommitment[0] = version;
        if (vchCommitment.size() > 1) {
            s >> Span<unsigned char>(vchCommitment.data() + 1, vchCommitment.size()-1);
        }
    }

    /* Null is the default state when no explicit or confidential value has
     * been set. */
    bool IsNull() const { return vchCommitment.empty(); }
    void SetNull() { vchCommitment.clear(); }

    bool IsExplicit() const
    {
        return vchCommitment.size()==nExplicitSize && vchCommitment[0]==1;
    }

    bool IsCommitment() const
    {
        return vchCommitment.size()==nCommittedSize && (vchCommitment[0]==PrefixA || vchCommitment[0]==PrefixB || vchCommitment[0]==PrefixC);
    }

    bool IsValid() const
    {
        return IsNull() || IsExplicit() || IsCommitment();
    }

    std::string GetHex() const { return HexStr(MakeByteSpan(vchCommitment)); }

    friend bool operator==(const CConfidentialCommitment& a, const CConfidentialCommitment& b)
    {
        return a.vchCommitment == b.vchCommitment;
    }

    friend bool operator!=(const CConfidentialCommitment& a, const CConfidentialCommitment& b)
    {
        return !(a == b);
    }
};

/** A 33-byte commitment to a confidential value, or a 64-bit explicit value. */
class CConfidentialValue : public CConfidentialCommitment<9, 8, 9, 0x0A>
{
public:
    static constexpr unsigned char LEGACY_COMMITMENT_A{0x08};
    static constexpr unsigned char LEGACY_COMMITMENT_B{0x09};
    static constexpr unsigned char PQCT_COMMITMENT_PREFIX{0x0A};

    CConfidentialValue() { SetNull(); }
    CConfidentialValue(CAmount nAmount) { SetToAmount(nAmount); }

    template <typename Stream>
    inline void Unserialize(Stream& s) {
        CConfidentialCommitment::Unserialize(s);
    }

    /* An explicit value is called an amount. The first byte indicates it is
     * an explicit value, and the remaining 8 bytes is the value serialized as
     * a 64-bit big-endian integer. */
    CAmount GetAmount() const
    {
        if (!IsExplicit()) return 0;
        return ReadBE64(&vchCommitment[1]);
    }
    void SetToAmount(CAmount nAmount);

    /** Legacy CT commitments use the original secp256k1 point prefixes. */
    bool IsCommitment() const
    {
        return vchCommitment.size() == nCommittedSize &&
               (vchCommitment[0] == LEGACY_COMMITMENT_A ||
                vchCommitment[0] == LEGACY_COMMITMENT_B);
    }

    /** PQ CT commitment: 0x0a followed by a 32-byte Goldilocks-based value. */
    bool IsPqctCommitment() const
    {
        return vchCommitment.size() == nCommittedSize &&
               vchCommitment[0] == PQCT_COMMITMENT_PREFIX;
    }

    bool IsValid() const
    {
        return IsNull() || IsExplicit() || IsCommitment() || IsPqctCommitment();
    }

    bool SetToPqctCommitment(const unsigned char* data, size_t len)
    {
        if (data == nullptr || len != nCommittedSize - 1) {
            return false;
        }
        vchCommitment.assign(nCommittedSize, 0);
        vchCommitment[0] = PQCT_COMMITMENT_PREFIX;
        std::memcpy(vchCommitment.data() + 1, data, len);
        return true;
    }

    bool GetPqctCommitment(unsigned char* out) const
    {
        if (out == nullptr || !IsPqctCommitment()) {
            return false;
        }
        std::memcpy(out, vchCommitment.data() + 1, nCommittedSize - 1);
        return true;
    }
};

/**
 * A 33-byte data field that typically is used to convey to the
 * recipient the ECDH ephemeral key (an EC point) for deriving the
 * transaction output blinding factor. */
class CConfidentialNonce : public CConfidentialCommitment<33, 2, 3, 4>
{
public:
    CConfidentialNonce() { SetNull(); }
};

#endif // BITCOIN_PRIMITIVES_CONFIDENTIAL_H
