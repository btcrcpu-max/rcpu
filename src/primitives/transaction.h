// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PRIMITIVES_TRANSACTION_H
#define BITCOIN_PRIMITIVES_TRANSACTION_H

#include <attributes.h>
#include <consensus/amount.h>
#include <consensus/consensus.h>
#include <script/script.h>
#include <primitives/confidential.h>
#include <serialize.h>
#include <uint256.h>
#include <util/transaction_identifier.h> // IWYU pragma: export

#include <cstddef>
#include <cstdint>
#include <ios>
#include <limits>
#include <memory>
#include <numeric>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

/** An outpoint - a combination of a transaction hash and an index n into its vout */
class COutPoint
{
public:
    Txid hash;
    uint32_t n;

    static constexpr uint32_t NULL_INDEX = std::numeric_limits<uint32_t>::max();

    COutPoint(): n(NULL_INDEX) { }
    COutPoint(const Txid& hashIn, uint32_t nIn): hash(hashIn), n(nIn) { }

    SERIALIZE_METHODS(COutPoint, obj) { READWRITE(obj.hash, obj.n); }

    void SetNull() { hash.SetNull(); n = NULL_INDEX; }
    bool IsNull() const { return (hash.IsNull() && n == NULL_INDEX); }

    friend bool operator<(const COutPoint& a, const COutPoint& b)
    {
        return std::tie(a.hash, a.n) < std::tie(b.hash, b.n);
    }

    friend bool operator==(const COutPoint& a, const COutPoint& b)
    {
        return (a.hash == b.hash && a.n == b.n);
    }

    friend bool operator!=(const COutPoint& a, const COutPoint& b)
    {
        return !(a == b);
    }

    std::string ToString() const;
};

/** An input of a transaction.  It contains the location of the previous
 * transaction's output that it claims and a signature that matches the
 * output's public key.
 */
// RCPU: transaction version marking confidential-transactions (CT) serialization.
static constexpr int32_t CT_VERSION = 3;

// RCPU: PQ CT version 4. It uses the normal vin/vout structure with the PQCT
// value prefix, witness-carried ML-DSA signatures, and the vchPqctProof and
// nPqctFee fields below. Consensus activation is gated separately.
static constexpr int32_t PQCT_VERSION = 4;

// RCPU: PQ CT version 5. Same CT value prefixes and witness-carried ML-DSA
// signatures as v4, but the PQCTSTK5 proof lives in the first input's witness
// stack instead of the non-witness vchPqctProof field. The base proof field is
// empty for v5. Version 5 is gated by nPQCTV5ActivationHeight.
static constexpr int32_t PQCT_V5_VERSION = 5;

inline constexpr bool IsPqctVersion(int32_t version)
{
    return version == PQCT_VERSION || version == PQCT_V5_VERSION;
}

// Upper bound used at transaction deserialization and structural validation.
// The current proof is ~382 KiB; proof compression will lower the serialized
// size without changing this wire format.
static constexpr size_t MAX_PQCT_PROOF_BYTES = 1000000;

/**
 * Serialization modes are now passed explicitly to CTxIn/CTxOut
 * (de)serialization instead of being read from hidden thread-local state.
 * The mode is derived from the transaction version at a single decision point
 * (see SerializeTransaction/UnserializeTransaction) and, where a CTxOut is
 * serialized directly (sighash hashes, PSBT), from the governing transaction's
 * version as well. A missed mode can no longer silently serialize a
 * confidential output in legacy format (dropping commitment, nonce and
 * rangeproof), because omitting the argument is a compile error.
 */

/** Serialize a vector of CTxIn/CTxOut in explicit CT or legacy mode.
 *  Wire format is identical to the default vector serialization: a
 *  compact-size length prefix followed by each element. */
template <typename Stream, typename T>
void SerializeVec(Stream& s, const std::vector<T>& v, bool fCT)
{
    WriteCompactSize(s, v.size());
    for (const auto& e : v) {
        e.Serialize(s, fCT);
    }
}

/** Inverse of SerializeVec. Mirrors the default vector deserialization
 *  (serialize.h VectorFormatter): ReadCompactSize bounds the element count,
 *  and memory is allocated in 5 MiB batches so an attacker must actually
 *  provide X bytes before we allocate X+5 MiB. */
template <typename Stream, typename T>
void UnserializeVec(Stream& s, std::vector<T>& v, bool fCT)
{
    v.clear();
    const size_t nSize = ReadCompactSize(s);
    size_t allocated = 0;
    while (allocated < nSize) {
        static_assert(sizeof(T) <= MAX_VECTOR_ALLOCATE, "Vector element size too large");
        allocated = std::min(nSize, allocated + MAX_VECTOR_ALLOCATE / sizeof(T));
        v.reserve(allocated);
        while (v.size() < allocated) {
            v.emplace_back();
            v.back().Unserialize(s, fCT);
        }
    }
}

class CTxIn
{
public:
    COutPoint prevout;
    CScript scriptSig;
    uint32_t nSequence;
    CScriptWitness scriptWitness; //!< Only serialized through CTransaction
    CConfidentialValue nValue; //!< Confidential value commitment (CT mode only)

    /**
     * Setting nSequence to this value for every input in a transaction
     * disables nLockTime/IsFinalTx().
     * It fails OP_CHECKLOCKTIMEVERIFY/CheckLockTime() for any input that has
     * it set (BIP 65).
     * It has SEQUENCE_LOCKTIME_DISABLE_FLAG set (BIP 68/112).
     */
    static const uint32_t SEQUENCE_FINAL = 0xffffffff;
    /**
     * This is the maximum sequence number that enables both nLockTime and
     * OP_CHECKLOCKTIMEVERIFY (BIP 65).
     * It has SEQUENCE_LOCKTIME_DISABLE_FLAG set (BIP 68/112).
     */
    static const uint32_t MAX_SEQUENCE_NONFINAL{SEQUENCE_FINAL - 1};

    // Below flags apply in the context of BIP 68. BIP 68 requires the tx
    // version to be set to 2, or higher.
    /**
     * If this flag is set, CTxIn::nSequence is NOT interpreted as a
     * relative lock-time.
     * It skips SequenceLocks() for any input that has it set (BIP 68).
     * It fails OP_CHECKSEQUENCEVERIFY/CheckSequence() for any input that has
     * it set (BIP 112).
     */
    static const uint32_t SEQUENCE_LOCKTIME_DISABLE_FLAG = (1U << 31);

    /**
     * If CTxIn::nSequence encodes a relative lock-time and this flag
     * is set, the relative lock-time has units of 512 seconds,
     * otherwise it specifies blocks with a granularity of 1. */
    static const uint32_t SEQUENCE_LOCKTIME_TYPE_FLAG = (1 << 22);

    /**
     * If CTxIn::nSequence encodes a relative lock-time, this mask is
     * applied to extract that lock-time from the sequence field. */
    static const uint32_t SEQUENCE_LOCKTIME_MASK = 0x0000ffff;

    /**
     * In order to use the same number of bits to encode roughly the
     * same wall-clock duration, and because blocks are naturally
     * limited to occur every 600s on average, the minimum granularity
     * for time-based relative lock-time is fixed at 512 seconds.
     * Converting from CTxIn::nSequence to seconds is performed by
     * multiplying by 512 = 2^9, or equivalently shifting up by
     * 9 bits. */
    static const int SEQUENCE_LOCKTIME_GRANULARITY = 9;

    CTxIn()
    {
        nSequence = SEQUENCE_FINAL;
    }

    explicit CTxIn(COutPoint prevoutIn, CScript scriptSigIn=CScript(), uint32_t nSequenceIn=SEQUENCE_FINAL);
    CTxIn(Txid hashPrevTx, uint32_t nOut, CScript scriptSigIn=CScript(), uint32_t nSequenceIn=SEQUENCE_FINAL);

    template <typename Stream>
    inline void Serialize(Stream& s, bool fCT) const {
        s << prevout << scriptSig << nSequence;
        if (fCT) {
            s << nValue;
        }
    }
    template <typename Stream>
    inline void Unserialize(Stream& s, bool fCT) {
        s >> prevout >> scriptSig >> nSequence;
        if (fCT) {
            s >> nValue;
        } else {
            nValue.SetNull();
        }
    }

    friend bool operator==(const CTxIn& a, const CTxIn& b)
    {
        // RCPU CT: nValue (the spent output's commitment) is part of the input
        // identity in CT mode. For legacy transactions nValue is always null
        // on both sides, so this comparison is a no-op there.
        return (a.prevout   == b.prevout &&
                a.scriptSig == b.scriptSig &&
                a.nSequence == b.nSequence &&
                a.nValue    == b.nValue);
    }

    friend bool operator!=(const CTxIn& a, const CTxIn& b)
    {
        return !(a == b);
    }

    std::string ToString() const;
};

class RangeproofTooLargeError : public std::ios_base::failure
{
public:
    explicit RangeproofTooLargeError(const std::string& message) : std::ios_base::failure(message) {}
};

/** An output of a transaction.  It contains the public key that the next input
 * must be able to sign with to claim it.
 */
class CTxOut
{
public:
    CConfidentialValue nValue;
    CConfidentialNonce nNonce;
    std::vector<unsigned char> vchRangeproof; //!< Range proof (CT mode only)
    CScript scriptPubKey;

    CTxOut()
    {
        SetNull();
    }

    CTxOut(const CAmount& nValueIn, CScript scriptPubKeyIn);

    template <typename Stream>
    inline void Serialize(Stream& s, bool fCT) const {
        if (fCT) {
            s << nValue;
            s << nNonce;
            s << vchRangeproof;
        } else {
            s << (nValue.IsExplicit() ? nValue.GetAmount() : CAmount(0));
        }
        s << scriptPubKey;
    }
    template <typename Stream>
    inline void Unserialize(Stream& s, bool fCT) {
        if (fCT) {
            s >> nValue;
            s >> nNonce;
            s >> vchRangeproof;
            // RCPU hardening (A-3): reject range proofs larger than
            // MAX_RANGEPROOF_SIZE (5134) at the deserialization boundary.
            // Previously the CompactSize-declared vector was fully allocated
            // before any size check ran; with serialize.h::MAX_SIZE = 33.5 MiB
            // an attacker could declare ~19 proofs of ~1.75 MiB each in a
            // single transaction before the mempool/consensus check at
            // tx_verify.cpp ran. Rejecting here keeps the P2P/script/UTXO
            // callers from even seeing oversized proofs, and the stream-level
            // throw propagates cleanly up to each protocol handler. This is
            // a hardening guard; correctness already has a duplicate check in
            // CheckTxInputs / VerifyAmounts.
            if (vchRangeproof.size() > MAX_RANGEPROOF_SIZE) {
                throw RangeproofTooLargeError(
                    std::string{"rangeproof too large ("} +
                    std::to_string(vchRangeproof.size()) + " > " +
                    std::to_string(MAX_RANGEPROOF_SIZE) + ")");
            }
        } else {
            CAmount value;
            s >> value;
            nValue.SetToAmount(value);
            nNonce.SetNull();
        }
        s >> scriptPubKey;
    }

    void SetNull()
    {
        nValue.SetToAmount(-1);
        nNonce.SetNull();
        vchRangeproof.clear();
        scriptPubKey.clear();
    }

    bool IsNull() const
    {
        return (nValue.IsExplicit() && nValue.GetAmount() == -1);
    }

    // RCPU CT: a fee output carries the explicit transaction fee. It has an
    // empty scriptPubKey and an explicit value. Empty scriptPubKey is
    // anyone-can-spend under the script interpreter, so fee outputs must be
    // excluded from the UTXO set (see CCoinsViewCache::AddCoin) and must never
    // appear on a coinbase (see CheckCoinbaseOutputsExplicit).
    bool IsFee() const
    {
        // RCPU: a default-constructed / spent output (explicit -1, empty
        // script) must not be mistaken for a fee output. IsNull() uses the
        // explicit -1 representation, unlike CConfidentialValue::IsNull()
        // (which checks for an empty commitment vector).
        return !IsNull() && nValue.IsExplicit() && scriptPubKey.empty();
    }

    friend bool operator==(const CTxOut& a, const CTxOut& b)
    {
        // RCPU CT: two outputs with identical commitment and nonce but
        // different rangeproofs are distinct UTXO semantic objects.
        return (a.nValue        == b.nValue &&
                a.nNonce        == b.nNonce &&
                a.vchRangeproof == b.vchRangeproof &&
                a.scriptPubKey  == b.scriptPubKey);
    }

    friend bool operator!=(const CTxOut& a, const CTxOut& b)
    {
        return !(a == b);
    }

    std::string ToString() const;
};

struct CMutableTransaction;

struct TransactionSerParams {
    const bool allow_witness;
    SER_PARAMS_OPFUNC
};
static constexpr TransactionSerParams TX_WITH_WITNESS{.allow_witness = true};
static constexpr TransactionSerParams TX_NO_WITNESS{.allow_witness = false};

/**
 * Basic transaction serialization format:
 * - int32_t nVersion
 * - std::vector<CTxIn> vin
 * - std::vector<CTxOut> vout
 * - uint32_t nLockTime
 *
 * Extended transaction serialization format:
 * - int32_t nVersion
 * - unsigned char dummy = 0x00
 * - unsigned char flags (!= 0)
 * - std::vector<CTxIn> vin
 * - std::vector<CTxOut> vout
 * - if (flags & 1):
 *   - CScriptWitness scriptWitness; (deserialized into CTxIn)
 * - uint32_t nLockTime
 *
 * PQ CT v4 uses the normal witness transaction structure with CT-style
 * vin/vout serialization for the PQCT value prefix, followed by:
 * - std::vector<unsigned char> vchPqctProof
 * - CAmount nPqctFee
 * - uint32_t nLockTime
 *
 * Input signatures/public keys live in the witness stack. The proof and fee
 * fields are part of the non-witness serialization.
 */
template<typename Stream, typename TxType>
void UnserializeTransaction(TxType& tx, Stream& s, const TransactionSerParams& params)
{
    const bool fAllowWitness = params.allow_witness;

    s >> tx.nVersion;
    tx.vchPqctProof.clear();
    tx.nPqctFee = 0;

    // Single decision point: the transaction version selects the serialization
    // mode for every input and output below. PQ CT v4 uses the CT wire
    // encoding for the input/output value fields.
    const bool fCT = tx.nVersion == CT_VERSION || IsPqctVersion(tx.nVersion);
    unsigned char flags = 0;
    tx.vin.clear();
    tx.vout.clear();
    /* Try to read the vin. In case the dummy is there, this will be read as an empty vector. */
    UnserializeVec(s, tx.vin, fCT);
    if (tx.vin.size() == 0 && fAllowWitness) {
        /* We read a dummy or an empty vin. */
        s >> flags;
        if (flags != 0) {
            UnserializeVec(s, tx.vin, fCT);
            UnserializeVec(s, tx.vout, fCT);
        }
    } else {
        /* We read a non-empty vin. Assume a normal vout follows. */
        UnserializeVec(s, tx.vout, fCT);
    }
    if ((flags & 1) && fAllowWitness) {
        /* The witness flag is present, and we support witnesses. */
        flags ^= 1;
        for (size_t i = 0; i < tx.vin.size(); i++) {
            s >> tx.vin[i].scriptWitness.stack;
        }
        if (!tx.HasWitness()) {
            /* It's illegal to encode witnesses when all witness stacks are empty. */
            throw std::ios_base::failure("Superfluous witness record");
        }
    }
    if (flags) {
        /* Unknown flag in the serialization */
        throw std::ios_base::failure("Unknown transaction optional data");
    }
    if (IsPqctVersion(tx.nVersion)) {
        s >> tx.vchPqctProof;
        if (tx.vchPqctProof.size() > MAX_PQCT_PROOF_BYTES) {
            throw std::ios_base::failure("PQ CT proof too large");
        }
        s >> tx.nPqctFee;
    }
    s >> tx.nLockTime;
}

template<typename Stream, typename TxType>
void SerializeTransaction(const TxType& tx, Stream& s, const TransactionSerParams& params)
{
    const bool fAllowWitness = params.allow_witness;

    const bool fCT = tx.nVersion == CT_VERSION || IsPqctVersion(tx.nVersion);
    s << tx.nVersion;
    unsigned char flags = 0;
    // Consistency check
    if (fAllowWitness) {
        /* Check whether witnesses need to be serialized. */
        if (tx.HasWitness()) {
            flags |= 1;
        }
    }
    if (flags) {
        /* Use extended format in case witnesses are to be serialized. */
        std::vector<CTxIn> vinDummy;
        SerializeVec(s, vinDummy, fCT);
        s << flags;
    }
    SerializeVec(s, tx.vin, fCT);
    SerializeVec(s, tx.vout, fCT);
    if (flags & 1) {
        for (size_t i = 0; i < tx.vin.size(); i++) {
            s << tx.vin[i].scriptWitness.stack;
        }
    }
    if (IsPqctVersion(tx.nVersion)) {
        s << tx.vchPqctProof;
        s << tx.nPqctFee;
    }
    s << tx.nLockTime;
}

template<typename TxType>
inline CAmount CalculateOutputValue(const TxType& tx)
{
    return std::accumulate(tx.vout.cbegin(), tx.vout.cend(), CAmount{0}, [](CAmount sum, const auto& txout) {
        if (!txout.nValue.IsExplicit() || txout.IsFee()) return sum;
        return sum + txout.nValue.GetAmount();
    });
}


/** The basic transaction that is broadcasted on the network and contained in
 * blocks.  A transaction can contain multiple inputs and outputs.
 */
class CTransaction
{
public:
    // Default transaction version.
    static const int32_t CURRENT_VERSION=2;

    // The local variables are made const to prevent unintended modification
    // without updating the cached hash value. However, CTransaction is not
    // actually immutable; deserialization and assignment are implemented,
    // and bypass the constness. This is safe, as they update the entire
    // structure, including the hash.
    const std::vector<CTxIn> vin;
    const std::vector<CTxOut> vout;
    const int32_t nVersion;
    const uint32_t nLockTime;
    const std::vector<unsigned char> vchPqctProof; //!< PQ CT v4 STARK proof
    const CAmount nPqctFee{0};                  //!< PQ CT v4 public fee

private:
    /** Memory only. */
    const bool m_has_witness;
    const Txid hash;
    const Wtxid m_witness_hash;

    Txid ComputeHash() const;
    Wtxid ComputeWitnessHash() const;

    bool ComputeHasWitness() const;

public:
    /** Convert a CMutableTransaction into a CTransaction. */
    explicit CTransaction(const CMutableTransaction& tx);
    explicit CTransaction(CMutableTransaction&& tx);

    template <typename Stream>
    inline void Serialize(Stream& s) const {
        SerializeTransaction(*this, s, s.GetParams());
    }

    /** This deserializing constructor is provided instead of an Unserialize method.
     *  Unserialize is not possible, since it would require overwriting const fields. */
    template <typename Stream>
    CTransaction(deserialize_type, const TransactionSerParams& params, Stream& s) : CTransaction(CMutableTransaction(deserialize, params, s)) {}
    template <typename Stream>
    CTransaction(deserialize_type, ParamsStream<TransactionSerParams,Stream>& s) : CTransaction(CMutableTransaction(deserialize, s)) {}

    bool IsNull() const {
        return vin.empty() && vout.empty();
    }

    const Txid& GetHash() const LIFETIMEBOUND { return hash; }
    const Wtxid& GetWitnessHash() const LIFETIMEBOUND { return m_witness_hash; };

    // Return sum of txouts.
    CAmount GetValueOut() const;

    // RCPU CT: sum of explicit fee outputs (0 for non-CT transactions).
    CAmount GetFeeOut() const;

    /**
     * Get the total transaction size in bytes, including witness data.
     * "Total Size" defined in BIP141 and BIP144.
     * @return Total transaction size in bytes
     */
    unsigned int GetTotalSize() const;

    bool IsCoinBase() const
    {
        return (vin.size() == 1 && vin[0].prevout.IsNull());
    }

    friend bool operator==(const CTransaction& a, const CTransaction& b)
    {
        return a.hash == b.hash;
    }

    friend bool operator!=(const CTransaction& a, const CTransaction& b)
    {
        return a.hash != b.hash;
    }

    std::string ToString() const;

    bool HasWitness() const { return m_has_witness; }
};

/** A mutable version of CTransaction. */
struct CMutableTransaction
{
    std::vector<CTxIn> vin;
    std::vector<CTxOut> vout;
    int32_t nVersion;
    uint32_t nLockTime;
    std::vector<unsigned char> vchPqctProof; //!< PQ CT v4 STARK proof
    CAmount nPqctFee{0};                     //!< PQ CT v4 public fee

    explicit CMutableTransaction();
    explicit CMutableTransaction(const CTransaction& tx);

    template <typename Stream>
    inline void Serialize(Stream& s) const {
        SerializeTransaction(*this, s, s.GetParams());
    }

    template <typename Stream>
    inline void Unserialize(Stream& s) {
        UnserializeTransaction(*this, s, s.GetParams());
    }

    template <typename Stream>
    CMutableTransaction(deserialize_type, const TransactionSerParams& params, Stream& s) {
        UnserializeTransaction(*this, s, params);
    }

    template <typename Stream>
    CMutableTransaction(deserialize_type, ParamsStream<TransactionSerParams,Stream>& s) {
        Unserialize(s);
    }

    /** Compute the hash of this CMutableTransaction. This is computed on the
     * fly, as opposed to GetHash() in CTransaction, which uses a cached result.
     */
    Txid GetHash() const;

    bool HasWitness() const
    {
        for (size_t i = 0; i < vin.size(); i++) {
            if (!vin[i].scriptWitness.IsNull()) {
                return true;
            }
        }
        return false;
    }
};

typedef std::shared_ptr<const CTransaction> CTransactionRef;
template <typename Tx> static inline CTransactionRef MakeTransactionRef(Tx&& txIn) { return std::make_shared<const CTransaction>(std::forward<Tx>(txIn)); }

/** A generic txid reference (txid or wtxid). */
class GenTxid
{
    bool m_is_wtxid;
    uint256 m_hash;
    GenTxid(bool is_wtxid, const uint256& hash) : m_is_wtxid(is_wtxid), m_hash(hash) {}

public:
    static GenTxid Txid(const uint256& hash) { return GenTxid{false, hash}; }
    static GenTxid Wtxid(const uint256& hash) { return GenTxid{true, hash}; }
    bool IsWtxid() const { return m_is_wtxid; }
    const uint256& GetHash() const LIFETIMEBOUND { return m_hash; }
    friend bool operator==(const GenTxid& a, const GenTxid& b) { return a.m_is_wtxid == b.m_is_wtxid && a.m_hash == b.m_hash; }
    friend bool operator<(const GenTxid& a, const GenTxid& b) { return std::tie(a.m_is_wtxid, a.m_hash) < std::tie(b.m_is_wtxid, b.m_hash); }
};

#endif // BITCOIN_PRIMITIVES_TRANSACTION_H
