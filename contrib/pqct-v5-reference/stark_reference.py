#!/usr/bin/env python3
# Copyright (c) 2026 The RCPU developers
# Distributed under the MIT software license.
"""Independent Python verifier for the PQCTSTK5 STARK proof.

It is intentionally separate from the C++ STARK/FRI/transcript verifier. It
consumes the fixture written by `pqct_stark_proof_tests/v5_reference_fixture`.
This is an internal H-2 differential aid, not an audit or formal proof.
"""

import base64
import json
import os
import struct
import sys

from air_reference import P, add, apply_step, mul, sub, AMOUNT_BITS, COMMIT_DOMAIN, WIDTH, TRACE_STATES, TRACE_STEPS
from fri_reference import (
    FRI_FOLD_LABEL,
    Transcript,
    fri_verify,
    hash_leaf,
    hash_node,
    le64,
    root_of_unity,
)

TRACE_LEAF_DOMAIN = 0x53545201
QUOTIENT_LEAF_DOMAIN = 0x53545202
SHIFT = 7
TRACE_COLUMNS = 317
CONSTRAINT_COUNT = 318
COMMITMENT_WORDS = 4
FRI_LEAF_DOMAIN = 0x46524901
V5_FIRST_TRANSCRIPT = "pqct-stark-v5-a"
V5_FIRST_FRI = "pqct-stark-v5-fri-a"
V5_SECOND_TRANSCRIPT = "pqct-stark-v5-b"
V5_SECOND_FRI = "pqct-stark-v5-fri-b"


def be_u32(data, offset):
    return int.from_bytes(data[offset:offset + 4], "little"), offset + 4


def be_u64(data, offset):
    return int.from_bytes(data[offset:offset + 8], "little"), offset + 8


def read_fields(data, offset):
    count, offset = be_u32(data, offset)
    values = []
    for _ in range(count):
        values.append(int.from_bytes(data[offset:offset + 8], "little"))
        offset += 8
    return values, offset


def read_ref(data, offset, hashes):
    index, offset = be_u32(data, offset)
    return bytes(hashes[index]), offset


def read_path(data, offset, hashes):
    count, offset = be_u32(data, offset)
    path = []
    for _ in range(count):
        value, offset = read_ref(data, offset, hashes)
        path.append(value)
    return path, offset


def parse_stark_proof(data):
    if data[:8] != b"PQCTSTK4":
        raise ValueError("bad STARK magic")
    offset = 8
    trace_length, offset = be_u32(data, offset)
    count, offset = be_u32(data, offset)
    hashes = []
    for _ in range(count):
        hashes.append(data[offset:offset + 32])
        offset += 32
    trace_root, offset = read_ref(data, offset, hashes)
    quotient_root, offset = read_ref(data, offset, hashes)
    l_root, offset = read_ref(data, offset, hashes)
    query_count, offset = be_u32(data, offset)
    queries = []
    for _ in range(query_count):
        index, offset = be_u64(data, offset)
        trace_here, offset = read_fields(data, offset)
        trace_here_path, offset = read_path(data, offset, hashes)
        trace_next, offset = read_fields(data, offset)
        trace_next_path, offset = read_path(data, offset, hashes)
        quotient = int.from_bytes(data[offset:offset + 8], "little")
        offset += 8
        quotient_path, offset = read_path(data, offset, hashes)
        queries.append({
            "index": index,
            "trace_here": trace_here,
            "trace_here_path": trace_here_path,
            "trace_next": trace_next,
            "trace_next_path": trace_next_path,
            "quotient": quotient,
            "quotient_path": quotient_path,
        })
    domain_size, offset = be_u64(data, offset)
    degree_bound, offset = be_u64(data, offset)
    num_queries, offset = be_u64(data, offset)
    root_count, offset = be_u32(data, offset)
    roots = []
    for _ in range(root_count):
        value, offset = read_ref(data, offset, hashes)
        roots.append(value)
    final_root, offset = read_ref(data, offset, hashes)
    final_value = int.from_bytes(data[offset:offset + 8], "little")
    offset += 8
    final_count, offset = be_u32(data, offset)
    final_layer = []
    for _ in range(final_count):
        final_layer.append(int.from_bytes(data[offset:offset + 8], "little"))
        offset += 8
    fri_query_count, offset = be_u32(data, offset)
    fri_queries = []
    for _ in range(fri_query_count):
        index, offset = be_u64(data, offset)
        layer_count, offset = be_u32(data, offset)
        layers = []
        for _ in range(layer_count):
            first = int.from_bytes(data[offset:offset + 8], "little")
            offset += 8
            second = int.from_bytes(data[offset:offset + 8], "little")
            offset += 8
            first_path, offset = read_path(data, offset, hashes)
            second_path, offset = read_path(data, offset, hashes)
            layers.append({
                "first": first,
                "second": second,
                "first_path": first_path,
                "second_path": second_path,
            })
        fri_queries.append({"index": index, "layers": layers})
    return {
        "trace_length": trace_length,
        "trace_root": trace_root,
        "quotient_root": quotient_root,
        "l_root": l_root,
        "queries": queries,
        "fri": {
            "domain_size": domain_size,
            "degree_bound": degree_bound,
            "num_queries": num_queries,
            "roots": roots,
            "final_root": final_root,
            "final_value": final_value,
            "final_layer": final_layer,
            "queries": fri_queries,
        },
    }, offset


def parse_v5(data):
    if data[:8] != b"PQCTSTK5":
        raise ValueError("bad v5 magic")
    offset = 8
    first_len, offset = be_u64(data, offset)
    first_bytes = data[offset:offset + first_len]
    offset += first_len
    second_len, offset = be_u64(data, offset)
    second_bytes = data[offset:offset + second_len]
    offset += second_len
    if offset != len(data):
        raise ValueError("trailing v5 bytes")
    first, _ = parse_stark_proof(first_bytes)
    second, _ = parse_stark_proof(second_bytes)
    return first, second


def ntt(values, inverse):
    n = len(values)
    j = 0
    for i in range(1, n):
        bit = n >> 1
        while j & bit:
            j ^= bit
            bit >>= 1
        j ^= bit
        if i < j:
            values[i], values[j] = values[j], values[i]
    length = 2
    while length <= n:
        root = root_of_unity(length)
        if inverse:
            root = pow(root, P - 2, P)
        half = length >> 1
        for start in range(0, n, length):
            step = 1
            for j in range(half):
                even = values[start + j]
                odd = mul(values[start + j + half], step)
                values[start + j] = add(even, odd)
                values[start + j + half] = sub(even, odd)
                step = mul(step, root)
        length <<= 1
    if inverse:
        scale = pow(n, P - 2, P)
        for i in range(n):
            values[i] = mul(values[i], scale)


def interpolate(values):
    result = list(values)
    ntt(result, True)
    return result


def evaluate_polynomial(coefficients, x):
    result = 0
    for coefficient in reversed(coefficients):
        result = add(mul(result, x), coefficient)
    return result


def next_power_of_two(value):
    result = 1
    while result < value:
        result <<= 1
    return result


def hash_leaf_values(values, domain):
    return hash_leaf(values, domain)


def merkle_verify(root, index, leaf, path):
    current = leaf
    for sibling in path:
        if index & 1:
            current = hash_node(sibling, current)
        else:
            current = hash_node(current, sibling)
        index >>= 1
    return index == 0 and current == root


def build_public_data(statement, trace_length):
    inputs = statement["inputs"]
    outputs = statement["outputs"]
    active = len(inputs) + len(outputs)
    count = trace_length
    is_input = [0] * count
    is_output = [0] * count
    commitments = [[0] * count for _ in range(COMMITMENT_WORDS)]
    for row in range(active):
        if row < len(inputs):
            is_input[row] = 1
            commitment = inputs[row]
        else:
            is_output[row] = 1
            commitment = outputs[row - len(inputs)]
        for word in range(COMMITMENT_WORDS):
            commitments[word][row] = commitment[word]
    return {
        "trace_length": trace_length,
        "input_count": len(inputs),
        "output_count": len(outputs),
        "active_items": active,
        "fee": statement["fee"],
        "is_input": is_input,
        "is_output": is_output,
        "is_input_coeff": interpolate(is_input),
        "is_output_coeff": interpolate(is_output),
        "commitment_coeff": [interpolate(c) for c in commitments],
    }


def evaluate_public_at(data, x):
    return {
        "is_input": evaluate_polynomial(data["is_input_coeff"], x),
        "is_output": evaluate_polynomial(data["is_output_coeff"], x),
        "commitment": [evaluate_polynomial(c, x) for c in data["commitment_coeff"]],
    }


def context_digest(context):
    import hashlib

    h = hashlib.sha256()
    h.update(b"RCPU-PQCT-CTX-v1")
    h.update(struct.pack("<I", context["version"]))
    h.update(bytes.fromhex(context["chain_id"]))
    h.update(struct.pack("<I", context["lock_time"]))
    h.update(struct.pack("<I", len(context["inputs"])))
    for inp in context["inputs"]:
        h.update(bytes.fromhex(inp["txid"]))
        h.update(struct.pack("<I", inp["vout"]))
        h.update(struct.pack("<I", inp["sequence"]))
    h.update(struct.pack("<I", len(context["outputs"])))
    for out in context["outputs"]:
        for word in out["commitment"]:
            h.update(struct.pack("<Q", word))
        h.update(struct.pack("<I", 0))
        h.update(struct.pack("<I", 0))
    h.update(struct.pack("<Q", context["fee"]))
    return h.digest()


def evaluate_constraints(current, prefix_next, public, weights):
    w = 0
    total = 0
    active = add(public["is_input"], public["is_output"])
    initial = [COMMIT_DOMAIN, current[0], current[1], 1, 0, 0, 0, 0]
    state0 = current[60:68]
    for word in range(WIDTH):
        total = add(total, mul(weights[w], mul(active, sub(state0[word], initial[word]))))
        w += 1
    for step in range(TRACE_STEPS):
        expected = apply_step(current[60 + step * WIDTH:60 + (step + 1) * WIDTH], step)
        actual = current[60 + (step + 1) * WIDTH:60 + (step + 2) * WIDTH]
        for word in range(WIDTH):
            total = add(total, mul(weights[w], mul(active, sub(actual[word], expected[word]))))
            w += 1
    bit_sum = 0
    for bit in range(AMOUNT_BITS):
        value = current[2 + bit]
        total = add(total, mul(weights[w], mul(active, sub(mul(value, value), value))))
        w += 1
        bit_sum = add(bit_sum, mul(value, pow(2, bit, P)))
    total = add(total, mul(weights[w], mul(active, sub(current[0], bit_sum))))
    w += 1
    for word in range(COMMITMENT_WORDS):
        final_state_word = current[60 + TRACE_STEPS * WIDTH + word]
        total = add(total, mul(weights[w], mul(active, sub(final_state_word, public["commitment"][word]))))
        w += 1
    total = add(total, mul(weights[w], sub(prefix_next, add(current[58], mul(sub(public["is_input"], public["is_output"]), current[0])))))
    if w + 1 != len(weights):
        raise ValueError("constraint weight count mismatch")
    return total


def verify_instance(proof, statement, context, transcript_domain, fri_domain):
    inputs = statement["inputs"]
    outputs = statement["outputs"]
    active = len(inputs) + len(outputs)
    if active == 0 or len(inputs) > 50 or len(outputs) > 50:
        return False
    expected_trace_length = max(128, next_power_of_two(active + 1))
    if proof["trace_length"] != expected_trace_length:
        return False
    trace_length = proof["trace_length"]
    domain_size = trace_length * 512
    degree_bound = trace_length * 16
    fri = proof["fri"]
    if fri["domain_size"] != domain_size or fri["degree_bound"] != degree_bound or fri["num_queries"] != 26:
        return False
    public = build_public_data(statement, trace_length)
    transcript = Transcript(transcript_domain)
    # Absorb public data exactly as the C++ verifier does, including the row
    # values (not the interpolated coefficient form).
    transcript.absorb_field(trace_length)
    transcript.absorb_field(len(inputs))
    transcript.absorb_field(len(outputs))
    transcript.absorb_field(statement["fee"])
    for row in range(trace_length):
        transcript.absorb_field(public["is_input"][row])
        transcript.absorb_field(public["is_output"][row])
        for word in range(COMMITMENT_WORDS):
            value = 0
            if row < active:
                source = inputs[row] if row < len(inputs) else outputs[row - len(inputs)]
                value = source[word]
            transcript.absorb_field(value)
    transcript.absorb(context_digest(context))
    transcript.absorb(proof["trace_root"])
    weights = [transcript.squeeze_field("pqct-stark-constraint-v1") for _ in range(CONSTRAINT_COUNT)]
    transcript.absorb(proof["quotient_root"])
    l_coeff = [transcript.squeeze_field("pqct-stark-lincomb-v1") for _ in range(TRACE_COLUMNS + 1)]
    transcript.absorb(proof["l_root"])
    if not fri["roots"] or fri["roots"][0] != proof["l_root"]:
        return False
    binding = transcript.squeeze_hash("pqct-stark-fri-binding-v1")
    if not fri_verify({
        "domain": fri_domain,
        "binding": binding.hex(),
        "domain_size": fri["domain_size"],
        "degree_bound": fri["degree_bound"],
        "num_queries": fri["num_queries"],
        "roots": [r.hex() for r in fri["roots"]],
        "final_root": fri["final_root"].hex(),
        "final_value": fri["final_value"],
        "final_layer": fri["final_layer"],
        "queries": [{
            "index": q["index"],
            "layers": [{
                "first": layer["first"],
                "second": layer["second"],
                "first_path": [h.hex() for h in layer["first_path"]],
                "second_path": [h.hex() for h in layer["second_path"]],
            } for layer in q["layers"]],
        } for q in fri["queries"]],
    }):
        return False

    if len(proof["queries"]) != len(fri["queries"]):
        return False
    depth = (domain_size.bit_length() - 1)
    row_stride = domain_size // trace_length
    x_last = root_of_unity(trace_length)
    x_last = pow(x_last, trace_length - 1, P)
    x_boundary = root_of_unity(trace_length)
    x_boundary = pow(x_boundary, active, P)
    fee = statement["fee"]
    inv_boundary = pow(sub(x_boundary, 1), P - 2, P)
    for query_number, query in enumerate(proof["queries"]):
        fq = fri["queries"][query_number]
        if query["index"] != fq["index"] or not fq["layers"]:
            return False
        if len(query["trace_here"]) != TRACE_COLUMNS or len(query["trace_next"]) != TRACE_COLUMNS:
            return False
        if len(query["trace_here_path"]) != depth or len(query["trace_next_path"]) != depth or len(query["quotient_path"]) != depth:
            return False
        next_index = (query["index"] + row_stride) % domain_size
        if not merkle_verify(proof["trace_root"], query["index"],
                             hash_leaf_values(query["trace_here"], TRACE_LEAF_DOMAIN),
                             query["trace_here_path"]):
            return False
        if not merkle_verify(proof["trace_root"], next_index,
                             hash_leaf_values(query["trace_next"], TRACE_LEAF_DOMAIN),
                             query["trace_next_path"]):
            return False
        if not merkle_verify(proof["quotient_root"], query["index"],
                             hash_leaf_values([query["quotient"]], QUOTIENT_LEAF_DOMAIN),
                             query["quotient_path"]):
            return False
        x = mul(SHIFT, pow(root_of_unity(domain_size), query["index"], P))
        public_at = evaluate_public_at(public, x)
        interpolant = mul(mul(fee, sub(x, 1)), inv_boundary)
        boundary_poly = mul(sub(x, 1), sub(x, x_boundary))
        current = query["trace_here"]
        if sub(sub(current[58], interpolant), mul(current[59], boundary_poly)) != 0:
            return False
        next_row = query["trace_next"]
        c = evaluate_constraints(current, next_row[58], public_at, weights)
        z = sub(pow(x, trace_length, P), 1)
        if z == 0:
            return False
        c_total = add(c, mul(z, current[316]))
        if mul(c_total, sub(x, x_last)) != mul(z, query["quotient"]):
            return False
        l_value = fq["layers"][0]["first"]
        expected_l = mul(l_coeff[TRACE_COLUMNS], query["quotient"])
        for column in range(TRACE_COLUMNS):
            expected_l = add(expected_l, mul(l_coeff[column], current[column]))
        if expected_l != l_value:
            return False
    return True


def verify_v5(fixture):
    proof_bytes = base64.b64decode(fixture["proof_base64"])
    first, second = parse_v5(proof_bytes)
    statement = fixture["statement"]
    context = fixture["context"]
    return (verify_instance(first, statement, context, V5_FIRST_TRANSCRIPT, V5_FIRST_FRI) and
            verify_instance(second, statement, context, V5_SECOND_TRANSCRIPT, V5_SECOND_FRI))


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    path = os.path.join(here, "stark_v5_fixture.json")
    if len(sys.argv) > 1:
        path = sys.argv[1]
    with open(path, "r", encoding="utf-8") as handle:
        fixture = json.load(handle)
    if not verify_v5(fixture):
        raise SystemExit("reference STARK/FRI verification failed")
    print("reference STARK/FRI v5 check OK")
    bad = json.loads(json.dumps(fixture))
    bad["context"]["chain_id"] = "00" * 32
    if verify_v5(bad):
        raise SystemExit("wrong context accepted")
    bad = json.loads(json.dumps(fixture))
    bad["statement"]["fee"] += 1
    if verify_v5(bad):
        raise SystemExit("wrong statement fee accepted")
    print("reference STARK/FRI mutations rejected: context, statement")


if __name__ == "__main__":
    main()
