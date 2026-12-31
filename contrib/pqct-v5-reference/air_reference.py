#!/usr/bin/env python3
# Copyright (c) 2026 The RCPU developers
# Distributed under the MIT software license.
"""Independent Python reference for the PQCT v5 AIR trace.

This is deliberately separate from the C++ STARK/AIR implementation. It is an
internal H-2 differential aid, not an external audit and not a formal proof.
It implements Goldilocks, the width-8 Goldilocks Poseidon2 permutation, the
commitment, and the direct PqctAir trace checks used by the v5 statement.
"""

P = 0xFFFFFFFF00000001
ROUND_INITIAL = (
    (0xdd5743e7f2a5a5d9, 0xcb3a864e58ada44b, 0xffa2449ed32f8cdc, 0x42025f65d6bd13ee,
     0x7889175e25506323, 0x34b98bb03d24b737, 0xbdcc535ecc4faa2a, 0x5b20ad869fc0d033),
    (0xf1dda5b9259dfcb4, 0x27515210be112d59, 0x4227d1718c766c3f, 0x26d333161a5bd794,
     0x49b938957bf4b026, 0x4a56b5938b213669, 0x1120426b48c8353d, 0x6b323c3f10a56cad),
    (0xce57d6245ddca6b2, 0xb1fc8d402bba1eb1, 0xb5c5096ca959bd04, 0x6db55cd306d31f7f,
     0xc49d293a81cb9641, 0x1ce55a4fe979719f, 0xa92e60a9d178a4d1, 0x002cc64973bcfd8c),
    (0xcea721cce82fb11b, 0xe5b55eb8098ece81, 0x4e30525c6f1ddd66, 0x43c6702827070987,
     0xaca68430a7b5762a, 0x3674238634df9c93, 0x88cee1c825e33433, 0xde99ae8d74b57176),
)
ROUND_FINAL = (
    (0x014ef1197d341346, 0x9725e20825d07394, 0xfdb25aef2c5bae3b, 0xbe5402dc598c971e,
     0x93a5711f04cdca3d, 0xc45a9a5b2f8fb97b, 0xfe8946a924933545, 0x2af997a27369091c),
    (0xaa62c88e0b294011, 0x058eb9d810ce9f74, 0xb3cb23eced349ae4, 0xa3648177a77b4a84,
     0x43153d905992d95d, 0xf4e2a97cda44aa4b, 0x5baa2702b908682f, 0x082923bdf4f750d1),
    (0x98ae09a325893803, 0xf8a6475077968838, 0xceb0735bf00b2c5f, 0x0a1a5d953888e072,
     0x2fcb190489f94475, 0xb5be06270dec69fc, 0x739cb934b09acf8b, 0x537750b75ec7f25b),
    (0xe9dd318bae1f3961, 0xf7462137299efe1a, 0xb1f6b8eee9adb940, 0xbdebcc8a809dfe6b,
     0x40fc1f791b178113, 0x3ac1c3362d014864, 0x9a016184bdb8aeba, 0x95f2394459fbc25e),
)
ROUND_INTERNAL = (
    0x488897d85ff51f56, 0x1140737ccb162218, 0xa7eeb9215866ed35, 0x9bd2976fee49fcc9,
    0xc0c8f0de580a3fcc, 0x4fb2dae6ee8fc793, 0x343a89f35f37395b, 0x223b525a77ca72c8,
    0x56ccb62574aaa918, 0xc4d507d8027af9ed, 0xa080673cf0b7e95c, 0xf0184884eb70dcf8,
    0x044f10b0cb3d5c69, 0xe9e3f7993938f186, 0x1b761c80e772f459, 0x606cec607a1b5fac,
    0x14a0c2e1d45f03cd, 0x4eace8855398574f, 0xf905ca7103eff3e6, 0xf8c8f8d20862c059,
    0xb524fe8bdd678e5a, 0xfbb7865901a1ec41,
)
INTERNAL_DIAG = (
    0xfffffffeffffffff, 0x0000000000000001, 0x0000000000000002, 0x7fffffff80000001,
    0x0000000000000003, 0x7fffffff80000000, 0xfffffffefffffffe, 0xfffffffefffffffd,
)
WIDTH = 8
TRACE_STATES = 32
TRACE_STEPS = 31
AMOUNT_BITS = 56
COMMIT_DOMAIN = 0x0000000000000001
COMMIT_WORDS = 4


def add(a, b):
    return (a + b) % P


def sub(a, b):
    return (a - b) % P


def mul(a, b):
    return (a * b) % P


def sbox(x):
    x2 = mul(x, x)
    x4 = mul(x2, x2)
    return mul(mul(x4, x2), x)


def apply_mat4(x):
    t01 = add(x[0], x[1])
    t23 = add(x[2], x[3])
    t0123 = add(t01, t23)
    t01123 = add(t0123, x[1])
    t01233 = add(t0123, x[3])
    return [
        add(t01123, t01),
        add(add(t01123, x[2]), x[2]),
        add(t01233, t23),
        add(add(t01233, x[0]), x[0]),
    ]


def mds_light(state):
    state[0:4] = apply_mat4(state[0:4])
    state[4:8] = apply_mat4(state[4:8])
    sums = [add(state[i], state[i + 4]) for i in range(4)]
    for i in range(WIDTH):
        state[i] = add(state[i], sums[i % 4])


def internal_linear(state):
    old = list(state)
    total = old[0]
    for i in range(1, WIDTH):
        total = add(total, old[i])
    for i in range(WIDTH):
        state[i] = add(total, mul(old[i], INTERNAL_DIAG[i]))


def add_rc_sbox(value, rc):
    return sbox(add(value, rc))


def apply_step(state, step):
    out = list(state)
    if step == 0:
        mds_light(out)
        return out
    if step <= 4:
        rc = ROUND_INITIAL[step - 1]
        for i in range(WIDTH):
            out[i] = add_rc_sbox(out[i], rc[i])
        mds_light(out)
        return out
    if step < 5 + 22:
        out[0] = add_rc_sbox(out[0], ROUND_INTERNAL[step - 5])
        internal_linear(out)
        return out
    rc = ROUND_FINAL[step - (5 + 22)]
    for i in range(WIDTH):
        out[i] = add_rc_sbox(out[i], rc[i])
    mds_light(out)
    return out


def permute_trace(state):
    trace = [list(state)]
    for step in range(TRACE_STEPS):
        trace.append(apply_step(trace[-1], step))
    return trace


def compress(rate):
    state = list(rate[:4]) + [0, 0, 0, 0]
    return permute_trace(state)[-1][:4]


def commit_amount(amount, blinding):
    return tuple(compress((COMMIT_DOMAIN, amount, blinding, 1)))


class Trace:
    def __init__(self, rows):
        self.rows = rows
        self.columns = {
            "is_input": [0] * rows,
            "is_output": [0] * rows,
            "amount": [0] * rows,
            "blinding": [0] * rows,
            "bits": [[0] * rows for _ in range(AMOUNT_BITS)],
            "commitment": [[0] * rows for _ in range(COMMIT_WORDS)],
            "prefix": [0] * rows,
            "states": [[[0] * WIDTH for _ in range(TRACE_STATES)] for _ in range(rows)],
        }


def build_trace(statement, witness):
    active = statement["inputs"] + statement["outputs"]
    rows = 1
    while rows < len(active) + 1:
        rows <<= 1
    rows = max(rows, 2)
    trace = Trace(rows)
    running = 0
    for row in range(len(active)):
        is_input = row < len(statement["inputs"])
        amount = witness[0][row] if is_input else witness[1][row - len(statement["inputs"])]
        blinding = witness[2][row] if is_input else witness[3][row - len(statement["inputs"])]
        if not (0 <= amount < (1 << AMOUNT_BITS)):
            raise ValueError("amount out of range")
        trace.columns["is_input"][row] = 1 if is_input else 0
        trace.columns["is_output"][row] = 0 if is_input else 1
        trace.columns["amount"][row] = amount
        trace.columns["blinding"][row] = blinding
        for bit in range(AMOUNT_BITS):
            trace.columns["bits"][bit][row] = (amount >> bit) & 1
        commitment = active[row]
        for word in range(COMMIT_WORDS):
            trace.columns["commitment"][word][row] = commitment[word]
        states = permute_trace([COMMIT_DOMAIN, amount, blinding, 1, 0, 0, 0, 0])
        trace.columns["states"][row] = states
        trace.columns["prefix"][row] = running
        if is_input:
            running += amount
        else:
            if running < amount:
                raise ValueError("prefix underflow")
            running -= amount
    trace.columns["prefix"][len(active)] = statement["fee"]
    for row in range(len(active) + 1, rows):
        trace.columns["prefix"][row] = statement["fee"]
    return trace


def check_trace(trace, statement):
    input_count = len(statement["inputs"])
    output_count = len(statement["outputs"])
    active_count = input_count + output_count
    if trace.columns["prefix"][0] != 0:
        return False
    for row in range(trace.rows):
        expected_input = row < input_count
        expected_output = input_count <= row < active_count
        is_input = trace.columns["is_input"][row]
        is_output = trace.columns["is_output"][row]
        if is_input not in (0, 1) or is_output not in (0, 1):
            return False
        if is_input != (1 if expected_input else 0) or is_output != (1 if expected_output else 0):
            return False
        amount = trace.columns["amount"][row]
        bit_sum = 0
        for bit in range(AMOUNT_BITS):
            value = trace.columns["bits"][bit][row]
            if value not in (0, 1):
                return False
            bit_sum += value << bit
        if not (expected_input or expected_output):
            if amount != 0 or bit_sum != 0:
                return False
            if any(trace.columns["commitment"][word][row] != 0 for word in range(COMMIT_WORDS)):
                return False
            continue
        if amount != bit_sum:
            return False
        public = statement["inputs"][row] if expected_input else statement["outputs"][row - input_count]
        states = trace.columns["states"][row]
        if states[0] != [COMMIT_DOMAIN, amount, trace.columns["blinding"][row], 1, 0, 0, 0, 0]:
            return False
        for step in range(TRACE_STEPS):
            if states[step + 1] != apply_step(states[step], step):
                return False
        for word in range(COMMIT_WORDS):
            if trace.columns["commitment"][word][row] != public[word]:
                return False
            if states[-1][word] != public[word]:
                return False
    for row in range(trace.rows - 1):
        expected = trace.columns["prefix"][row]
        amount = trace.columns["amount"][row]
        if trace.columns["is_input"][row] == 1:
            expected += amount
        elif trace.columns["is_output"][row] == 1:
            expected -= amount
        if (expected % P) != trace.columns["prefix"][row + 1]:
            return False
    if trace.columns["prefix"][active_count] != statement["fee"]:
        return False
    return True


def fixture():
    amounts_in = [1000, 2000]
    amounts_out = [2500, 400]
    blinds_in = [11, 12]
    blinds_out = [13, 14]
    statement = {
        "fee": 100,
        "inputs": [commit_amount(a, b) for a, b in zip(amounts_in, blinds_in)],
        "outputs": [commit_amount(a, b) for a, b in zip(amounts_out, blinds_out)],
    }
    witness = (amounts_in, amounts_out, blinds_in, blinds_out)
    return statement, witness


def main():
    statement, witness = fixture()
    trace = build_trace(statement, witness)
    assert check_trace(trace, statement), "valid fixture rejected"
    print(f"reference AIR check OK: rows={trace.rows}, columns={len(trace.columns)}")

    # A small independent mutation suite.
    bad = build_trace(statement, witness)
    bad.columns["blinding"][0] = (bad.columns["blinding"][0] + 1) % P
    assert not check_trace(bad, statement), "blinding mutation accepted"

    bad = build_trace(statement, witness)
    bad.columns["amount"][0] = (bad.columns["amount"][0] + 1) % P
    assert not check_trace(bad, statement), "amount mutation accepted"

    bad = build_trace(statement, witness)
    bad.columns["prefix"][1] = (bad.columns["prefix"][1] + 1) % P
    assert not check_trace(bad, statement), "prefix mutation accepted"

    print("reference AIR mutations rejected: blinding, amount, prefix")


if __name__ == "__main__":
    main()
