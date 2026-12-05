"""Differentially check the five-MUL packed schedule on canonical field limbs."""
import random

P = 2130706433
LANE = (1 << 64) - 1
WORD = (1 << 256) - 1


def schoolbook(a, b):
    terms = [0] * 9
    for i, x in enumerate(a):
        for j, y in enumerate(b):
            terms[i + j] += x * y
    for degree in range(8, 4, -1):
        terms[degree - 5] += terms[degree]
        terms[degree - 3] -= terms[degree]
    return tuple(x % P for x in terms[:5])


def pack(limbs):
    return sum(limb << (64 * i) for i, limb in enumerate(limbs))


def five_mul(a, b, extra=(0,) * 5):
    a012, b012 = pack(a[:3]), pack(b[:3])
    a34, b34 = pack(a[3:]), pack(b[3:])
    first = a[0] * b012
    next_three = pack(a[1:3]) * b012
    cross = a34 * b012 + a012 * b34
    highest = a34 * b34
    low = (first + ((next_three << 64) & WORD) + ((cross << 192) & WORD)) & WORD
    high = ((cross >> 128) + ((highest << 64) & WORD)) & WORD
    c4 = (next_three >> 192) + ((cross >> 64) & LANE)
    c0, c1, c2, c3 = ((low >> n) & LANE for n in range(0, 256, 64))
    c5, c6, c7, c8 = ((high >> n) & LANE for n in range(0, 256, 64))
    offset = 5 * P * P
    numerators = (
        offset + extra[0] + c0 + c5 - c8,
        extra[1] + c1 + c6,
        offset + extra[2] + c2 - c5 + c7 + c8,
        offset + extra[3] + c3 - c6 + c8,
        offset + extra[4] + c4 - c7,
    )
    assert all(0 <= x <= WORD for x in numerators)
    return tuple(x % P for x in numerators)


def check(a, b, u, v, y_inv):
    assert five_mul(a, b) == schoolbook(a, b)
    sums = tuple(x + y for x, y in zip(u, v))
    assert all(x < 1 << 32 for x in sums)
    terms = tuple(((x - y) * y_inv - z) % P for x, y, z in zip(u, v, sums))
    expected = tuple((x + y) % P for x, y in zip(sums, schoolbook(a, terms)))
    assert five_mul(a, terms, sums) == expected


def main():
    assert 4 * (P - 1) ** 2 < 1 << 64 < 5 * (P - 1) ** 2
    cases = [(0,) * 5, (P - 1,) * 5]
    cases += [tuple(P - 1 if j == i else 0 for j in range(5)) for i in range(5)]
    for a in cases:
        for b in cases:
            for y_inv in (1, P - 1):
                check(a, b, b, a, y_inv)
    rng = random.Random(8288)
    for _ in range(10_000):
        vectors = [tuple(rng.randrange(P) for _ in range(5)) for _ in range(4)]
        check(*vectors, rng.randrange(1, P))
    print("10,098 canonical input tuples passed for multiplication and fold")


if __name__ == "__main__":
    main()
