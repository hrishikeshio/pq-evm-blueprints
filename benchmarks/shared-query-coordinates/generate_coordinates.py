from __future__ import annotations

import argparse
from hashlib import sha256
from pathlib import Path
import re
import subprocess

P = 2130706433
DEPTH = 18
BASE = 0x6400
SOURCE = "baselines/evm-leanpcs-verifier/contracts/LeanPcs8288Verifier.sol"
PIN = "07c2218a49345ea9db7562bcbb1294de5cdc5a26"


def reverse_bits(word, width):
    return int(f"{word:0{width}b}"[::-1], 2)


def constants(source):
    omegas = {int(power): int(value) for power, value in re.findall(r"constant OMEGA_(\d+)\s*= (\d+);", source)}
    highest = omegas[22]
    assert pow(highest, 1 << 22, P) == 1
    assert pow(highest, 1 << 21, P) == P - 1
    assert all(pow(highest, 1 << (22 - power), P) == value for power, value in omegas.items())
    return omegas


def tables(widths, highest):
    result = []
    shift = 0
    for width in widths:
        row = []
        for digit in range(1 << width):
            e = reverse_bits(digit << shift, DEPTH)
            inverse = pow(highest, -e, P)
            next_point = pow(highest, 16 * e, P)
            row.append((inverse << 32) | next_point)
        assert all(0 <= item < 1 << 64 for item in row)
        result.append(row)
        shift += width
    return result


def verify_tables(widths, omegas, values):
    checked = 0
    radix_mask = (1 << 32) - 1
    for power, omega in omegas.items():
        depth = power - 4
        for index in range(1 << depth):
            shift = 0
            inv, nxt = 1, 1
            for width, table in zip(widths, values):
                value = table[(index >> shift) & ((1 << width) - 1)]
                inv = inv * (value >> 32) % P
                nxt = nxt * (value & radix_mask) % P
                shift += width
            x = pow(omega, reverse_bits(index, depth), P)
            assert x * inv % P == 1 and nxt == pow(x, 16, P), (power, index)
            checked += 1
    return checked


def yul_tables(widths, values):
    calls, lookups = [], []
    address = BASE
    shift = 0
    for i, (width, table) in enumerate(zip(widths, values)):
        calls.append(f"                // Index bits {shift}..{shift + width - 1}.")
        for index in range(0, len(table), 4):
            word = "".join(f"{value:016x}" for value in table[index:index+4])
            calls.append(f"                mstore(0x{address + 8 * index:x}, 0x{word})")
        idx = "index" if shift == 0 else f"shr({shift}, index)"
        if shift + width < DEPTH:
            idx = f"and({idx}, 0x{(1 << width) - 1:x})"
        lookups.append(f"                let lane{i} := shr(192, mload(add(0x{address:x}, shl(3, {idx}))))")
        address += 8 * len(table)
        shift += width
    expressions = []
    for output, get in (("inv", lambda n: f"shr(32, lane{n})"), ("nextPt", lambda n: f"and(lane{n}, 0xffffffff)")):
        expressions.append(f"                {output} := mulmod({get(0)}, {get(1)}, P)")
        for i in range(2, len(widths)):
            expressions.append(f"                {output} := mulmod({output}, {get(i)}, P)")
    explanation = [
        "            // The round roots are nested powers of OMEGA_22. For depth d,",
        "            // reversing the zero-extended index at width 18 shifts its d-bit reversal by 18 - d.",
        "            // Each digit table contributes to the same inverse and next point at every depth.",
        "            // Constants are generated and checked by benchmarks/shared-query-coordinates/generate_coordinates.py.",
    ]
    return (
        "\n".join([*explanation, "            function loadCoordinateTables() {", *calls, "            }", "",
                   "            // Each entry packs its inverse in the high 32 bits and its next point in the low 32 bits.",
                   "            function coordinates(index) -> inv, nextPt {",
                   *lookups, *expressions, "            }", "", ""]),
        address,
    )


def generate(source, widths):
    omegas = constants(source)
    values = tables(widths, omegas[22])
    yul, end = yul_tables(widths, values)
    source = re.sub(r"^    uint256 internal constant OMEGA_\d+\s*= \d+;\n", "", source, flags=re.M)
    source = source.replace("            // 0x5e00..0x63ff : finalCoeffs absorb scratch\n",
                            "            // 0x5e00..0x63ff : finalCoeffs absorb scratch\n"
                            f"            // 0x6400..0x{end - 1:x} : packed query-coordinate tables\n")
    start = source.index("            function fpPow(")
    stop = source.index("            function fp5Add(", start)
    source = source[:start] + yul + source[stop:]
    start = source.index("            function foldCoset4(")
    stop = source.index("                for { let s :=", start)
    source = source[:start] + """            function foldCoset4(qIdx, alphaBaseMem) -> foldedVal, nextPt {
                let invX
                invX, nextPt := coordinates(qIdx)

""" + source[stop:]
    source = re.sub(r"^                let omega := OMEGA_\d+\n", "", source, flags=re.M)
    source = re.sub(r"omega := OMEGA_\d+ ", "", source)
    source = source.replace("foldCoset4(qIdx, omega, depth, alphaBase)", "foldCoset4(qIdx, alphaBase)")
    before = "                // Read leaves, hash leaves, fold cosets\n"
    assert source.count(before) == 1
    source = source.replace(before, "                if iszero(r) { loadCoordinateTables() }\n\n" + before)
    return source, omegas, values


def main():
    parser = argparse.ArgumentParser(description="Generate and check depth-independent query coordinates.")
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--widths", nargs="+", type=int, default=[5, 5, 4, 4])
    files = parser.add_mutually_exclusive_group(required=True)
    files.add_argument("--output", type=Path)
    files.add_argument("--verify", type=Path, help="compare a generated source and verify all supported indices")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    assert 2 <= len(args.widths) and sum(args.widths) == DEPTH and min(args.widths) >= 2
    source = subprocess.check_output(["git", "-C", str(args.repo.resolve()), "show", f"{PIN}:{SOURCE}"]).decode()
    output, omegas, values = generate(source, args.widths)
    if args.verify:
        assert args.verify.read_text(encoding="utf-8") == output, "source differs from regenerated tables"
    else:
        args.output.write_text(output, encoding="utf-8", newline="\n")
    if args.check or args.verify:
        print(f"Checked {verify_tables(args.widths, omegas, values):,} exact coordinate pairs.")
        packed = b"".join(value.to_bytes(8, "big") for table in values for value in table)
        print(f"{len(packed)} packed table bytes, SHA-256 {sha256(packed).hexdigest()}")


if __name__ == "__main__":
    main()
