# Shared query coordinates for the hardened LeanPCS verifier

This implementation builds on hardened main `9c20dbed771fe8d9e5be9d6df8f0515a1dbc0141` and the [five-MUL implementation](../five-mul-paired-lanes/README.md) at `07c2218a49345ea9db7562bcbb1294de5cdc5a26`. It changes only how each query's inverse coordinate and next power are obtained.

The reference benchmark proposes precomputing inverse roots of unity. [PR #27](https://github.com/MuncleUscles/pq-evm-blueprints/pull/27) by @windicitralestari01-cmd replaces per-query inversion with a Montgomery batch pass. [PR #26](https://github.com/MuncleUscles/pq-evm-blueprints/pull/26) by @kturoh combines a batch pass with a nibble bit-reversal table. Both still compute a field power for each query. [PR #65](https://github.com/MuncleUscles/pq-evm-blueprints/pull/65) optimizes other arithmetic. [PR #76](https://github.com/MuncleUscles/pq-evm-blueprints/pull/76) optimizes a generic inverse. The five-MUL base retains chuanqi's (@gqzy1) contribution from [PR #21](https://github.com/MuncleUscles/pq-evm-blueprints/pull/21). Hrishikesh Huilgolkar (@hrishikeshio) contributes the cross-profile coordinate identity, shared digit tables, and the comparable hardened benchmarks in this branch.

For query depth `d` and index `q < 2^d`, the pinned roots satisfy `ω_(d+4) = ω_22^(2^(18-d))`. Reversing the zero-extended index at width 18 transforms the original exponent by the same factor, `rev_18(q) = 2^(18-d) × rev_d(q)`. The four tables factor the resulting 18-bit query domain into 5/5/4/4-bit digits. Each 64-bit entry holds the two powers for a digit, the inverse in the high 32 bits and the next point in the low 32 bits. The verifier combines them using six modular products. It no longer calculates per-query bit reversals, exponentiations, inversions or next-point squarings.

The tables contain 768 bytes in memory order from `0x6400` through `0x66ff`, SHA-256 `33ee5e6710eb5238638ea6313ad573462a26abea2ed67942e608adb6d1901040`. The generator checks the shipped Solidity table literals by regenerating the full Solidity source from the pinned five-MUL commit. Its arithmetic check compares all 448,648 valid coordinate pairs across all eight round depths against the original field-power formula.

## Gas

Solidity 0.8.37 (`f401782d`) compiles with via-IR, 3,000 optimizer runs and Osaka. Every variant passed the same 33 positive calls on local Osaka Anvil, including the toy pure opening, all production openings, their committed and indexed paths, and the privacy fixture through committed and indexed verification. Calldata digests match by comparison row. The indexed transaction uses the same minimal wrapper and includes the official 96-byte claims.

The bounty metric is execution gas plus 16 times the full standalone ABI-calldata length, excluding transaction base gas. Direct and indexed measurements are actual Osaka receipts.

| Profile | Claims | Verifier | Standalone calldata bytes | Execution gas | Bounty metric | Osaka direct | Osaka indexed |
|---|---:|---|---:|---:|---:|---:|---:|
| MCA-128 | 64 | Hardened base | 53,508 | 5,774,141 | 6,630,269 | 6,647,477 | 6,782,770 |
| MCA-128 | 64 | Five-MUL base | 53,508 | 4,309,412 | 5,165,540 | 5,182,748 | 5,318,041 |
| MCA-128 | 64 | Five-MUL + #27 | 53,508 | 4,128,744 | 4,984,872 | 5,002,080 | 5,137,373 |
| MCA-128 | 64 | Shared tables | 53,508 | 3,932,713 | 4,788,841 | 4,806,049 | 4,941,342 |
| MCA-128 | 256 | Hardened base | 53,668 | 5,780,114 | 6,638,802 | 6,655,386 | 7,126,172 |
| MCA-128 | 256 | Five-MUL base | 53,668 | 4,315,385 | 5,174,073 | 5,190,657 | 5,661,443 |
| MCA-128 | 256 | Five-MUL + #27 | 53,668 | 4,134,717 | 4,993,405 | 5,009,989 | 5,480,775 |
| MCA-128 | 256 | Shared tables | 53,668 | 3,937,677 | 4,796,365 | 4,812,949 | 5,283,735 |
| Johnson-128 | 64 | Hardened base | 86,756 | 9,329,922 | 10,718,018 | 10,732,670 | 10,882,801 |
| Johnson-128 | 64 | Five-MUL base | 86,756 | 7,077,640 | 8,465,736 | 8,480,388 | 8,630,519 |
| Johnson-128 | 64 | Five-MUL + #27 | 86,756 | 6,779,610 | 8,167,706 | 8,182,358 | 8,332,489 |
| Johnson-128 | 64 | Shared tables | 86,756 | 6,438,304 | 7,826,400 | 7,841,052 | 7,991,183 |
| Johnson-128 | 256 | Hardened base | 86,052 | 9,294,707 | 10,671,539 | 10,686,383 | 11,171,591 |
| Johnson-128 | 256 | Five-MUL base | 86,052 | 7,042,425 | 8,419,257 | 8,434,101 | 8,919,309 |
| Johnson-128 | 256 | Five-MUL + #27 | 86,052 | 6,744,395 | 8,121,227 | 8,136,071 | 8,621,279 |
| Johnson-128 | 256 | Shared tables | 86,052 | 6,410,986 | 7,787,818 | 7,802,662 | 8,287,870 |

The selected code adds 691 runtime bytes and 149,331 deployment gas compared with the five-MUL base (10,247 B / 2,249,309 gas → 10,938 B / 2,398,640 gas). At B=256 the reduction is 377,708 gas for MCA and 631,439 for Johnson in either receipt, which exceeds that deployment difference in one verification. Three 6-bit tables generated 11,805 runtime bytes and saved another 5,584 / 9,300 gas per B=256 call, at about 187,000 more deployment gas. A smaller 4/4/4/3/3 variant generated 10,726 B and gave back 10,163 / 16,576 gas per B=256 call. The selected split balances the two measured costs.

For the strict under-25,000 gas/claim target, holding the B=256 direct receipt constant projects **193** MCA claims and **313** Johnson claims. The bounty metric projects **192** and **312**. Using the B=128 and B=256 indexing overhead to account for publishing and indexing each claim projects **208** and **338** respectively. These are estimates because the supplied proof bytes vary with batch size. The actual B=256 indexed costs are **20,639.59** and **32,374.49** gas per claim.

## Reproduce

Use Python 3.12+, Solidity 0.8.37, and Anvil/Cast 1.9.0 from the repository root. These are local loopback transactions.

```sh
work=$(mktemp -d)
bench=benchmarks/shared-query-coordinates
src=baselines/evm-leanpcs-verifier/contracts/LeanPcs8288Verifier.sol
git show "07c2218a49345ea9db7562bcbb1294de5cdc5a26:$src" > "$work/five-mul.sol"
python3 "$bench/generate_coordinates.py" --repo . --verify "$src"
python3 benchmarks/five-mul-paired-lanes/bench_anvil.py --repo . \
  --base 9c20dbed771fe8d9e5be9d6df8f0515a1dbc0141 --prior "$work/five-mul.sol" \
  --solc /path/to/solc --anvil /path/to/anvil --cast /path/to/cast \
  --hardened --output "$work/receipts.json"
```

To reproduce the published #27 batch-inversion schedule reconstructed on the same five-MUL code, replace `--prior "$work/five-mul.sol"` with `--prior-patch "$bench/five-mul-plus-pr27.patch"`. [Five-MUL comparator receipts](receipts.json) · [Batch-inversion comparator receipts](pr27-receipts.json)
