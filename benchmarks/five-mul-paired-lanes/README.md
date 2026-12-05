# Paired 64-bit lane schedule for the LeanPCS verifier

The hardened source starts at [upstream main 9c20dbe](https://github.com/MuncleUscles/pq-evm-blueprints/tree/9c20dbed771fe8d9e5be9d6df8f0515a1dbc0141), after [the reference hardening in PR #63](https://github.com/MuncleUscles/pq-evm-blueprints/pull/63). chuanqi (@gqzy1) introduced the five-MUL 64-bit Kronecker approach and alpha prepacking in [PR #21](https://github.com/MuncleUscles/pq-evm-blueprints/pull/21). Hrishikesh Huilgolkar (@hrishikeshio) contributes the revised lane schedule, its hardened-verifier integration, and the comparative receipt and claim-indexing benchmarks.

The revised schedule combines the two middle cross-products before splitting the packed words. For 64-bit-radix polynomials `A012`, `A12`, `A34`, `B012` and `B34`, it takes `a0*B012`, `A12*B012`, `A34*B012 + A012*B34`, and `A34*B34`. Degree four is assembled separately because it contains five products. Every other coefficient has at most four, and `4(p−1)² < 2^64` for `p = 2130706433`. Reduction uses `X⁵ = 1−X²`, `X⁶ = X−X³`, `X⁷ = X²−X⁴` and `X⁸ = X³+X²−1`. Fold inputs keep `u+v` in 32-bit lanes because `2p−2 < 2^32`. The only Solidity edits are multiplication, butterfly, their alpha prepacking and related comments. The full-precision differential check covers 10,098 canonical multiplication and fold inputs.

## Hardened main measurements

The bounty metric is execution gas plus `16 ×` the full ABI calldata byte count, excluding transaction base gas. The Osaka receipt uses the actual zero/nonzero calldata costs, its transaction base, and the EIP-7623 floor where applicable. The indexed receipt includes committed verification, publication of the official 96-byte claims, and indexing in the same transaction. It uses a minimal caller with an immutable verifier address, so the calldata bytes are identical between variants. The wrapper does no privacy-pool settlement.

| Profile | Claims | Verifier | Standalone calldata bytes | Execution gas | Bounty metric | Osaka direct receipt | Osaka indexed receipt |
|---|---:|---|---:|---:|---:|---:|---:|
| MCA-128 | 64 | Hardened base | 53,508 | 5,774,141 | 6,630,269 | 6,647,477 | 6,782,770 |
| MCA-128 | 64 | PR #21 schedule | 53,508 | 4,436,126 | 5,292,254 | 5,309,462 | 5,444,755 |
| MCA-128 | 64 | Paired lanes | 53,508 | 4,309,412 | 5,165,540 | 5,182,748 | 5,318,041 |
| MCA-128 | 256 | Hardened base | 53,668 | 5,780,114 | 6,638,802 | 6,655,386 | 7,126,172 |
| MCA-128 | 256 | PR #21 schedule | 53,668 | 4,442,099 | 5,300,787 | 5,317,371 | 5,788,157 |
| MCA-128 | 256 | Paired lanes | 53,668 | 4,315,385 | 5,174,073 | 5,190,657 | 5,661,443 |
| Johnson-128 | 64 | Hardened base | 86,756 | 9,329,922 | 10,718,018 | 10,732,670 | 10,882,801 |
| Johnson-128 | 64 | PR #21 schedule | 86,756 | 7,273,006 | 8,661,102 | 8,675,754 | 8,825,885 |
| Johnson-128 | 64 | Paired lanes | 86,756 | 7,077,640 | 8,465,736 | 8,480,388 | 8,630,519 |
| Johnson-128 | 256 | Hardened base | 86,052 | 9,294,707 | 10,671,539 | 10,686,383 | 11,171,591 |
| Johnson-128 | 256 | PR #21 schedule | 86,052 | 7,237,791 | 8,614,623 | 8,629,467 | 9,114,675 |
| Johnson-128 | 256 | Paired lanes | 86,052 | 7,042,425 | 8,419,257 | 8,434,101 | 8,919,309 |

Each variant accepted 33 positive cases: all 11 official WHIR vectors, the 10 production vectors through committed verification and again through verification plus indexing, and the official privacy-spend proof through those two routes. The toy vector uses the hardened pure opening API. The root for each committed replay is the fixture's canonical opening root. All matching standalone and indexed inputs have identical calldata digests. The receipt always exceeds the calldata floor on this set.

Runtime sizes are 10,134 B, 10,326 B and 10,247 B for the three variants. Both current and historical original runtime instructions match the pinned artifacts after excluding CBOR metadata.

For direct Osaka receipts, using B=256 total gas as a constant gives projected strict under-25,000 gas/claim thresholds of **267 → 213 → 208** for MCA and **428 → 346 → 338** for Johnson. The bounty metric gives **266 → 213 → 207** and **427 → 345 → 337**. A more realistic indexed projection uses the B=256 committed verification cost and the affine indexing overhead fitted from B=128 and B=256. The observed marginal indexing overhead including publication is about 1,749 gas/claim for MCA and 1,743 for Johnson. This gives projected crossings of **288 → 230 → 225** and **462 → 373 → 365**. The actual proof and calldata costs vary by batch. The supplied fixtures measure B=1, 32, 64, 128, 256, so these projections do not determine exact crossings. At B=256 the paired indexed transaction measures 22,115.01 and 34,841.05 gas/claim respectively.

The historical [62577ac source](https://github.com/MuncleUscles/pq-evm-blueprints/tree/62577ac81cc2864dd95d7ee2bb7376a2edc1db52) reproduces PR #21's 4,441,016 and 7,294,350 execution gas for the MCA/Johnson B=256 cases exactly. Paired lanes reduce them to 4,314,302 and 7,098,984. That historical check uses the original 11 positive vectors and API and is kept distinct from the hardened measurements.

## Reproduce

Use Python 3.12 or newer, Solidity 0.8.37 (`f401782d`) and Anvil/Cast 1.9.0. Compilation uses via-IR, 3,000 optimizer runs and Osaka. Anvil starts a private loopback Osaka chain with a 30-million gas block limit. No external deployment is involved. The Python script records compiler, bytecode, vectors and calldata SHA-256 hashes, deployment gas and all receipt inputs needed to compare the reported totals.

Run from the companion branch repository root. The branch contains the paired implementation. The benchmark patches a temporary copy of the pinned base to build the PR #21 comparator.

```sh
bench=benchmarks/five-mul-paired-lanes
python3 "$bench/check_model.py"
python3 "$bench/bench_anvil.py" --repo . \
  --base 9c20dbed771fe8d9e5be9d6df8f0515a1dbc0141 \
  --prior-patch "$bench/current-pr21-reconstruction.patch" \
  --solc /path/to/solc --anvil /path/to/anvil --cast /path/to/cast \
  --hardened --output current-replay.json
```

For the historical reproduction, use a dedicated checkout of 62577ac, apply `historical-paired.patch` there with `git apply --unidiff-zero`, pass its path to `--repo`, select `historical-pr21-reconstruction.patch`, and omit `--hardened`.

The measurements are in [current.json](current.json) and [historical.json](historical.json).
