# Full Lean proof for five-MUL KoalaBear packing

Hrishikesh Huilgolkar (@hrishikeshio) proves the packing bounds and semantics for the revised five-MUL schedule in the [hardened verifier implementation](../five-mul-paired-lanes/README.md). The proof establishes a five-rectangle lower bound for the specified 63/64-bit packing models, a six-slice lower bound for five disjoint rectangles covering the convolution, and a schedule attaining both bounds. It also proves multiplication and butterfly equivalence for the prescribed limb inputs and field relation.

chuanqi (@gqzy1) introduced five-MUL Kronecker packing for this verifier in [PR #21](https://github.com/MuncleUscles/pq-evm-blueprints/pull/21). The unmodified credited proof bundles are cgmello's [KoalaBear field and irreducibility proof, PR #2](https://github.com/MuncleUscles/pq-evm-blueprints/pull/2), n4vibgen's [Fp5 limb multiplication proof, PR #7](https://github.com/MuncleUscles/pq-evm-blueprints/pull/7), and AndreyJackKali's [butterfly and coset-fold proof, PR #14](https://github.com/MuncleUscles/pq-evm-blueprints/pull/14).

The [manifest](manifest.json) records the exact proof bundle `44be1d2e6150104ede19bd745c248fa1e43487ed355feebcc4d6219684afc09d` and the dependency hashes. The generated `Candidate.lean` SHA-256 is `d1cfe4fa5082090815405ae67038bcdd8d04bc4567fc4519582de330c45a0ff2`. The local Lean trust-zero check passed with `propext`, `Classical.choice`, and `Quot.sound`. This is the standalone full proof. Its locally rendered statement is 45,017 bytes against the 32,768-byte Policy v7 hosted limit. The package provides no hosted or six-kernel verification result for this bundle.

## Reproduce

Use Python 3.12 or newer, Git, and Lean 4.36.0 at `611c117bfaf7b7ae1cfcf246ce6fba31e8f509e9`. Prepare the two pinned checkouts below.

- [pnp.fun assembler at 20d4440e](https://github.com/MuncleUscles/pnp.fun/tree/20d4440eff75def39d638b2137382fc80233df3e)
- [Mathlib at fc4f59e5](https://github.com/leanprover-community/mathlib4/tree/fc4f59e577feb1a4956671bc04ac18aaaf8cd842)

Populate the pinned Mathlib build cache from its checkout.

```sh
cd /path/to/mathlib
lake exe cache get Mathlib.Tactic Mathlib.Algebra.Order.BigOperators.Group.Finset \
  Mathlib.Data.ZMod.Basic Mathlib.FieldTheory.Finite.Basic \
  Mathlib.NumberTheory.LucasPrimality Mathlib.RingTheory.AdjoinRoot
```

From the companion fork checkout, run the assembler and proof check.

```sh
out=$(mktemp -d)
python3 -B benchmarks/five-mul-full-proof/reproduce.py \
  --verifier /path/to/pnp.fun --mathlib /path/to/mathlib \
  --output "$out/Candidate.lean"
```

The script rebuilds the Lean file from the exact bundle closure with the pinned assembler, checks its digest and verifies the axiom report after compilation. Omit `--mathlib` for assembly alone.
