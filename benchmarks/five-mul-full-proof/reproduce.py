"""Assemble the digest-pinned full five-MUL proof and run Lean at trust level zero."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
import sys

HERE = Path(__file__).resolve().parent
PINS = json.loads((HERE / "manifest.json").read_bytes())


def git(repo, *args):
    return subprocess.check_output(["git", "-C", str(repo), *args], text=True).strip()


def verify_revision(repo, revision):
    actual = git(repo, "rev-parse", "HEAD")
    if actual != revision:
        raise ValueError(f"{repo.name}: expected Git revision {revision}, got {actual}")
    subprocess.run(["git", "-C", str(repo), "-c", "core.fileMode=false", "diff", "--quiet", "HEAD"], check=True)


def read_pinned(file):
    path = HERE / file["path"]
    raw = path.read_bytes()
    if sha256(raw).hexdigest() != file["sha256"]:
        raise ValueError(f"SHA-256 mismatch for {path.name}")
    return raw


def assemble(verifier):
    verify_revision(verifier, PINS["verifier_commit"])
    sys.path[:0] = [str(verifier / "lean"), str(verifier / "scripts")]
    from full_lean.bundle import assemble as canonical_assemble
    from full_lean.bundle import load_closure, theorem

    artifact = read_pinned(PINS["bundle"])
    manifest = {"version": 1, "artifacts": []}
    for dep in PINS["dependencies"]:
        read_pinned(dep)
        manifest["artifacts"].append({
            "id": dep["id"],
            "bundle_hash": dep["sha256"],
            "artifact_hash": dep["sha256"],
            "path": str(HERE / dep["path"]),
        })

    policy = PINS["policy_version"]
    item, deps, order = load_closure(
        artifact, json.dumps(manifest, ensure_ascii=False, indent=2, allow_nan=False).encode(), policy_version=policy
    )
    if len(deps) != len(PINS["dependencies"]):
        raise ValueError("Unexpected dependency closure")
    target = theorem(item)
    if target != PINS["standalone"]["theorem"]:
        raise ValueError(f"Unexpected theorem {target}")
    built, _ = canonical_assemble([*(deps[ref] for ref in order), item], policy_version=policy)
    built += f"\n#print axioms {target}\n".encode()
    actual = sha256(built).hexdigest()
    expected = PINS["standalone"]["assembled_source_sha256"]
    if actual != expected:
        raise ValueError(f"Candidate.lean SHA-256 mismatch: {actual}")
    return built


def run_lean(mathlib, source):
    verify_revision(mathlib, PINS["mathlib_commit"])
    env = os.environ.copy()
    env.pop("LEAN_PATH", None)
    env.pop("LEAN_SRC_PATH", None)
    env.pop("LEAN_SYSROOT", None)
    version = subprocess.check_output(
        ["lake", "env", "lean", "--version"], cwd=mathlib, env=env, text=True, timeout=60
    ).strip()
    if f"version {PINS['lean_version']}," not in version or PINS["lean_commit"][:12] not in version:
        raise ValueError(f"Unexpected Lean binary: {version}")
    print(version, flush=True)
    command = [
        "lake", "env", "lean", "-j1", "--trust=0", "-DmaxHeartbeats=2000000",
        str(source.resolve()),
    ]
    result = subprocess.run(command, cwd=mathlib, env=env, capture_output=True, text=True, timeout=900)
    sys.stdout.write(result.stdout)
    sys.stderr.write(result.stderr)
    result.check_returncode()
    report = re.search(r"depends on axioms:\s*\[([^\]]*)\]", result.stdout)
    expected = PINS["standalone"]["axioms"]
    if report is None or [x.strip() for x in report[1].split(",")] != expected:
        raise ValueError(f"Expected exactly {expected} in the axiom report")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verifier", type=Path, required=True)
    parser.add_argument("--mathlib", type=Path, help="pinned Mathlib checkout with downloaded build cache")
    parser.add_argument("--output", type=Path, default=Path("Candidate.lean"))
    args = parser.parse_args()
    source = assemble(args.verifier.resolve())
    args.output.write_bytes(source)
    print(f"{args.output.name} SHA-256 {sha256(source).hexdigest()}", flush=True)
    if args.mathlib is not None:
        run_lean(args.mathlib.resolve(), args.output)
        print("Pinned Lean trust-zero check and exact axiom report passed.")


if __name__ == "__main__":
    main()
