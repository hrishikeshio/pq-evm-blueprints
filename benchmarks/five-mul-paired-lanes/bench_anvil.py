"""Rebuild LeanPCS variants, then measure positive fixture transactions on Osaka Anvil."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import socket
import subprocess
import tempfile
import time
from urllib.request import Request, urlopen

BASE = "baselines/evm-leanpcs-verifier"
SOURCE = BASE + "/contracts/LeanPcs8288Verifier.sol"
SETTINGS = {
    "viaIR": True, "optimizer": {"enabled": True, "runs": 3000}, "evmVersion": "osaka",
    "outputSelection": {"*": {"*": ["evm.bytecode.object", "evm.deployedBytecode.object"]}},
}


WRAPPER = """// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

interface Verifier {
    function verify8288BatchCommitted(bytes32, bytes32, uint32, uint8, bytes calldata) external returns (bool);
    function indexApprovedClaims(bytes calldata) external;
}

contract VerifyAndIndex {
    Verifier private immutable verifier;
    constructor(address target) { verifier = Verifier(target); }

    function run(bytes32 root, bytes32 deps, uint32 count, uint8 profile, bytes calldata proof, bytes calldata claims)
        external returns (bool)
    {
        require(verifier.verify8288BatchCommitted(root, deps, count, profile, proof));
        verifier.indexApprovedClaims(claims);
        return true;
    }
}
"""


def digest(data):
    return sha256(data).hexdigest()


def version(binary):
    return subprocess.check_output([str(binary), "--version"], text=True).strip()


def compile_source(solc, source, name='LeanPcs8288Verifier'):
    command = [str(solc), "--standard-json"]
    request = {"language": "Solidity", "sources": {"C.sol": {"content": source.decode()}}, "settings": SETTINGS}
    result = json.loads(subprocess.check_output(command, input=json.dumps(request).encode()))
    errors = [entry["formattedMessage"] for entry in result.get("errors", []) if entry["severity"] == "error"]
    if errors:
        raise RuntimeError("\n".join(errors))
    evm = result["contracts"]["C.sol"][name]["evm"]
    return tuple(bytes.fromhex(evm[field]["object"]) for field in ("bytecode", "deployedBytecode"))


def make_vectors(cast, repo, hardened):
    state = json.loads((repo / BASE / "artifacts/vectors.json").read_bytes())
    signatures = {
        "plain": "verify8288Batch(bytes32,uint32,bytes)",
        "profile": "verify8288BatchProfile(bytes32,uint32,uint8,bytes)",
        "pure": "verifyWhirOpeningPure(bytes32,uint32,uint8,bytes)",
        "committed": "verify8288BatchCommitted(bytes32,bytes32,uint32,uint8,bytes)",
        "indexed": "run(bytes32,bytes32,uint32,uint8,bytes,bytes)",
    }
    selectors = {name: bytes.fromhex(subprocess.check_output(
        [str(cast), "sig", sig], text=True).strip()[2:]) for name, sig in signatures.items()}

    def word(value):
        return value.to_bytes(32, "big")

    def encode(vector, kind, profile):
        proof = bytes.fromhex(vector["whirProofHex"][2:])
        deps = bytes.fromhex(vector["depsHash"][2:])
        prefix = proof[:32] if kind in ("committed", "indexed") else b""
        head = prefix + deps + word(vector["claimCount"])
        if kind != "plain":
            head += word(profile)
        encoded_proof = word(len(proof)) + proof + bytes(-len(proof) % 32)
        if kind == "indexed":
            claims = bytes.fromhex(vector["claimsBlobHex"][2:])
            assert len(claims) == vector["claimCount"] * 96
            data = (selectors[kind] + head + word(len(head) + 64)
                    + word(len(head) + 64 + len(encoded_proof)) + encoded_proof + word(len(claims)) + claims)
        else:
            data = selectors[kind] + head + word(len(head) + 32) + encoded_proof
        return data, len(proof), vector["claimCount"]

    rows = {}
    for group, profile in (("m1Toy", 0), ("mca128", 1), ("johnson128", 2)):
        for count, vector in state[group].items():
            kind = ("pure" if hardened else "profile") if profile == 0 else ("plain" if profile == 1 else "profile")
            rows[f"{group}/{count}"] = encode(vector, kind, profile)
            if hardened and profile:
                rows[f"{group}/{count}/committed"] = encode(vector, "committed", profile)
                rows[f"{group}/{count}/indexed"] = encode(vector, "indexed", profile)
    if hardened:
        vector = state["privacySpendVector"]
        assert vector["whirProofHex"][2:66].lower() == vector["root0"][2:].lower()
        rows["privacySpend/committed"] = encode(vector, "committed", vector["profileId"])
        rows["privacySpend/indexed"] = encode(vector, "indexed", vector["profileId"])
    return rows


def rpc(url, method, *params):
    body = json.dumps({"jsonrpc": "2.0", "method": method, "params": params, "id": 1}).encode()
    with urlopen(Request(url, data=body, headers={"Content-Type": "application/json"}), timeout=30) as response:
        result = json.load(response)
    if "error" in result:
        raise RuntimeError(f"{method}: {result['error']}")
    return result["result"]


def matching_receipt(url, tx):
    txn = rpc(url, "eth_sendTransaction", tx)
    for _ in range(150):
        receipt = rpc(url, "eth_getTransactionReceipt", txn)
        if receipt is not None:
            break
        time.sleep(.1)
    assert receipt is not None and int(receipt["status"], 16) == 1, receipt
    return receipt


def cases_billed(url, caller, address, cases):
    rows = {}
    for name, (data, proof_bytes, count) in cases.items():
        tx = {"from": caller, "to": address, "data": "0x" + data.hex(), "gas": hex(20_000_000)}
        result = rpc(url, "eth_call", tx, "latest")
        assert int(result, 16) == 1, name
        receipt = matching_receipt(url, tx)
        billed = int(receipt["gasUsed"], 16)
        zeros = data.count(0)
        tokens = zeros + 4 * (len(data) - zeros)
        intrinsic = 21_000 + 4 * tokens
        floor = 21_000 + 10 * tokens
        assert billed > floor, f"Cannot infer execution gas above the calldata floor for {name}"
        execution = billed - intrinsic
        rows[name] = {
            "proof_bytes": proof_bytes, "claims": count, "calldata_bytes": len(data),
            "calldata_sha256": digest(data), "calldata_zero_bytes": zeros, "osaka_floor": floor,
            "execution_gas": execution, "osaka_receipt_gas": billed,
            "flat_16_model": execution + 16 * len(data),
            "flat_16_with_intrinsic": 21_000 + execution + 16 * len(data),
            "osaka_per_claim": billed / count,
        }
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("repo", "solc", "anvil", "cast", "output"):
        parser.add_argument("--" + flag, type=Path, required=True)
    prior = parser.add_mutually_exclusive_group(required=True)
    prior.add_argument("--prior", type=Path)
    prior.add_argument("--prior-patch", type=Path)
    parser.add_argument("--base", default="HEAD", help="pinned base commit with unmodified verifier and vectors")
    parser.add_argument("--hardened", action="store_true")
    args = parser.parse_args()
    for key in ("repo", "solc", "anvil", "cast", "output"):
        setattr(args, key, getattr(args, key).resolve())
    command = ["git", "-C", str(args.repo)]
    base = subprocess.check_output(command + ["rev-parse", args.base], text=True).strip()
    baseline = subprocess.check_output(command + ["show", f"{base}:{SOURCE}"])
    vectors_file = BASE + "/artifacts/vectors.json"
    assert (args.repo / vectors_file).read_bytes() == subprocess.check_output(command + ["show", f"{base}:{vectors_file}"])
    if args.prior_patch:
        with tempfile.TemporaryDirectory(prefix="leanpcs-pr21-") as scratch:
            src = Path(scratch) / SOURCE
            src.parent.mkdir(parents=True)
            src.write_bytes(baseline)
            subprocess.run(["git", "-c", "core.autocrlf=false", "apply", "--unidiff-zero", str(args.prior_patch.resolve())], cwd=scratch, check=True)
            prior_source = src.read_bytes().replace(b"\r\n", b"\n")
    else:
        prior_source = args.prior.read_bytes()
    candidate = (args.repo / SOURCE).read_bytes().replace(b"\r\n", b"\n")
    cases = make_vectors(args.cast, args.repo, args.hardened)
    compiler = version(args.solc)
    assert "0.8.37+commit.f401782d" in compiler
    evidence = {
        "commit": base,
        "compiler": compiler, "compiler_sha256": digest(args.solc.read_bytes()), "settings": SETTINGS,
        "anvil": version(args.anvil), "hardfork": "osaka", "block_gas_limit": 30_000_000,
        "vectors_sha256": digest((args.repo / BASE / "artifacts/vectors.json").read_bytes()), "builds": {},
    }
    with socket.socket() as request:
        request.bind(("127.0.0.1", 0))
        port = request.getsockname()[1]
    url = f"http://127.0.0.1:{port}"
    proc = subprocess.Popen(
        [str(args.anvil), "--host", "127.0.0.1", "--port", str(port), "--hardfork", "osaka",
         "--gas-limit", "30000000", "--silent"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    try:
        for _ in range(100):
            if proc.poll() is not None:
                raise RuntimeError("Osaka Anvil could not start")
            try:
                caller = rpc(url, "eth_accounts")[0]
                break
            except OSError:
                time.sleep(.1)
        else:
            raise RuntimeError("Anvil was unavailable")
        for name, source in (("baseline", baseline), ("prior", prior_source), ("candidate", candidate)):
            creation, runtime = compile_source(args.solc, source)
            deployment = matching_receipt(url, {"from": caller, "data": "0x" + creation.hex(), "gas": hex(20_000_000)})
            address = deployment["contractAddress"]
            assert bytes.fromhex(rpc(url, "eth_getCode", address, "latest")[2:]) == runtime
            main_cases = {case: data for case, data in cases.items() if not case.endswith("/indexed")}
            rows = cases_billed(url, caller, address, main_cases)
            upstream_runtime_match = None
            if name == "baseline":
                artifact = json.loads((args.repo / BASE / "artifacts/leanpcs-8288-128bit.evm-artifact.v1.json").read_bytes())
                upstream = bytes.fromhex(artifact["runtimeHex"][2:])
                def instructions(bytecode):
                    length = int.from_bytes(bytecode[-2:], "big")
                    return bytecode[:-length - 2]
                upstream_runtime_match = instructions(runtime) == instructions(upstream)
                assert upstream_runtime_match
            if args.hardened:
                wrapper_code, _ = compile_source(args.solc, WRAPPER.encode(), "VerifyAndIndex")
                wrapper_data = wrapper_code + bytes(12) + bytes.fromhex(address[2:])
                wrapper_deploy = matching_receipt(
                    url, {"from": caller, "data": "0x" + wrapper_data.hex(), "gas": hex(20_000_000)})
                wrapper_cases = {case: data for case, data in cases.items() if case.endswith("/indexed")}
                rows.update(cases_billed(url, caller, wrapper_deploy["contractAddress"], wrapper_cases))
            evidence["builds"][name] = {
                "source_sha256": digest(source), "init_sha256": digest(creation), "runtime_sha256": digest(runtime),
                "runtime_bytes": len(runtime), "deployment_osaka_receipt_gas": int(deployment["gasUsed"], 16),
                "upstream_runtime_match_excluding_metadata": upstream_runtime_match,
                "cases": rows,
            }
            print(name, len(rows), len(runtime), *(rows[f"{g}/256"]["osaka_receipt_gas"] for g in ("mca128", "johnson128")), flush=True)
    finally:
        if proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=10)
    args.output.write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
