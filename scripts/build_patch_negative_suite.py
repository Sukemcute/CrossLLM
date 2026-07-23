#!/usr/bin/env python3
"""Generate patched-fixture and negative-control ledgers without claiming runs.

The script is intentionally conservative.  It generates a patched Solidity
fixture only when the reconstruction itself contains a narrow on-chain patch
that preserves a plausible normal path.  Root causes that are primarily
off-chain, or whose faithful fixed path is absent from the fixture, are
recorded as requiring a model extension rather than being "patched" by an
arbitrary change.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Any


BENCHMARKS = (
    "polynetwork", "wormhole", "ronin", "nomad", "harmony", "multichain",
    "socket", "orbit", "gempad", "fegtoken", "pgala", "qubit",
)


@dataclass(frozen=True)
class Replacement:
    filename: str
    before: str
    after: str


@dataclass(frozen=True)
class PatchSpec:
    rationale: str
    replacements: tuple[Replacement, ...]


PATCHES: dict[str, PatchSpec] = {
    "nomad": PatchSpec(
        "Reject the zero committed root during initialization so an unproven message cannot inherit an acceptable root.",
        (Replacement(
            "Replica.sol",
            '        require(!initialized, "already initialized");\n        initialized = true;',
            '        require(!initialized, "already initialized");\n        require(_committedRoot != bytes32(0), "Replica: zero root");\n        initialized = true;',
        ),),
    ),
    "qubit": PatchSpec(
        "Bind the native deposit event amount to the ETH value actually received.",
        (Replacement(
            "QBridgeETH.sol",
            '        if (token == NATIVE) {\n            // VULN: missing `require(msg.value == amount)`.',
            '        if (token == NATIVE) {\n            require(msg.value == amount, "QBridgeETH: value mismatch");\n            // Patched: emitted amount is bound to received native value.',
        ),),
    ),
    "polynetwork": PatchSpec(
        "Block the documented privilege-escalation target: the manager must not forward a keeper-rotation call to its data contract.",
        (Replacement(
            "EthCrossChainManager.sol",
            '    function verifyHeaderAndExecuteTx(address target, bytes calldata call_) external {\n        // Production code performs Merkle-proof header verification here; we',
            '    function verifyHeaderAndExecuteTx(address target, bytes calldata call_) external {\n        require(target != address(data), "EthCrossChainManager: data target forbidden");\n        // Production code performs Merkle-proof header verification here; we',
        ),),
    ),
    "gempad": PatchSpec(
        "Require the current lock owner to authorize ownership transfer.",
        (Replacement(
            "GemPadLocker.sol",
            '        require(!l.withdrawn, "GemPad: already withdrawn");\n        // VULN: missing `require(msg.sender == l.owner)`\n        address previous = l.owner;',
            '        require(!l.withdrawn, "GemPad: already withdrawn");\n        require(msg.sender == l.owner, "GemPad: not lock owner");\n        address previous = l.owner;',
        ),),
    ),
    "socket": PatchSpec(
        "Bind the approval-consuming action to the approved user instead of caller-supplied calldata.",
        (Replacement(
            "SocketGateway.sol",
            '        require(impl != address(0), "SocketGateway: unknown route");\n\n        // VULN: missing `require(msg.sender == fromUser);`',
            '        require(impl != address(0), "SocketGateway: unknown route");\n        require(msg.sender == fromUser, "SocketGateway: caller is not token owner");\n\n        // Patched: approval use is bound to the token owner.',
        ),),
    ),
    "fegtoken": PatchSpec(
        "Prevent the migrator role from pulling a third party\'s allowance through the externally callable helper.",
        (Replacement(
            "FEGSwap.sol",
            '        require(msg.sender == feg.migrator(), "FEGSwap: caller is not migrator");\n        // VULN: pulls from arbitrary `from` using FEGSwap\'s accumulated',
            '        require(msg.sender == feg.migrator(), "FEGSwap: caller is not migrator");\n        require(from == msg.sender, "FEGSwap: third-party pull forbidden");\n        // Patched: a migrator cannot pull a third party\'s allowance.',
        ),),
    ),
}


UNSUPPORTED: dict[str, str] = {
    "wormhole": "The fixture\'s strict guardian-signature path is deliberately structural; a faithful patched normal path requires implementing and testing real guardian-signature verification.",
    "ronin": "The documented failure is operator-key compromise.  A Solidity threshold-only change is not a faithful patch for the off-chain key custody and stale-delegation root cause.",
    "harmony": "The documented failure is operator-key compromise.  The fixture has no key-custody or signer-rotation control to patch faithfully.",
    "multichain": "The documented failure is MPC/TSS operational compromise.  The 1-of-1 fixture intentionally abstracts that off-chain ceremony and needs a multi-party model before a patched control is meaningful.",
    "orbit": "The documented failure is concentrated farmer-key compromise.  The fixture has no off-chain key-management or signer-diversity mechanism to patch faithfully.",
    "pgala": "A faithful patch needs an authenticated signer-rotation/redeployment flow and a current signer fixture; neither is represented by the legacy-custodian reconstruction.",
}


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_json(path: Path, value: Any) -> None:
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def metadata_root_cause(benchmark_dir: Path) -> str:
    metadata = json.loads((benchmark_dir / "metadata.json").read_text(encoding="utf-8"))
    root = metadata.get("root_cause_summary", {})
    return root.get("vulnerable_pattern") or root.get("verification_bypass") or "Not recorded"


def controls_for(bridge: str, patch_status: str) -> list[dict[str, Any]]:
    controls = [
        {
            "id": "normal_transfer_or_authorized_operation",
            "kind": "negative",
            "expected": "no invariant violation",
            "execution_status": "not_run",
        },
        {
            "id": "delayed_but_valid_relay",
            "kind": "negative",
            "expected": "no invariant violation before or after valid delayed delivery",
            "execution_status": "not_run",
        },
        {
            "id": "patched_exploit_replay",
            "kind": "patched-control",
            "expected": "documented exploit trace is blocked",
            "execution_status": "not_run" if patch_status == "generated_requires_execution" else "not_applicable",
        },
    ]
    if bridge in {"qubit", "socket", "fegtoken"}:
        controls.append({
            "id": "token_semantics_edge_case",
            "kind": "negative",
            "expected": "fee-on-transfer or rebasing semantics are handled explicitly, not treated as exploit evidence",
            "execution_status": "not_run",
        })
    return controls


def build_one(repo: Path, bridge: str) -> dict[str, Any]:
    benchmark_dir = repo / "benchmarks" / bridge
    contracts = benchmark_dir / "contracts"
    if not contracts.is_dir():
        raise FileNotFoundError(f"Missing fixture directory: {contracts}")

    pair_path = benchmark_dir / "patched_pair.json"
    patch_dir = benchmark_dir / "contracts_patched"
    source_hashes = {str(p.relative_to(benchmark_dir)): digest(p) for p in sorted(contracts.rglob("*.sol"))}
    spec = PATCHES.get(bridge)
    if spec is None:
        if patch_dir.exists():
            shutil.rmtree(patch_dir)
        status = "requires_model_extension"
        rationale = UNSUPPORTED.get(bridge, "No reviewed patch specification exists.")
        patched = []
    else:
        if patch_dir.exists():
            shutil.rmtree(patch_dir)
        shutil.copytree(contracts, patch_dir)
        changed: list[str] = []
        for replacement in spec.replacements:
            target = patch_dir / replacement.filename
            text = target.read_text(encoding="utf-8")
            if replacement.before not in text:
                raise RuntimeError(f"{bridge}: expected patch anchor missing in {replacement.filename}")
            target.write_text(text.replace(replacement.before, replacement.after, 1), encoding="utf-8")
            changed.append(str(target.relative_to(benchmark_dir)))
        status = "generated_requires_execution"
        rationale = spec.rationale
        patched = changed

    pair = {
        "schema_version": "1.0",
        "benchmark": bridge,
        "documented_root_cause": metadata_root_cause(benchmark_dir),
        "minimal_patch_rationale": rationale,
        "patch_status": status,
        "vulnerable_contracts": sorted(source_hashes),
        "patched_contracts": patched,
        "source_hashes": source_hashes,
        "vulnerable_replay": {"command": "", "artifact": "", "passed": False},
        "patched_replay": {"command": "", "artifact": "", "blocked": False},
        "normal_flow": {"command": "", "artifact": "", "passed": False},
        "review_status": "requires_trace_evidence",
    }
    write_json(pair_path, pair)
    write_json(benchmark_dir / "negative_controls.json", {
        "schema_version": "1.0",
        "benchmark": bridge,
        "patch_status": status,
        "controls": controls_for(bridge, status),
        "notes": "Specifications only. They are not measured controls until commands, raw logs, and validity verdicts are attached.",
    })
    return {"benchmark": bridge, "patch_status": status, "patched_contracts": patched}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=Path("."))
    args = parser.parse_args()
    repo = args.repo.resolve()
    rows = [build_one(repo, bridge) for bridge in BENCHMARKS]
    write_json(repo / "experiments" / "patched_negative_suite.index.json", {
        "schema_version": "1.0",
        "benchmarks": rows,
        "generated_by": "scripts/build_patch_negative_suite.py",
        "reporting_rule": "Only a generated_requires_execution entry with retained replay and normal-flow evidence may be used as a patched control.",
    })
    print(json.dumps(rows, indent=2))


if __name__ == "__main__":
    main()
