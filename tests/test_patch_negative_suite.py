"""Regression checks for generated patched-control inputs and validator."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from scripts.run_patched_controls import build_command, discover_cases, load_json, redact_command


ROOT = Path(__file__).resolve().parents[1]
ALL = {
    "polynetwork", "wormhole", "ronin", "nomad", "harmony", "multichain",
    "socket", "orbit", "gempad", "fegtoken", "pgala", "qubit",
}
GENERATED = {"polynetwork", "nomad", "socket", "gempad", "fegtoken", "qubit"}


def test_patch_suite_has_all_benchmarks() -> None:
    index = json.loads((ROOT / "experiments" / "patched_negative_suite.index.json").read_text())
    rows = {row["benchmark"]: row for row in index["benchmarks"]}
    assert rows.keys() == ALL
    for bridge in ALL:
        pair = json.loads((ROOT / "benchmarks" / bridge / "patched_pair.json").read_text())
        controls = json.loads((ROOT / "benchmarks" / bridge / "negative_controls.json").read_text())
        assert pair["patch_status"] == rows[bridge]["patch_status"]
        assert controls["controls"]
    for bridge in GENERATED:
        assert (ROOT / "benchmarks" / bridge / "contracts_patched").is_dir()


def test_validator_fails_closed_for_zero_block_trigger(tmp_path: Path) -> None:
    result = tmp_path / "result.json"
    evidence = tmp_path / "evidence.json"
    verdict = tmp_path / "verdict.json"
    result.write_text(json.dumps({"violations": [{"id": "inv"}], "coverage": {"basic_blocks": 0}}))
    evidence.write_text(json.dumps({
        "scenario_generated": True,
        "real_bridge_bytecode": True,
        "not_early_revert": True,
        "valid_cross_chain_path": True,
        "vulnerability_specific_predicate": True,
        "target_root_cause": True,
        "replayable_transaction_sequence": True,
        "no_artificial_desynchronization": True,
        "security_or_financial_impact": True,
        "patched_version_blocks_exploit": True,
    }))
    subprocess.run([
        sys.executable, str(ROOT / "scripts" / "validate_detection.py"),
        "--result", str(result), "--evidence", str(evidence),
        "--output", str(verdict), "--regime", "test",
    ], check=True)
    payload = json.loads(verdict.read_text())
    assert payload["levels"]["invariant_triggered"] is True
    assert payload["levels"]["valid_exploit"] is False
    assert "real_bridge_bytecode" in payload["failed_criteria"]


def test_paired_runner_builds_same_seed_commands_without_leaking_rpc(tmp_path: Path) -> None:
    case = discover_cases(ROOT, ["nomad"])[0]
    common = {
        "fuzzer": tmp_path / "fuzzer",
        "case": case,
        "source_rpc": "https://source.example/secret",
        "dest_rpc": "https://dest.example/secret",
        "budget": 60,
        "runs": 1,
        "seed": 4242,
    }
    vulnerable = build_command(
        **common,
        contracts_dir=case["vulnerable_contracts"],
        output=tmp_path / "vulnerable.json",
    )
    patched = build_command(
        **common,
        contracts_dir=case["patched_contracts"],
        output=tmp_path / "patched.json",
    )

    assert vulnerable[vulnerable.index("--seed") + 1] == "4242"
    assert patched[patched.index("--seed") + 1] == "4242"
    assert vulnerable[vulnerable.index("--contracts-dir") + 1].endswith("contracts")
    assert patched[patched.index("--contracts-dir") + 1].endswith("contracts_patched")
    rendered = " ".join(redact_command(vulnerable))
    assert "secret" not in rendered
    assert "${SOURCE_RPC_URL}" in rendered
    assert "${DEST_RPC_URL}" in rendered


def test_paired_runner_dry_run_writes_nonreportable_manifest(tmp_path: Path) -> None:
    campaign_id = "test-paired-dry-run"
    result = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "run_patched_controls.py"),
            "--repo",
            str(ROOT),
            "--output-root",
            str(tmp_path),
            "--campaign-id",
            campaign_id,
            "--benchmarks",
            "nomad",
            "--dry-run",
        ],
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == 0, result.stderr
    manifest = load_json(tmp_path / campaign_id / "campaign_manifest.json")
    assert manifest["evidence_scope"]["same_seed_and_configuration"] is True
    assert manifest["evidence_scope"]["same_trace_replay"] is False
    assert manifest["evidence_scope"]["reportable_patched_control"] is False
    runs = manifest["benchmarks"][0]["runs"]
    assert runs["vulnerable"]["status"] == "planned"
    assert runs["patched"]["status"] == "planned"
    assert "secret" not in json.dumps(manifest)
