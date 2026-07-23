"""Regression checks for generated patched-control inputs and validator."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path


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
