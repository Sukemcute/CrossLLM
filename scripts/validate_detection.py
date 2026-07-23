#!/usr/bin/env python3
"""Fail-closed classifier for BridgeSentry detection evidence.

An invariant trigger is not promoted to a valid exploit merely because a
scenario completed.  Every criterion must be backed by an explicitly named
artifact; missing evidence is a failed criterion.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any


CRITERIA = (
    "real_bridge_bytecode",
    "not_early_revert",
    "valid_cross_chain_path",
    "vulnerability_specific_predicate",
    "target_root_cause",
    "replayable_transaction_sequence",
    "no_artificial_desynchronization",
    "security_or_financial_impact",
    "patched_version_blocks_exploit",
)


def load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def nonempty_violations(result: dict[str, Any]) -> bool:
    return bool(result.get("violations") or result.get("reports"))


def executed_blocks(result: dict[str, Any]) -> int:
    coverage = result.get("coverage") or {}
    stats = result.get("stats") or {}
    return int(coverage.get("basic_blocks_source", 0)) + int(
        coverage.get("basic_blocks_dest", 0)
    ) + int(coverage.get("basic_blocks", stats.get("basic_blocks", 0)))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--result", type=Path, required=True)
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--regime", required=True)
    parser.add_argument("--no-sync", action="store_true")
    args = parser.parse_args()

    result = load_json(args.result)
    evidence = load_json(args.evidence)
    criteria = {
        name: bool(evidence.get(name, False)) for name in CRITERIA
    }
    # Independently reject zero-bytecode and no-predicate reports even if a
    # hand-written evidence record accidentally marks them true.
    criteria["real_bridge_bytecode"] &= executed_blocks(result) > 0
    criteria["vulnerability_specific_predicate"] &= nonempty_violations(result)
    criteria["no_artificial_desynchronization"] &= not args.no_sync

    triggered = nonempty_violations(result)
    payload = {
        "schema_version": "1.0",
        "regime": args.regime,
        "result": {"path": str(args.result), "sha256": sha256(args.result)},
        "evidence": {"path": str(args.evidence), "sha256": sha256(args.evidence)},
        "levels": {
            "scenario_generated": bool(evidence.get("scenario_generated", False)),
            "invariant_triggered": triggered,
            "valid_exploit": triggered and all(criteria.values()),
        },
        "criteria": criteria,
        "failed_criteria": [name for name, ok in criteria.items() if not ok],
        "executed_basic_blocks": executed_blocks(result),
        "notes": "Missing or false evidence fails closed; this verdict is the only valid-exploit oracle.",
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(payload["levels"], sort_keys=True))


if __name__ == "__main__":
    main()
