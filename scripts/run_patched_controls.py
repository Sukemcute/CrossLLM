#!/usr/bin/env python3
"""Run auditable vulnerable/patched fuzzing pairs.

This runner creates paired campaign evidence, not a valid-exploit verdict.
The same seed and fuzzer configuration are used for both contract bundles,
but a separate same-trace replay and normal-flow check are still required
before a patched control is reportable in the paper.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence


DEFAULT_BENCHMARKS = (
    "polynetwork",
    "nomad",
    "socket",
    "gempad",
    "fegtoken",
    "qubit",
)
RPC_FLAGS = {
    "--source-rpc": "${SOURCE_RPC_URL}",
    "--dest-rpc": "${DEST_RPC_URL}",
}


def load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def git_head(repo: Path) -> str:
    result = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        check=False,
    )
    return result.stdout.strip() if result.returncode == 0 else "unknown"


def discover_cases(repo: Path, requested: Sequence[str] | None = None) -> list[dict[str, Any]]:
    """Return validated patch cases in deterministic order."""
    index_path = repo / "experiments" / "patched_negative_suite.index.json"
    index = load_json(index_path)
    rows = {row["benchmark"]: row for row in index["benchmarks"]}
    names = list(requested or DEFAULT_BENCHMARKS)

    cases: list[dict[str, Any]] = []
    for name in names:
        row = rows.get(name)
        if row is None:
            raise ValueError(f"unknown benchmark: {name}")
        if row.get("patch_status") != "generated_requires_execution":
            raise ValueError(f"benchmark has no executable patched fixture: {name}")

        benchmark_dir = repo / "benchmarks" / name
        pair_path = benchmark_dir / "patched_pair.json"
        pair = load_json(pair_path)
        paths = {
            "benchmark_dir": benchmark_dir,
            "pair_path": pair_path,
            "atg": benchmark_dir / "llm_outputs" / "atg.json",
            "scenarios": benchmark_dir / "llm_outputs" / "hypotheses.json",
            "metadata": benchmark_dir / "metadata.json",
            "vulnerable_contracts": benchmark_dir / "contracts",
            "patched_contracts": benchmark_dir / "contracts_patched",
        }
        missing = [str(path) for key, path in paths.items() if key != "benchmark_dir" and not path.exists()]
        if missing:
            raise ValueError(f"{name}: missing campaign input(s): {', '.join(missing)}")
        if pair.get("patch_status") != "generated_requires_execution":
            raise ValueError(f"{name}: patched_pair.json is not executable")
        cases.append({"benchmark": name, "pair": pair, **paths})
    return cases


def build_command(
    *,
    fuzzer: Path,
    case: dict[str, Any],
    contracts_dir: Path,
    output: Path,
    source_rpc: str,
    dest_rpc: str,
    budget: int,
    runs: int,
    seed: int,
) -> list[str]:
    return [
        str(fuzzer),
        "--atg",
        str(case["atg"]),
        "--scenarios",
        str(case["scenarios"]),
        "--metadata",
        str(case["metadata"]),
        "--contracts-dir",
        str(contracts_dir),
        "--source-rpc",
        source_rpc,
        "--dest-rpc",
        dest_rpc,
        "--budget",
        str(budget),
        "--runs",
        str(runs),
        "--seed",
        str(seed),
        "--output",
        str(output),
    ]


def redact_command(command: Sequence[str]) -> list[str]:
    """Remove RPC credentials while retaining a reproducible command."""
    redacted = list(command)
    for index, value in enumerate(redacted[:-1]):
        if value in RPC_FLAGS:
            redacted[index + 1] = RPC_FLAGS[value]
    return redacted


def result_summary(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {"artifact_present": False, "triggered": None}
    try:
        payload = load_json(path)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        return {"artifact_present": True, "triggered": None, "parse_error": str(exc)}
    violations = payload.get("violations") or payload.get("reports") or []
    return {
        "artifact_present": True,
        "sha256": sha256(path),
        "triggered": bool(violations),
        "violation_count": len(violations),
    }


def write_manifest(path: Path, manifest: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")


def preflight(fuzzer: Path, source_rpc: str, dest_rpc: str) -> dict[str, str]:
    errors: list[str] = []
    if not fuzzer.is_file():
        errors.append(f"missing fuzzer binary: {fuzzer}")
    elif os.name != "nt" and not os.access(fuzzer, os.X_OK):
        errors.append(f"fuzzer is not executable: {fuzzer}")
    else:
        help_result = subprocess.run(
            [str(fuzzer), "--help"], capture_output=True, text=True, check=False
        )
        if help_result.returncode != 0 or "--contracts-dir" not in help_result.stdout:
            errors.append("fuzzer binary is stale or lacks --contracts-dir")

    solc = shutil.which("solc")
    if solc is None:
        errors.append("solc is not available on PATH")
    if not source_rpc:
        errors.append("SOURCE_RPC_URL is required")
    if not dest_rpc:
        errors.append("DEST_RPC_URL is required")
    if errors:
        raise RuntimeError("; ".join(errors))
    solc_result = subprocess.run(
        [str(solc), "--version"], capture_output=True, text=True, check=False
    )
    solc_version = (solc_result.stdout or solc_result.stderr).strip()
    return {"fuzzer": str(fuzzer), "solc": str(solc), "solc_version": solc_version}


def parse_args() -> argparse.Namespace:
    root = Path(__file__).resolve().parents[1]
    suffix = ".exe" if os.name == "nt" else ""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=root)
    parser.add_argument("--benchmarks", nargs="+", default=None)
    default_fuzzer = root / "src" / "module3_fuzzing" / "target" / "release" / f"bridgesentry-fuzzer{suffix}"
    parser.add_argument(
        "--fuzzer",
        type=Path,
        default=Path(os.getenv("FUZZER_BIN", default_fuzzer)),
    )
    parser.add_argument(
        "--output-root",
        type=Path,
        default=Path(os.getenv("OUT_ROOT", root / "results" / "patched_controls")),
    )
    parser.add_argument("--campaign-id", default=None)
    parser.add_argument("--budget", type=int, default=int(os.getenv("TIME_BUDGET", "60")))
    parser.add_argument("--runs", type=int, default=int(os.getenv("RUNS", "1")))
    parser.add_argument("--seed", type=int, default=int(os.getenv("SEED", "42")))
    parser.add_argument("--source-rpc", default=os.getenv("SOURCE_RPC_URL", ""))
    parser.add_argument("--dest-rpc", default=os.getenv("DEST_RPC_URL", ""))
    parser.add_argument("--dry-run", action="store_true")
    return parser.parse_args()


def run_campaign(args: argparse.Namespace) -> tuple[Path, bool]:
    repo = args.repo.resolve()
    cases = discover_cases(repo, args.benchmarks)
    campaign_id = args.campaign_id or datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    campaign_dir = args.output_root.resolve() / campaign_id
    manifest_path = campaign_dir / "campaign_manifest.json"
    if campaign_dir.exists():
        raise ValueError(f"campaign directory already exists: {campaign_dir}")

    tools = {"fuzzer": str(args.fuzzer.resolve()), "solc": "not checked (dry-run)"}
    if not args.dry_run:
        tools = preflight(args.fuzzer.resolve(), args.source_rpc, args.dest_rpc)
    campaign_dir.mkdir(parents=True)

    manifest: dict[str, Any] = {
        "schema_version": "1.0",
        "campaign_id": campaign_id,
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "repository_commit": git_head(repo),
        "mode": "dry-run" if args.dry_run else "paired-fuzzing",
        "configuration": {
            "budget_seconds": args.budget,
            "runs": args.runs,
            "seed": args.seed,
            "source_rpc": "environment:SOURCE_RPC_URL",
            "dest_rpc": "environment:DEST_RPC_URL",
        },
        "tools": tools,
        "evidence_scope": {
            "same_seed_and_configuration": True,
            "same_trace_replay": False,
            "normal_flow_checked": False,
            "reportable_patched_control": False,
        },
        "benchmarks": [],
    }
    write_manifest(manifest_path, manifest)

    success = True
    for case in cases:
        bridge = case["benchmark"]
        row: dict[str, Any] = {
            "benchmark": bridge,
            "patch_status": case["pair"]["patch_status"],
            "patch_rationale": case["pair"].get("minimal_patch_rationale", ""),
            "input_hashes": {
                "atg": sha256(case["atg"]),
                "scenarios": sha256(case["scenarios"]),
                "metadata": sha256(case["metadata"]),
                "patched_pair": sha256(case["pair_path"]),
            },
            "runs": {},
        }
        manifest["benchmarks"].append(row)

        for regime, contracts_key in (
            ("vulnerable", "vulnerable_contracts"),
            ("patched", "patched_contracts"),
        ):
            run_dir = campaign_dir / bridge / regime
            run_dir.mkdir(parents=True)
            output = run_dir / "fuzzer.json"
            log = run_dir / "runner.log"
            command = build_command(
                fuzzer=args.fuzzer.resolve(),
                case=case,
                contracts_dir=case[contracts_key],
                output=output,
                source_rpc=args.source_rpc or "<SOURCE_RPC_URL>",
                dest_rpc=args.dest_rpc or "<DEST_RPC_URL>",
                budget=args.budget,
                runs=args.runs,
                seed=args.seed,
            )
            run_record: dict[str, Any] = {
                "status": "planned" if args.dry_run else "running",
                "contracts_dir": str(case[contracts_key]),
                "command": redact_command(command),
                "output": str(output),
                "log": str(log),
            }
            row["runs"][regime] = run_record
            write_manifest(manifest_path, manifest)

            if args.dry_run:
                continue
            with log.open("w", encoding="utf-8") as stream:
                result = subprocess.run(
                    command,
                    cwd=repo,
                    stdout=stream,
                    stderr=subprocess.STDOUT,
                    text=True,
                    check=False,
                )
            run_record["exit_code"] = result.returncode
            run_record["result"] = result_summary(output)
            run_record["status"] = "completed" if result.returncode == 0 and output.is_file() else "failed"
            success &= run_record["status"] == "completed"
            write_manifest(manifest_path, manifest)

        vulnerable = row["runs"]["vulnerable"].get("result", {})
        patched = row["runs"]["patched"].get("result", {})
        row["pair_summary"] = {
            "vulnerable_triggered": vulnerable.get("triggered"),
            "patched_triggered": patched.get("triggered"),
            "candidate_blocked": (
                vulnerable.get("triggered") is True and patched.get("triggered") is False
            ),
            "reportable": False,
            "reason": "same-trace replay and patched normal-flow evidence are still required",
        }
        write_manifest(manifest_path, manifest)

    return manifest_path, success


def main() -> int:
    args = parse_args()
    if args.budget < 1 or args.runs < 1:
        raise SystemExit("--budget and --runs must be positive")
    try:
        manifest_path, success = run_campaign(args)
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"patched-control campaign failed: {exc}", file=sys.stderr)
        return 2
    print(f"campaign manifest: {manifest_path}")
    return 0 if success else 1


if __name__ == "__main__":
    raise SystemExit(main())
