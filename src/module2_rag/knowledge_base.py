"""
Exploit Knowledge Base — Manages structured records of 51 documented cross-chain bridge exploits.

Each record contains:
- Attack metadata (bridge, date, loss, chains)
- Vulnerability class (access_control, fake_deposit, reentrancy, signature_forgery, init_flaw, oracle_manipulation)
- Attack stage (source_chain, off_chain, destination_chain)
- Attack trace (sequence of high-level actions)
- Root cause analysis
"""

import json
from pathlib import Path
from typing import Any


class ExploitKnowledgeBase:
    """Load, manage, and query the exploit knowledge base."""

    def __init__(self, data_dir: str = "src/module2_rag/data"):
        root = Path(__file__).resolve().parents[2]
        data_path = Path(data_dir)
        if data_path.is_absolute():
            self.data_dir = data_path
        else:
            # Prefer repo-root relative semantics so calls work from any cwd.
            self.data_dir = (root / data_path).resolve()
        self.exploits: list[dict] = []

    def load(self) -> None:
        """Load all exploit records from JSON files in data directory."""
        self.exploits = []
        if not self.data_dir.exists():
            return

        for path in sorted(self.data_dir.glob("*.json")):
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    if "id" in data and "exploit_id" not in data:
                        data["exploit_id"] = data["id"]
                    if "exploit_id" not in data:
                        data["exploit_id"] = path.stem
                    self.exploits.append(data)
                elif isinstance(data, list):
                    for idx, item in enumerate(data):
                        if isinstance(item, dict):
                            if "id" in item and "exploit_id" not in item:
                                item["exploit_id"] = item["id"]
                            item.setdefault("exploit_id", f"{path.stem}_{idx}")
                            self.exploits.append(item)
            except json.JSONDecodeError:
                # Skip malformed records to keep pipeline robust during early data collection.
                continue

    def get_by_vuln_class(self, vuln_class: str) -> list[dict]:
        """Filter exploits by vulnerability class."""
        return [e for e in self.exploits if e.get("vulnerability_class") == vuln_class]

    def get_by_attack_stage(self, stage: str) -> list[dict]:
        """Filter exploits by attack stage."""
        return [e for e in self.exploits if e.get("attack_stage") == stage]

    def filter(
        self,
        *,
        exclude_exploit_id: str | list[str] | None = None,
        exclude_bridge: str | list[str] | None = None,
        exclude_vulnerability_class: str | list[str] | None = None,
        max_incident_date: str | None = None,
    ) -> list[dict]:
        """Return exploit records after applying RAG holdout exclusions.

        Dates are expected in ISO ``YYYY-MM-DD`` form. Records without a date
        are retained for temporal holdouts because they cannot be ordered
        without extra curation.
        """
        excluded_ids = _normalize_filter_values(exclude_exploit_id)
        excluded_bridges = _normalize_filter_values(exclude_bridge)
        excluded_classes = _normalize_filter_values(exclude_vulnerability_class)

        filtered: list[dict] = []
        for exploit in self.exploits:
            exploit_id = _norm(exploit.get("exploit_id") or exploit.get("id"))
            bridge = _norm(exploit.get("bridge"))
            vuln_class = _norm(exploit.get("vulnerability_class"))
            incident_date = str(exploit.get("date") or exploit.get("incident_date_utc") or "")

            if exploit_id in excluded_ids:
                continue
            if _matches_any(bridge, excluded_bridges):
                continue
            if vuln_class in excluded_classes:
                continue
            if max_incident_date and incident_date and incident_date > max_incident_date:
                continue
            filtered.append(exploit)

        return filtered

    def to_text(self, exploit: dict) -> str:
        """Convert exploit record to text for embedding."""
        fields: list[tuple[str, Any]] = [
            ("exploit_id", exploit.get("exploit_id", "")),
            ("bridge", exploit.get("bridge", "")),
            ("date", exploit.get("date", "")),
            ("loss_usd", exploit.get("loss_usd", exploit.get("loss", ""))),
            ("vulnerability_class", exploit.get("vulnerability_class", "")),
            ("attack_stage", exploit.get("attack_stage", "")),
            ("root_cause", exploit.get("root_cause", "")),
            ("summary", exploit.get("summary", "")),
        ]

        trace = exploit.get("attack_trace", [])
        trace_text = ""
        if isinstance(trace, list):
            trace_steps = []
            for step in trace:
                if isinstance(step, dict):
                    action = step.get("action") or step.get("description") or json.dumps(step, ensure_ascii=False)
                    trace_steps.append(str(action))
                else:
                    trace_steps.append(str(step))
            trace_text = " -> ".join(trace_steps)
        elif isinstance(trace, str):
            trace_text = trace

        body = "\n".join(f"{k}: {v}" for k, v in fields if v not in ("", None))
        if trace_text:
            body += f"\nattack_trace: {trace_text}"
        return body.strip()


def _normalize_filter_values(value: str | list[str] | None) -> set[str]:
    if value is None:
        return set()
    if isinstance(value, str):
        values = [v.strip() for v in value.split(",")]
    else:
        values = [str(v).strip() for v in value]
    return {_norm(v) for v in values if v}


def _norm(value: Any) -> str:
    return str(value or "").strip().lower()


def _matches_any(value: str, candidates: set[str]) -> bool:
    if not value:
        return False
    return any(value == c or c in value or value in c for c in candidates)
