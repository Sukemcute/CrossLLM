#!/usr/bin/env python3
"""Score ATG + invariant + scenario QUALITY for an LLM-backend comparison.

Quantifies the dimensions where backends differ (DR saturates, so it does not).
Works on any llm_outputs dir, so the same scorer runs on oss and Gemini outputs.

Usage:
    python tools/score_atg_quality.py llm_outputs           # oss canonical (default)
    python tools/score_atg_quality.py llm_outputs_gemini    # Gemini outputs
"""
from __future__ import annotations
import json, sys, re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BR = "nomad qubit pgala polynetwork wormhole socket ronin harmony multichain orbit fegtoken gempad".split()

# canonical actor names produced by normalization (not raw placeholders)
ACTORS = {"User", "Recipient", "ZeroAddress"}
# raw placeholder leakage we want to be ZERO
PLACEHOLDER = re.compile(r"^(from|to|msg\.?sender|sender|recipient|0x0+|.*\(parameter\)|amount|_?to_?|_?from_?)$", re.I)


def score_bridge(d: str, b: str) -> dict | None:
    p = ROOT / "benchmarks" / b / d / "atg.json"
    hp = ROOT / "benchmarks" / b / d / "hypotheses.json"
    if not p.exists():
        return None
    atg = json.loads(p.read_text(encoding="utf-8"))
    nodes = atg.get("nodes", [])
    edges = atg.get("edges", [])
    invs = atg.get("invariants", [])
    ids = [n.get("node_id", "") for n in nodes]
    placeholder = sum(1 for i in ids if PLACEHOLDER.match(i.strip()))
    actors = sum(1 for i in ids if i in ACTORS)
    real_contracts = len(nodes) - placeholder - actors
    dup = len(ids) - len(set(ids))
    # null scalar leakage (token/label/sig/chain)
    nulls = 0
    for e in edges:
        for k in ("src", "dst", "label", "token", "function_signature"):
            if e.get(k) is None:
                nulls += 1
    for n in nodes:
        for k in ("node_id", "node_type", "chain", "address"):
            if n.get(k) is None:
                nulls += 1
    unknown_chain = sum(1 for n in nodes if (n.get("chain") or "").lower() in ("", "unknown"))
    # invariant diversity: distinct categories + unique predicates
    cats = {(i.get("category") or i.get("invariant_id", "").split("_")[0]) for i in invs}
    preds = {(i.get("predicate") or i.get("description") or "")[:80] for i in invs}
    try:
        hyp = json.loads(hp.read_text(encoding="utf-8"))
        scen = hyp.get("scenarios", hyp) if isinstance(hyp, dict) else hyp
        n_scen = len(scen)
    except Exception:
        n_scen = 0
    return {
        "nodes": len(nodes), "edges": len(edges),
        "real_contracts": real_contracts, "actor_nodes": actors,
        "placeholder_leak": placeholder, "dup_nodes": dup,
        "null_fields": nulls, "unknown_chain": unknown_chain,
        "invariants": len(invs), "inv_categories": len(cats),
        "inv_unique_preds": len(preds), "scenarios": n_scen,
    }


def main():
    d = sys.argv[1] if len(sys.argv) > 1 else "llm_outputs"
    rows = {}
    for b in BR:
        s = score_bridge(d, b)
        if s:
            rows[b] = s
    if not rows:
        sys.exit(f"no atg.json found under benchmarks/*/{d}/")
    keys = ["nodes", "edges", "real_contracts", "placeholder_leak", "dup_nodes",
            "null_fields", "unknown_chain", "invariants", "inv_categories",
            "inv_unique_preds", "scenarios"]
    print(f"=== ATG quality: benchmarks/*/{d}/ ({len(rows)} bridges) ===")
    hdr = f"{'bridge':<12}" + "".join(f"{k[:9]:>10}" for k in keys)
    print(hdr)
    agg = {k: 0 for k in keys}
    for b, s in rows.items():
        print(f"{b:<12}" + "".join(f"{s[k]:>10}" for k in keys))
        for k in keys:
            agg[k] += s[k]
    print(f"{'TOTAL':<12}" + "".join(f"{agg[k]:>10}" for k in keys))
    out = ROOT / "results" / f"atg_quality_{d.replace('llm_outputs','oss' if d=='llm_outputs' else d)}.json"
    json.dump({"dir": d, "per_bridge": rows, "totals": agg}, open(out, "w", encoding="utf-8"), indent=2)
    print(f"\nsaved {out}")
    print(f"\nKEY QUALITY SIGNALS (lower placeholder_leak/dup/null/unknown = cleaner):")
    print(f"  placeholder_leak={agg['placeholder_leak']}  dup_nodes={agg['dup_nodes']}  "
          f"null_fields={agg['null_fields']}  unknown_chain={agg['unknown_chain']}")
    print(f"  real_contracts={agg['real_contracts']}  invariants={agg['invariants']}  "
          f"inv_categories(avg)={agg['inv_categories']/len(rows):.1f}")


if __name__ == "__main__":
    main()
