#!/usr/bin/env python3
"""Score ATTACK-SCENARIO quality for the LLM-backend comparison.

Focus (per the goal): are the generated scenarios HARD, COMPREHENSIVE, and
"professional-hacker"-like? We quantify three axes from hypotheses.json:

  DEPTH/HARDNESS  - actions per scenario (more steps = harder multi-step exploit),
                    max chain length, fraction of multi-step (>=3 actions) scenarios.
  COVERAGE/BREADTH- distinct vulnerability_classes, attack stages, target
                    functions/contracts, chains exercised, invariant categories hit.
  SOPHISTICATION  - scenarios using pro techniques: flash-loan, replay, relay/
                    message tampering, signature forgery, multi-contract chaining,
                    reentrancy, oracle/price manipulation. Plus vocabulary richness.

Usage:
    python tools/score_scenario_quality.py llm_outputs          # oss baseline
    python tools/score_scenario_quality.py llm_outputs_gemini   # Gemini (OpenRouter)
"""
from __future__ import annotations
import json, sys, re
from pathlib import Path
from collections import Counter

ROOT = Path(__file__).resolve().parent.parent
BR = "nomad qubit pgala polynetwork wormhole socket ronin harmony multichain orbit fegtoken gempad".split()

TECH = {
    "flash_loan": r"flash.?loan",
    "replay": r"replay|re-?use|nonce.*reus|double.?(spend|mint)",
    "relay_tamper": r"relay.*(tamper|forge|spoof|fake|manipulat)|tamper.*relay|fake.*(message|event|proof)",
    "signature_forge": r"signature|ecrecover|forge.*sig|sig.*forge|guardian|multisig|threshold",
    "reentrancy": r"reentran|callback.*reenter",
    "oracle": r"oracle|price.*manipulat",
    "multi_contract": r"",  # computed from distinct contracts per scenario
}


def scen_list(d, b):
    p = ROOT / "benchmarks" / b / d / "hypotheses.json"
    if not p.exists():
        return None
    h = json.loads(p.read_text(encoding="utf-8"))
    return h.get("scenarios", h) if isinstance(h, dict) else h


def score(d, b):
    scen = scen_list(d, b)
    if scen is None:
        return None
    n = len(scen)
    depths = [len(s.get("actions", [])) for s in scen]
    vclasses, stages, funcs, chains, contracts_per = set(), set(), set(), set(), []
    tech_hits = Counter()
    vocab = set()
    multi_contract_scen = 0
    for s in scen:
        vclasses.add((s.get("vulnerability_class") or "").lower())
        blob = json.dumps(s, ensure_ascii=False).lower()
        for t, rx in TECH.items():
            if rx and re.search(rx, blob):
                tech_hits[t] += 1
        cset = set()
        for a in s.get("actions", []):
            fn = (a.get("function") or a.get("op") or a.get("function_signature") or "")
            if fn:
                funcs.add(re.split(r"[\s(]", fn, 1)[0].lower())
            ch = (a.get("chain") or "").lower()
            if ch:
                chains.add(ch); stages.add(ch)
            c = a.get("contract")
            if c:
                cset.add(c); contracts_per.append(c)
            for w in re.findall(r"[a-zA-Z_]{4,}", a.get("description", "")):
                vocab.add(w.lower())
        if len(cset) >= 2:
            multi_contract_scen += 1
    if multi_contract_scen:
        tech_hits["multi_contract"] = multi_contract_scen
    import statistics
    return {
        "scenarios": n,
        "avg_actions": round(statistics.mean(depths), 2) if depths else 0,
        "max_actions": max(depths) if depths else 0,
        "multistep_frac": round(sum(1 for x in depths if x >= 3) / n, 2) if n else 0,
        "distinct_vuln_classes": len([v for v in vclasses if v]),
        "distinct_funcs": len(funcs),
        "distinct_chains": len(chains),
        "pro_techniques": dict(tech_hits),
        "n_pro_technique_types": len(tech_hits),
        "vocab_richness": len(vocab),
    }


def main():
    d = sys.argv[1] if len(sys.argv) > 1 else "llm_outputs"
    rows = {b: s for b in BR if (s := score(d, b))}
    if not rows:
        sys.exit(f"no hypotheses.json under benchmarks/*/{d}/")
    keys = ["scenarios", "avg_actions", "max_actions", "multistep_frac",
            "distinct_vuln_classes", "distinct_funcs", "distinct_chains",
            "n_pro_technique_types", "vocab_richness"]
    print(f"=== SCENARIO quality: benchmarks/*/{d}/ ({len(rows)} bridges) ===")
    print(f"{'bridge':<12}" + "".join(f"{k[:10]:>11}" for k in keys))
    agg = {k: [] for k in keys}
    techtotal = Counter()
    for b, s in rows.items():
        print(f"{b:<12}" + "".join(f"{s[k]:>11}" for k in keys))
        for k in keys:
            agg[k].append(s[k])
        techtotal.update(s["pro_techniques"])
    import statistics
    print(f"{'MEAN':<12}" + "".join(f"{round(statistics.mean(agg[k]),2):>11}" for k in keys))
    print(f"\nPro-technique coverage (scenarios using each, summed over 12 bridges):")
    for t, c in techtotal.most_common():
        print(f"  {t:<16} {c}")
    out = ROOT / "results" / f"scenario_quality_{'oss' if d=='llm_outputs' else d.replace('llm_outputs_','')}.json"
    json.dump({"dir": d, "per_bridge": rows,
               "mean": {k: round(statistics.mean(agg[k]), 2) for k in keys},
               "pro_techniques_total": dict(techtotal)},
              open(out, "w", encoding="utf-8"), indent=2)
    print(f"\nsaved {out}")


if __name__ == "__main__":
    main()
