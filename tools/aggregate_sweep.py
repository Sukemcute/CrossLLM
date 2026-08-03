#!/usr/bin/env python3
"""Aggregate a real-bytecode Module-3 sweep into RQ1 + FPR + coverage numbers.

Run on whatever host holds the sweep JSON (lab or local pull). Reads
<sweep_dir>/<bridge>/run_*.json and emits, in one shot:
  - RQ1: per-bridge Detection Rate (DR) + mean/median Time-to-Exploit (TTE)
  - Coverage: mean XCC_ATG + mean basic blocks (source/dest)
  - FPR (instance-level, strict): TP iff a trace has a successful on-chain step
    (":ok") AND |dest_total - source_total| >= 1e15 wei; bug-level summary too.
Output: <sweep_dir>/aggregate_summary.json + printed tables.

Usage:  python3 tools/aggregate_sweep.py <sweep_dir>
        e.g. python3 tools/aggregate_sweep.py results/realbytecode_gemini_<TS>
"""
from __future__ import annotations
import json, sys, glob, os, statistics

BR = "nomad qubit pgala polynetwork wormhole socket ronin harmony multichain orbit fegtoken gempad".split()
THRESH = 10**15


def diffmag(sd):
    try:
        return abs(int(sd.get("dest_total", 0)) - int(sd.get("source_total", 0)))
    except Exception:
        return 0


def load_runs(sweep_dir, b):
    return sorted(glob.glob(os.path.join(sweep_dir, b, "run_*.json")))


def main():
    if len(sys.argv) < 2:
        sys.exit("usage: aggregate_sweep.py <sweep_dir>")
    sweep = sys.argv[1]
    rq1 = {}
    fpr = {}
    g_tp = g_tot = 0
    for b in BR:
        runs = load_runs(sweep, b)
        if not runs:
            continue
        det = 0
        ttes = []
        xcc = []
        bbs = []
        tp = tot = 0
        for rp in runs:
            try:
                d = json.load(open(rp, encoding="utf-8"))
            except Exception:
                continue
            viols = d.get("violations", [])
            detected = bool(viols) or d.get("detected") is True
            if detected:
                det += 1
            # TTE: prefer explicit field, else detected_at of first violation
            tte = d.get("tte_s") or d.get("time_to_exploit_s")
            if tte is None and viols:
                tte = viols[0].get("detected_at_s")
            if isinstance(tte, (int, float)):
                ttes.append(tte)
            cov = d.get("coverage", {})
            if "xcc_atg" in cov:
                xcc.append(cov["xcc_atg"])
            bb = (cov.get("basic_blocks_source", 0) or 0) + (cov.get("basic_blocks_dest", 0) or 0)
            bbs.append(bb)
            # FPR instance-level
            for v in viols:
                tot += 1
                tr = v.get("trigger_trace", [])
                succ = any(":ok" in str(x) for x in tr)
                big = diffmag(v.get("state_diff", {})) >= THRESH
                if succ and big:
                    tp += 1
        n = len(runs)
        rq1[b] = {
            "runs": n,
            "DR": f"{det}/{n}",
            "detected_all": det == n,
            "mean_tte_s": round(statistics.mean(ttes), 2) if ttes else None,
            "median_tte_s": round(statistics.median(ttes), 2) if ttes else None,
            "std_tte_s": round(statistics.pstdev(ttes), 2) if len(ttes) > 1 else 0,
            "mean_xcc_atg": round(statistics.mean(xcc), 3) if xcc else None,
            "mean_basic_blocks": round(statistics.mean(bbs), 1) if bbs else None,
        }
        fpr[b] = {"instances": tot, "tp": tp, "fp": tot - tp,
                  "fpr_pct": round((tot - tp) / tot * 100, 1) if tot else None,
                  "bug_level_detected": det > 0}
        g_tp += tp
        g_tot += tot

    # ---- print ----
    print(f"=== RQ1: Detection + TTE + Coverage ({len(rq1)} bridges) ===")
    print(f"{'bridge':<12}{'DR':>8}{'mean TTE':>10}{'med TTE':>9}{'XCC_ATG':>9}{'blocks':>8}")
    drs = 0
    for b in BR:
        if b not in rq1:
            continue
        r = rq1[b]
        if r["detected_all"]:
            drs += 1
        xa = f"{r['mean_xcc_atg']*100:.0f}%" if r["mean_xcc_atg"] is not None else "-"
        print(f"{b:<12}{r['DR']:>8}{str(r['mean_tte_s']):>10}{str(r['median_tte_s']):>9}{xa:>9}{str(r['mean_basic_blocks']):>8}")
    all_tte = [rq1[b]["mean_tte_s"] for b in rq1 if rq1[b]["mean_tte_s"] is not None]
    print(f"\nOverall DR: {drs}/{len(rq1)} bridges detected on every run")
    if all_tte:
        print(f"Mean TTE across bridges: {statistics.mean(all_tte):.2f}s")

    print(f"\n=== FPR (instance-level strict: :ok exec AND |dest-source|>=1e15) ===")
    print(f"{'bridge':<12}{'instances':>10}{'TP':>7}{'FP':>7}{'FPR':>7}")
    for b in BR:
        if b not in fpr:
            continue
        f = fpr[b]
        print(f"{b:<12}{f['instances']:>10}{f['tp']:>7}{f['fp']:>7}{str(f['fpr_pct'])+'%':>7}")
    bug_lvl = sum(1 for b in fpr if fpr[b]["bug_level_detected"])
    print(f"\nInstance-level FPR (overall): {g_tot-g_tp}/{g_tot} = "
          f"{(g_tot-g_tp)/g_tot*100:.1f}%" if g_tot else "n/a")
    print(f"Bug-level: {bug_lvl}/{len(fpr)} bridges have >=1 detection (bug-level FPR ~0 if all real)")

    out = {"sweep_dir": sweep, "rq1": rq1, "fpr": fpr,
           "overall": {"DR": f"{drs}/{len(rq1)}",
                       "mean_tte_s": round(statistics.mean(all_tte), 2) if all_tte else None,
                       "instance_fpr_pct": round((g_tot-g_tp)/g_tot*100, 1) if g_tot else None,
                       "total_instances": g_tot}}
    op = os.path.join(sweep, "aggregate_summary.json")
    json.dump(out, open(op, "w", encoding="utf-8"), indent=2)
    print(f"\nsaved {op}")


if __name__ == "__main__":
    main()
