# Patched and negative-control evaluation

`contracts_patched/` is generated from each reconstruction fixture by
`scripts/build_patch_negative_suite.py`.  The generator records a patch ledger
for all 12 historical benchmarks and deliberately marks a case as
`requires_model_extension` when its documented root cause is off-chain or the
fixture lacks a faithful patched normal-flow implementation.  Such a case is
not a patched control and cannot satisfy the valid-exploit oracle.

Run the builder before a control campaign:

```bash
python -m scripts.build_patch_negative_suite --repo .
```

Validate the paired commands without RPC access:

```bash
python scripts/run_patched_controls.py \
  --dry-run --campaign-id nomad-preflight --benchmarks nomad
```

Run vulnerable and patched bundles with the same seed and configuration:

```bash
export SOURCE_RPC_URL="..."
export DEST_RPC_URL="..."
python scripts/run_patched_controls.py \
  --campaign-id nomad-paired-001 \
  --benchmarks nomad \
  --budget 60 --runs 1 --seed 42
```

The campaign manifest redacts RPC values and hashes the ATG, scenarios,
metadata, patch ledger, and result artifacts. A paired campaign is not yet a
same-trace replay: it remains non-reportable until the vulnerable trigger is
replayed against the patched contract and a valid patched normal flow is
retained as evidence.

For every fuzzer result, copy `validity_evidence.template.json`, cite the raw
trace and patched replay evidence, then classify it:

```bash
python scripts/validate_detection.py \
  --result results/<run>/fuzzer.json \
  --evidence results/<run>/evidence.json \
  --output results/<run>/validity_verdict.json \
  --regime patched-control
```

The generated negative-control files are test specifications, not measured
negative results.  A metric is reportable only after their command, raw log,
and verdict are retained.
