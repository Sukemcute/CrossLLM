# BridgeSentry Artifact Manifest

Last updated: 2026-07-29

This manifest records the current artifact state for the anonymous manuscript. It is intentionally conservative: it distinguishes materials already present in this repository from materials that must still be deposited or generated before submission.

## Repository State

- Repository: CrossLLM / BridgeSentry prototype
- Base commit before this P0 revision branch: `42bab68`
- Active revision branch: `trang/paper-revision-followup`
- Primary paper source: `latex/paper.tex`
- Submission package source: `latex/GiaQuoc_ThuyTrang_BridgeSentry/paper_anonymized.tex`

## Available Materials

- Source code:
  - `src/common/`
  - `src/module1_semantic/`
  - `src/module2_rag/`
  - `src/module3_fuzzing/`
- Benchmark directories:
  - `benchmarks/polynetwork/`
  - `benchmarks/wormhole/`
  - `benchmarks/ronin/`
  - `benchmarks/nomad/`
  - `benchmarks/harmony/`
  - `benchmarks/multichain/`
  - `benchmarks/socket/`
  - `benchmarks/orbit/`
  - `benchmarks/gempad/`
  - `benchmarks/fegtoken/`
  - `benchmarks/pgala/`
  - `benchmarks/qubit/`
- Raw or aggregated results:
  - `results/gemini_final_aggregate.json`
  - `results/gemini_rq2_rq3.json`
  - `results/fpr_instance_level.json`
  - `results/xcc_s_gemini.json`
  - `results/scenario_quality_gemini.json`
  - `results/scenario_quality_oss.json`
- Experiment utilities:
  - `tools/aggregate_sweep.py`
  - `tools/compute_fpr.py`
  - `tools/compute_xcc_s.py`
  - `tools/score_atg_quality.py`
  - `tools/score_scenario_quality.py`
  - `tools/run_gemini_pipeline.sh`
- RAG holdout controls:
  - `src/module2_rag/knowledge_base.py`: `ExploitKnowledgeBase.filter()`
  - `src/module2_rag/scenario_gen.py`: generator-level holdout configuration and retrieval metadata.
  - `src/orchestrator.py`: `--rag-exclude-exploit-id`, `--rag-exclude-bridge`, `--rag-exclude-vulnerability-class`, and `--rag-max-incident-date`.
  - `hypotheses.json`: optional `rag_metadata` plus per-scenario `retrieved_exploits`.

## Model And Provider Labels

- Main proprietary backend reported in the paper: `gemini-2.5-pro` through OpenRouter.
- Open-weight backend used for comparison: `gpt-oss-120b` through NVIDIA NIM.
- Embedding model: `all-MiniLM-L6-v2`.
- The current artifact contains aggregate result files, but per-call token usage is not instrumented.

## Knowledge Base Snapshot

- Reported knowledge base size: 48 records.
- Reported composition: 31 curated incident records, 12 XScope records, 5 SmartAxe records.
- Current paper claim: full-KB known-incident reconstruction.
- RAG retrieval can now be run with incident, bridge/family, vulnerability-class, or temporal exclusions.
- Module 1--2 smoke validation on 2026-07-29: 12 leave-one-incident-out runs completed with `--skip-fuzzer`, each indexing 47/48 records and recording no leaked excluded primary exploit ID in `retrieved_exploits`.
- Current paper does not claim holdout-clean fuzzing performance.

## Benchmark Replay Labels

| Benchmark | Runtime | Current label | Full replay? | Surrogate? | Notes |
|---|---|---|---|---|---|
| PolyNetwork | EVM | evm_reconstruction | yes | no | Source-chain incident reconstruction. |
| Wormhole | Solana to EVM | non_evm_surrogate | no | yes | Solana-side trust-boundary failure represented by an EVM surrogate; not a full Solana replay. |
| Ronin | EVM | evm_reconstruction | yes | no | Off-chain key-compromise reconstruction. |
| Nomad | EVM | evm_reconstruction | yes | no | Destination-chain verification failure reconstruction. |
| Harmony | EVM | evm_reconstruction | yes | no | Off-chain key-compromise reconstruction. |
| Multichain | EVM | evm_reconstruction | yes | no | Off-chain key-compromise reconstruction. |
| Socket | EVM | evm_reconstruction | yes | no | Source-chain incident reconstruction. |
| Orbit | EVM | evm_reconstruction | yes | no | Off-chain key-compromise reconstruction. |
| GemPad | EVM | scenario_layer_only | no | no | Expected predicate triggers with 0 target basic blocks; excluded from strict executable evidence. |
| FEGtoken | EVM | evm_reconstruction | yes | no | Off-chain/key-authorization reconstruction. |
| pGALA | EVM | evm_reconstruction | yes | no | Source-chain incident reconstruction. |
| Qubit | EVM | evm_reconstruction | yes | no | Destination-chain incident reconstruction. |

## Required Before Submission

- Freeze and record final code commit hash after paper revisions.
- Deposit an anonymized artifact archive or repository snapshot.
- Include prompt templates used for Module 1 and Module 2.
- Include raw per-run result directories for the reported tables.
- Include benchmark metadata for fork blocks, chain IDs, contract addresses, and reference incident transaction hashes where available.
- Include random seeds or deterministic run identifiers for all reported sweeps.
- Record exact model/provider/date for regenerated results.
- If holdout results are added to the paper, run full Module 3 fuzzing campaigns under the recorded holdout split and store raw outputs separately from the full-KB reconstruction runs.

## Not Claimed In Current Artifact

- No patched-version blocked traces are included.
- No benign-contract negative set is included.
- No incident/family/temporal holdout-clean fuzzing result is included.
- No persistent DOI or archival identifier is claimed yet.
- No full Solana/SVM replay for Wormhole is claimed.
