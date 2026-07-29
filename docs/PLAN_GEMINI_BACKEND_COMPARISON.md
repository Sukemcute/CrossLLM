# PLAN — LLM Backend Comparison (gpt-oss-120b vs Gemini 2.5 Pro) + Scenario-Quality Track

> **Mục tiêu (2 phần):**
> 1. **So sánh backend** gpt-oss-120b (NVIDIA NIM, hiện tại) ↔ Gemini 2.5 Pro (qua OpenRouter)
>    trên cùng pipeline — xem Gemini có sinh ATG/invariant/kịch bản tốt hơn không.
> 2. **Mục tiêu chính của chủ đề:** kịch bản tấn công **khó, bao phủ mọi ngữ cảnh, như hacker
>    chuyên nghiệp** — cần cả model mạnh (Gemini Pro) LẪN nâng prompt Module 2.
>
> **Nguyên tắc vàng:** KHÔNG đụng data oss canonical (`benchmarks/<b>/llm_outputs/`) — đã lock +
> commit + push. Mọi output Gemini vào namespace riêng `llm_outputs_gemini/`. Mọi số mới phải
> đo thật, khai báo backend rõ trong paper (không trộn lẫn oss/Gemini).

---

## 0. TRẠNG THÁI HIỆN TẠI (đã làm sẵn, ✅)

- [x] Tích hợp **OpenRouter provider** vào `src/common/llm_client.py` (`google/gemini-2.5-pro`, base_url `https://openrouter.ai/api/v1`). Verify resolve OK.
- [x] Runner `tools/run_gemini_pipeline.sh` — chạy Module 1+2 với OpenRouter, ghi vào `benchmarks/<b>/llm_outputs_gemini/`, đo wall-clock. Force OpenRouter-only (unset NVIDIA/OpenAI/Gemini trong run).
- [x] Bộ chấm `tools/score_atg_quality.py` (placeholder/dup/null/entity/invariant) + `tools/score_scenario_quality.py` (độ khó/bao phủ/kỹ thuật pro).
- [x] **Baseline oss đã đo:**
  - ATG: placeholder=0, dup=0, null=0, unknown_chain=0, real_contracts=46, invariants=230, cats=4.0 (sạch sau normalize).
  - Scenario: avg 3.46 action, max 5-6 (chạm trần prompt), 89% multi-step, 18 vuln-class/bridge; kỹ thuật pro: multi_contract 186 / relay_tamper 120 / sig_forge 110 / replay 84 / reentrancy 18 / flash_loan 7.
- [x] `.env.example` cập nhật biến OpenRouter.
- [x] **Insight chốt:** prompt Module 2 cap "2-6 actions max" → muốn kịch bản khó hơn phải sửa prompt, không chỉ đổi model.

---

## 1. PREREQUISITES (làm trước khi chạy bất cứ gì) — ⏳ CHỜ BẠN

- [ ] **P1. Lấy OpenRouter key** tại https://openrouter.ai/keys (key dạng `sk-or-...`).
- [ ] **P2. Nạp credit OpenRouter** (Gemini 2.5 Pro tốn phí — ước tính §6). Kiểm tra số dư đủ cho ~12 bridge × ~24 call.
- [ ] **P3. Thêm vào `.env`** (KHÔNG commit `.env` — đã gitignore):
      ```
      OPENROUTER_API_KEY=sk-or-...
      OPENROUTER_MODEL=google/gemini-2.5-pro
      ```
- [ ] **P4. Smoke-test kết nối** (1 call rẻ) để chắc key + endpoint + `response_format:json_object` hoạt động với Gemini qua OpenRouter:
      ```bash
      python -c "import os;[os.environ.pop(k,None) for k in ('NVIDIA_API_KEY','OPENAI_API_KEY','GEMINI_API_KEY')]; \
      from src.common.llm_client import get_llm_client,chat_completion_json as f; p=get_llm_client('openrouter'); \
      print(f(p,'return json','{\"ok\":true}',max_tokens=20))"
      ```
      → Nếu lỗi `response_format` không hỗ trợ: fallback bỏ json-mode cho Gemini (xem §7 Rủi ro R1).

---

## 2. PHASE A — PILOT (3 bridge, rẻ, ~10-15 phút) — quyết định có đi tiếp không

- [ ] **A1.** Chạy pilot: `bash tools/run_gemini_pipeline.sh nomad fegtoken multichain`
      (3 bridge đại diện: nomad=đơn giản, fegtoken=flash-loan phức tạp, multichain=off-chain).
- [ ] **A2.** Verify output sinh đúng: `benchmarks/{nomad,fegtoken,multichain}/llm_outputs_gemini/{atg,hypotheses}.json` tồn tại, parse được, không rỗng.
- [ ] **A3.** Chấm chất lượng Gemini pilot:
      ```bash
      python tools/score_atg_quality.py llm_outputs_gemini
      python tools/score_scenario_quality.py llm_outputs_gemini
      ```
- [ ] **A4.** So sánh side-by-side với baseline oss (3 bridge tương ứng): avg_actions, distinct_vuln_classes, pro-techniques, invariant diversity, wall-clock.
- [ ] **🚦 DECISION GATE 1:**
      - Nếu Gemini **rõ ràng tốt hơn** (kịch bản sâu hơn / bao phủ rộng hơn / nhiều kỹ thuật pro hơn) → đi tiếp Phase B/C.
      - Nếu **tương đương oss** (do prompt cap) → ưu tiên Phase B (nâng prompt) TRƯỚC khi chạy full, vì model không phải bottleneck.
      - Nếu **lỗi/tệ hơn** → dừng, debug, hoặc giữ oss.

---

## 3. PHASE B — NÂNG PROMPT cho kịch bản "hacker chuyên nghiệp" (đòn bẩy chính)

> Đây là phần cho ra kịch bản KHÓ + BAO PHỦ thật sự. Làm trên 1 nhánh prompt riêng, đo bằng scorer.

- [ ] **B1.** Backup prompt hiện tại: `src/module2_rag/scenario_gen.py::_build_prompt` + `prompts/system_adversary.txt`.
- [ ] **B2.** Sửa prompt Module 2 — nâng yêu cầu:
      - [ ] Bỏ/nới cap "2-6 actions max" → cho phép **8-15 bước** khi exploit yêu cầu.
      - [ ] Yêu cầu **kết hợp nhiều kỹ thuật** khi hợp lý (flash-loan + replay + relay-tamper + multi-contract).
      - [ ] Yêu cầu **nhiều biến thể/ngữ cảnh** cho mỗi invariant (happy-path bypass, edge-case, race/timing, economic/MEV).
      - [ ] Ép **chuỗi đa hợp đồng** (source→relay→dest + helper/attacker contract).
      - [ ] Giữ ràng buộc schema (chain/op/function_signature) để Module 3 vẫn parse được.
- [ ] **B3.** (tùy chọn) Tăng `--rag-k` (3→5-7) để RAG kéo nhiều exploit lịch sử hơn → kịch bản đa dạng hơn.
- [ ] **B4.** Chạy lại pilot 3 bridge với prompt mới (cả oss VÀ Gemini để tách biệt "prompt" vs "model").
- [ ] **B5.** Đo bằng `score_scenario_quality.py` → so 4 cấu hình: oss-old, oss-new, gemini-old, gemini-new.
      → Bảng 2×2 (model × prompt) tách bạch đóng góp của model và của prompt.
- [ ] **🚦 DECISION GATE 2:** chốt cấu hình tốt nhất (model + prompt) làm "enhanced scenario gen".

⚠️ **Lưu ý:** nâng prompt = thay đổi Module 2 → nếu dùng cho data chính thức thì invariant/scenario đổi → **phải re-sweep Module 3** + sync lại RQ1/2/3 (xem §5). Cân nhắc giữ đây như một **đóng góp/ablation riêng** thay vì thay toàn bộ.

---

## 4. PHASE C — FULL RUN (12 bridge) — chỉ làm sau khi Gate 1/2 OK

- [ ] **C1.** Chạy cấu hình đã chốt cho cả 12 bridge: `bash tools/run_gemini_pipeline.sh nomad qubit pgala polynetwork wormhole socket ronin harmony multichain orbit fegtoken gempad`
      (ETA tùy Gemini Pro latency; theo dõi `results/gemini_walltime.log`).
- [ ] **C2.** Chấm ATG + scenario quality cho cả 12, lưu JSON.
- [ ] **C3.** Bảng so sánh đầy đủ oss vs Gemini (12 bridge): ATG quality, scenario quality, wall-clock, cost.

---

## 5. PHASE D — RE-SWEEP Module 3 (chỉ nếu cần DR/TTE/XCC cho data Gemini) — ~4.4h/12 bridge

> Cần thiết NẾU muốn so detection/coverage. KHÔNG cần nếu chỉ so chất lượng kịch bản (Phase A-C đủ).

- [ ] **D1.** Upload `llm_outputs_gemini/` lên lab (namespace riêng, KHÔNG đè data oss).
- [ ] **D2.** Sweep Module 3 trên data Gemini → `results/realbytecode_gemini_<TS>/` (dùng `run_full_sweep_real.sh` trỏ vào atg/hypotheses Gemini; nhớ `export PATH=$HOME/.local/bin` cho solc 0.8.20).
- [ ] **D3.** Aggregate DR/TTE/XCC + so với oss (kỳ vọng: **DR cả 2 = 12/12** do bão hòa → xác nhận; khác biệt nếu có ở coverage/TTE).
- [ ] **D4.** XCC_S Gemini (`tools/compute_xcc_s.py` adapt cho namespace gemini).

---

## 6. CHI PHÍ (ước tính — kiểm tra trước khi full run)

- gpt-oss-120b (NIM): **$0** (free) nhưng chậm 8-9 phút/bridge.
- Gemini 2.5 Pro (OpenRouter): tính phí theo token. Mỗi bridge ~24 call, input ~62K + output ~20K token.
  - [ ] **Cost1.** Sau pilot 3 bridge, xem OpenRouter dashboard → chi phí thực/bridge → nhân 12.
  - [ ] **Cost2.** Nếu đắt: cân nhắc `google/gemini-2.5-flash` (rẻ hơn nhiều) cho phần lớn, Pro chỉ cho vài bridge khó.
  - Ước lượng thô: Gemini 2.5 Pro ~$1.25/1M in, ~$10/1M out → ~$0.05-0.10/bridge → **~$1 cho 12 bridge** (rẻ, nhưng xác nhận bằng pilot).

---

## 7. RỦI RO + MITIGATION

| # | Rủi ro | Mitigation |
|---|---|---|
| R1 | Gemini qua OpenRouter không hỗ trợ `response_format:json_object` | Smoke-test P4 trước; nếu fail, thêm nhánh bỏ json-mode + parse JSON từ markdown cho gemini/openrouter |
| R2 | Prompt mới (nhiều bước) làm Module 3 không parse được scenario | Giữ schema ràng buộc trong B2; test parse sau B4 |
| R3 | DR vẫn 12/12 cả 2 → "so detection" vô nghĩa | Đã biết trước (bão hòa) → tập trung scorer chất lượng, không phụ thuộc DR |
| R4 | Đè nhầm data oss canonical | Namespace `_gemini` tách biệt; KHÔNG chạy regen vào `llm_outputs/` |
| R5 | OpenRouter rate-limit / timeout | `with_retry` đã có; chạy tuần tự; theo dõi log |
| R6 | Trộn số oss/Gemini trong paper gây sai lệch | Mọi bảng ghi rõ backend; Gemini là so-sánh/ablation, oss là primary trừ khi chủ động đổi |

---

## 8. PAPER INTEGRATION (sau khi có số)

- [ ] **Pa1.** Quyết định: Gemini là **(i) ablation backend** (giữ oss primary) hay **(ii) đổi sang Gemini làm primary** (phải re-sweep + sync toàn bộ RQ1/2/3/FPR/XCC_S).
- [ ] **Pa2.** Viết kết quả vào §LLM-backend (hiện đang Future Work) — EN + VN, khai báo rõ "oss vs Gemini, same pipeline".
- [ ] **Pa3.** Nếu nâng prompt: ghi như một cải tiến scenario-gen + bảng 2×2 (model×prompt).
- [ ] **Pa4.** Cập nhật INDEX + memory.

---

## 9. THỨ TỰ THỰC HIỆN (TL;DR)

```
P1-P4 (key + smoke)  →  A1-A4 pilot 3 bridge  →  🚦Gate1
   ├─ Gemini tốt hơn → C (full 12) → [D nếu cần DR] → Pa (paper)
   └─ tương đương    → B (nâng prompt) → 🚦Gate2 → C → [D] → Pa
```

**Việc cần bạn NGAY:** P1-P3 (lấy key + nạp credit + thêm vào .env). Báo tôi → tôi chạy P4 smoke + A pilot.
