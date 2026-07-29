# Hình 3 — Nhãn chuẩn từng box (để sửa trong tool vẽ)

> Hình 3 = sơ đồ 2 panel: **(a) Prep-phase** (LLM modeling + scenario gen) và **(b) Fuzzing-phase**.
> Chỉ **1 lỗi nặng** (box Model Checker) + **3 notation nhỏ**. Hình 4 KHÔNG cần sửa.
> Dưới đây: mỗi box ghi **nhãn hiện tại (sai)** → **nhãn chuẩn (sửa thành)**.

---

## 🔴 LỖI NẶNG — Panel (a): box "Model Checker & Symbolic Execution"

**Vì sao sai:** Hệ thống KHÔNG có model checking (`M ⊨ Φ`) hay symbolic execution (`SE ⊢ Φ`).
Formal verification là **Future Work** (§5.3), CHƯA làm. Validation thật (Algorithm 2, §3.2.3)
là **3 tầng**: spec-match → trace-pruning → pairwise-consistency.

| | Nội dung |
|---|---|
| ❌ Hiện tại | **Model Checker & Symbolic Execution** &nbsp;·&nbsp; `M ⊨ Φ_c` &nbsp; `SE(C) ⊢ Φ_c` |
| ✅ Sửa thành | **Tiêu đề box:** `3-Stage Invariant Validation` <br>**Dòng phụ:** `Spec-Match · Trace-Pruning · Consistency` <br>**Công thức:** `Φ = { φ_i | spec(φ_i) ∧ trace_ok(φ_i) ∧ consistent(φ_i) }` |

> **Diễn giải 3 tầng** (nếu cần chú thích thêm cho box):
> 1. **Spec-Match** — giữ φ khớp đặc tả giao thức/whitepaper.
> 2. **Trace-Pruning** — loại φ bị vi phạm bởi normal transaction traces (ngưỡng < 5%).
> 3. **Consistency** — kiểm tính nhất quán từng-cặp (pairwise) giữa các φ.

---

## 🟡 3 NOTATION NHỎ (nên sửa cho chuẩn)

### 1. Box "RAG Scenario Generator" (panel a)
Retrieval thực tế là **top-k** (Algorithm 4: `idx.search(query, k=3)`), KHÔNG phải ngưỡng θ.

| | Nội dung |
|---|---|
| ❌ Hiện tại | `cos_sim(q, k_i) ≥ θ` |
| ✅ Sửa thành | `top-k( cos_sim(q, K) ),  k=3` &nbsp; *(hoặc)* `retrieve top-k exploits` |

### 2. Box "LLM Semantic Extractor" (panel a)
ATG trong paper là **4-tuple** `G=(N,A,Λ,Φ)`; hình bỏ Λ. Vì Φ (invariant) tách ra box riêng,
nên đầu ra của extractor là `G=(N,A,Λ)`.

| | Nội dung |
|---|---|
| ❌ Hiện tại | `f_LLM: Code → G(N,A)` |
| ✅ Sửa thành | `f_LLM: Code → G=(N,A,Λ)` |

### 3. Box "Vulnerability Reports" (panel b)
`S ≠ Φ` sai ký hiệu — trạng thái không "≠" tập bất biến. Đúng là **state VI PHẠM Φ**.

| | Nội dung |
|---|---|
| ❌ Hiện tại | `S ≠ Φ` |
| ✅ Sửa thành | `S ⊭ Φ` &nbsp; *(hoặc)* `∃ φ_i : ¬φ_i(S)` |

---

## ✅ Tóm tắt — chỉ cần sửa 4 chỗ trên Hình 3

| # | Box | Sửa |
|---|---|---|
| 1 🔴 | Model Checker & SE | → **3-Stage Invariant Validation** (Spec-Match · Trace-Pruning · Consistency) |
| 2 🟡 | RAG Scenario Generator | `cos_sim ≥ θ` → `top-k(cos_sim(q,K)), k=3` |
| 3 🟡 | LLM Semantic Extractor | `G(N,A)` → `G=(N,A,Λ)` |
| 4 🟡 | Vulnerability Reports | `S ≠ Φ` → `S ⊭ Φ` |

**Không đụng:** các box đúng rồi — Smart Contracts&ABI, Candidate Invariants (`Φ_c={φ_1…φ_k}`),
48-Exploit KB (`K={k_i}_{i=1}^{48}`), Attack Scenarios (`S_i={a_1…a_m}∪W_i`), Source/Dest EVM,
Mock Relay, Global Snapshot Manager (`H_snap={s_j}`), Invariant Checker (`Check(S,Φ)→{0,1}`).

## Hình 4 (fuzzing chi tiết) — không lỗi nặng
Chỉ nên dọn (tùy chọn): ký hiệu `S` bị dùng cho 3 thứ — scenario `S_i`, snapshot `S_0/S_{k+1}`,
state `S_S/S_D`. Gợi ý đổi snapshot sang `s_k` (thống nhất với `H_snap={s_j}` ở Hình 3).
