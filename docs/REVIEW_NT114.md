# Review báo cáo đồ án chuyên ngành — NT114.pdf (BridgeSentry)

> Review với tư cách **giảng viên hướng dẫn**, đọc kỹ và **khó tính**. Mục tiêu: chỉ ra
> cái gì đã ổn, cái gì sai/thiếu/mâu thuẫn, để sửa trước khi nộp.
> Phạm vi: bản PDF 49 trang (`docs/NT114.pdf`), đối chiếu với **dữ liệu thực nghiệm thật**
> (self-run đã đo lại session này) và bản `latex/paper.tex` đã được sửa.

---

## 0. Kết luận nhanh (TL;DR)

Báo cáo **viết tốt về cấu trúc, văn phong và mô hình hóa**, nhưng đang ở trạng thái
**nửa-sửa nguy hiểm**: phần RQ1 (narrative phát hiện) đã được cập nhật theo dữ liệu thật,
nhưng **TTE, bảng ablation, FPR, XCC, RQ3, số KB, và tên LLM vẫn là số liệu BỊA/CŨ**.
Hệ quả: **Chương 4 tự mâu thuẫn với chính nó**, và nhiều con số **không khớp với thực
nghiệm thật** → đây là **rủi ro liêm chính học thuật**, phải sửa trước khi nộp.

**Mức độ:** 🔴 Chưa nộp được. Cần 1 đợt đồng bộ số liệu + sửa 2-3 lỗi logic.

---

## 1. Điểm mạnh (ghi nhận)

1. **Cấu trúc chuẩn** đồ án: Giới thiệu → Mô hình hóa → Phương pháp → Thực nghiệm → Kết luận + Phụ lục prompt/KB. Mục lục rõ.
2. **Related work tốt**: phân loại đúng 4 nhóm (static / graph-post-hoc / single-chain fuzzer / LLM) và chỉ ra khoảng trống — định vị đóng góp thuyết phục.
3. **Mô hình hóa hình thức**: ATG `G=(N,A,Λ,Φ)`, 4 nhóm bất biến với công thức (2.1)–(2.4), threat model 3 lớp lỗ hổng — đúng chuẩn một bài có chiều sâu.
4. **Thuật toán đầy đủ** (Algorithm 1–9) cho cả 3 module — hiếm có ở đồ án, rất tốt.
5. **Bảng benchmark 4.1 trung thực**: ghi rõ fork block, tx hash, và **Fidelity Limits** (giới hạn tái dựng) — đây là điểm cộng lớn về tính trung thực khoa học.
6. **Narrative RQ1 §4.3.2 đã đúng hướng**: thừa nhận detection bão hòa 12/12, dùng predicate-match làm tiêu chí phân biệt, không khoa trương "vượt trội thuật toán". Đây là cách viết trung thực, giữ nguyên.

---

## 2. 🔴 VẤN ĐỀ NGHIÊM TRỌNG — Số liệu bịa / không khớp thực nghiệm (PHẢI SỬA)

Đây là phần quan trọng nhất. Bảng dưới liệt kê **mọi con số sai** trong báo cáo so với
**dữ liệu thật đã đo** (nguồn: self-run JSON + `paper.tex` đã sửa). Số bịa trong luận
văn = **misconduct**; thầy phản biện chỉ cần chạy lại repo là lộ.

| # | Vị trí trong báo cáo | Con số ĐANG GHI (sai) | Con số THẬT (phải sửa) |
|---|---|---|---|
| 1 | Tóm tắt, §4.3.3, Bảng 4.3 | **TTE = 47 giây (±14)** | **TTE trung bình 1.66 s, trung vị ~1.2 s** (real-bytecode) |
| 2 | Tóm tắt, §1.3.1, §1.5, §2.2, §3.3.1, Alg.3 `K={k1..k51}`, §4.2.1, Phụ lục B | **KB = 51 vụ** | **48 bản ghi** (31 tuyển chọn + 12 XScope + 5 SmartAxe), 36 bridge. "51" là eval-set của BridgeShield, KHÔNG phải KB của ta |
| 3 | §1.3.2, §3.2.1, Alg.4, §3.5.1, §4.2.4 | **LLM = GPT-4o** (temp 0.2, top-p 0.95, $0.15/lần) | **gpt-oss-120b qua NVIDIA NIM (free)**; nay CHÍNH THỨC **Gemini 2.5 Pro** (primary). Chi phí $0.15 và cấu hình GPT-4o là bịa |
| 4 | **Bảng 4.3 (ablation)** toàn bộ | DR 7/12, 8/12, 6/12; FPR 4.2/18.7/6.1/31.5%; TTE 47/112/203/89 | **Detection BÃO HÒA 12/12 cho MỌI biến thể.** −SE/−RAG **sụp COVERAGE** (XCC 96%→≤3%, blocks ~615→0), KHÔNG sụp DR. −Sync **null trên detection** (cùng tập invariant, chỉ đổi số lần). FPR ablation là bịa |
| 5 | Bảng 4.3, §4.4.1 | **FPR 4.2%** (full) | **Bug-level FPR ≈ 0% (12/12 thật); instance-level strict FPR = 66.3%** (22.906 instance). 4.2% là bịa |
| 6 | §4.6 | **XCC_ATG=78.4%, XCC_S=72.1%, Pearson r=0.94**; ItyFuzz 38.4%, SmartShot 44.7%, VulSEye 41.3% | **XCC_ATG=96%, XCC_S=58.4%** (11 bridge, Slither). **KHÔNG có Pearson r=0.94**. Baseline XCC chưa đo → không được bịa |
| 7 | §4.5.1, §4.5.3 (RQ3) | "DR tăng theo k đến k=5"; "β: DR đỉnh 91.7% tại [0.3,0.5], 75% tại 0.1, 83.3% tại 0.7" | **k PHẲNG, β PHẲNG (không tác động); chỉ T (time budget) tác động** — 12/12 đạt ở T≈5 s (bão hòa). Các đỉnh 91.7/75/83.3% là bịa |
| 8 | Bảng 4.2, §4.2.2 | ItyFuzz **2/12 (smoke)**, GPTScan **0/2 (smoke)** | **ItyFuzz 0/12, GPTScan 0/12 trên FULL sweep** (20 run × 12 bridge, đã verify raw log). "smoke/2-12/0-2" là dữ liệu cũ |
| 9 | §3.5.4 | "Snapshot compression giảm **80% memory**"; "Parallel execution" | Chưa đo/chưa chắc đã hiện thực → **không được nêu như fact**. Bỏ hoặc đo thật |
| 10 | §3.5.1 | revm==3.5.0, Rust 1.75, solc 0.8.24, openai/langchain | Phải khớp **đúng version thật** trong repo (lab dùng solc 0.8.20; engine Rust thật). Verify lại trước khi ghi |

> **Hệ quả mâu thuẫn nội bộ (chí mạng):**
> - §4.3.2 nói *"detection bão hòa 12/12, mọi biến thể đều detect"* → **NHƯNG** §4.4 bảng 4.3 nói *"bỏ module thì DR rớt còn 50–66%"*. **Hai khẳng định phủ định nhau trong cùng Chương 4.**
> - Tóm tắt nói *"ablation xác nhận mỗi module đóng góp đáng kể, đồng bộ đa chuỗi đóng góp lớn nhất"* → sai với phát hiện thật (−Sync là **null trên detection**; cái discriminate là **coverage**, không phải DR).
>
> → Phải **viết lại RQ2/RQ3/§4.6 theo khung trung thực** đã dùng trong `paper.tex`:
> *DR bão hòa nên không phân biệt; coverage (RQ2) và time-budget T (RQ3) mới là tín hiệu
> phân biệt; −SE/−RAG tạo "hollow detection" (detect nhưng coverage≈0); −Sync là null
> trên detection.*

---

## 3. 🟠 Lỗi LOGIC / TOÁN HỌC (cần sửa hoặc làm rõ)

### 3.1. Bất biến Bảo toàn tài sản — **ba công thức mâu thuẫn nhau** (§2.1.3.1 + §3.2.4)
Trong vòng 2 trang, cùng một bất biến được viết **3 kiểu khác nhau**:
- **Công thức (2.1):** `Σ_lock val(a) − f = Σ_mint val(a)` → tức `totalLocked = totalMinted + f` (**đẳng thức**)
- **Văn ngay dưới:** "checker dùng `totalLocked ≥ totalMinted + f`" (**bất đẳng thức ≥**)
- **Code checker §3.2.4:** `return deltaLocked == deltaMinted + fee` (**đẳng thức ==**)

→ Ba phát biểu không nhất quán (`=` vs `≥` vs `==`). Phải **chốt một dạng** và giải thích
nhất quán. Nếu dùng `==` theo delta thì bỏ câu "≥"; nếu cho phép `≥` (vì burn/unlock ngược)
thì code phải là `>=`, không phải `==`. **Reviewer chắc chắn soi chỗ này.**

### 3.2. Bất biến Authorization — `≺` (strict) vs `>=` (non-strict) (§2.1.3.2 + §3.2.4)
- Công thức (2.2) yêu cầu **thứ tự nhân quả nghiêm ngặt** `a_l ≺ a_r ≺ a_m`.
- Code checker dùng `relayBlock >= depositBlock && mintBlock >= relayBlock` (**≥, không strict**).

→ Với `≥`, ba thao tác trong **cùng một block** sẽ pass checker, nhưng `≺` strict thì không.
Cần thống nhất: hoặc nới công thức thành `⪯`, hoặc giải thích vì sao same-block được chấp nhận
(ví dụ: thứ tự trong block đủ đảm bảo nhân quả). Hiện tại là **lỗ hổng logic nhỏ** chưa giải thích.

### 3.3. **Invariant distance metric (Algorithm 8) — có vẻ NGƯỢC DẤU** ⚠️
`d ← 1 − min(distances)`, với `d_i = |locked − fee − minted|` (chuẩn hóa về [0,1]).
- `d_i = 0` ⇔ bất biến **được thỏa** (cân bằng đúng).
- `d_i > 0` ⇔ bất biến **bị vi phạm**.

→ Vậy `d = 1 − min(d_i)`: khi trạng thái **thỏa** bất biến (d_i=0) thì **d=1 (reward cao nhất)**;
khi **vi phạm** (d_i lớn) thì **d nhỏ**. Tức metric đang **thưởng cho trạng thái KHÔNG vi phạm**
— **ngược** với mục tiêu fuzzer là tiến tới vi phạm (ghi chú dòng 19 nói "tiến gần nhất đến
việc phá vỡ bất biến"). 

Hoặc (a) định nghĩa `d_i` là *"khoảng cách còn lại tới biên vi phạm"* (cần nói rõ, và khi đó
`d_i=0` phải nghĩa là *đang ở biên*, không phải *đang thỏa*), hoặc (b) công thức reward sai dấu.
**Phải làm rõ ngữ nghĩa `d_i` và kiểm lại dấu** — đây là lỗi logic dễ bị hỏi nhất khi bảo vệ.

### 3.4. Reward/seed-selection chưa định nghĩa đủ (Algorithm 9)
- Dòng 6: `SelectSeed(Corpus) with probability ∝ R(s)` — **R(s) định nghĩa ở đâu?** Không thấy.
- Dòng 25: `R_new ← ComputeReward(σ)` — `ComputeReward` khác gì Algorithm 8 (`d`)? Quan hệ R ↔ d không nêu.
- `R_threshold` (dòng 26) chọn thế nào? Liên hệ với β (waypoint weight) ở RQ3 ra sao? §3.4 không nối được công thức reward `α·cov + β·waypoint + γ·…` với Algorithm 8/9. **Mạch logic reward bị đứt giữa mô tả và thuật toán.**

---

## 4. 🟡 THIẾU SÓT / CẦN BỔ SUNG

1. **Thiếu hình minh họa ATG thật**: báo cáo nói nhiều về ATG nhưng không có **một ví dụ ATG cụ thể** (đồ thị node/edge/invariant của 1 bridge, ví dụ Nomad). Nên thêm 1 hình ATG thật → tăng tính thuyết phục rất nhiều.
2. **§3.3.4 "Ví dụ kịch bản sinh ra" để trống** (chỉ "xem phụ lục"). Chương phương pháp nên có **ít nhất 1 ví dụ scenario inline** kèm giải thích từng bước, thay vì đẩy hết xuống phụ lục.
3. **Không có biểu đồ coverage/DR theo thời gian** (RQ3 time-budget). Một đồ thị "DR vs T" và "coverage over time" sẽ minh chứng luận điểm đa-bước mạnh hơn nhiều so với mô tả chữ.
4. **Thiếu phân tích FPR đúng cách**: hiện FPR là số bịa. Nên trình bày **FPR 2 mức** (bug-level ≈0% / instance-level strict 66.3%) như đã làm trong paper — đây là một **limitation trung thực, có giá trị**.
5. **Thiếu mô tả "predicate-match" được xác định thế nào** (ai/cái gì quyết định một vi phạm "khớp root cause"?). Cần nêu tiêu chí khách quan, nếu không reviewer sẽ hỏi tính chủ quan.
6. **Reproducibility chưa khớp**: §3.5.1 ghi version (revm 3.5.0, Rust 1.75…) cần đối chiếu **đúng repo**. Sai version trong mục reproducibility là tự mâu thuẫn với link GitHub.
7. **Số RQ (3) so với tầm nhìn ban đầu (5 RQ)**: nếu thầy kỳ vọng RQ4 (zero-day) / RQ5 (cost) thì nên nói rõ lý do thu hẹp, hoặc bổ sung.
8. **Mô-đun TEE/IvyCross** (nếu nằm trong đề cương gốc) không thấy trong báo cáo — nếu đã descope thì nên ghi rõ ở Hạn chế/Future work.

---

## 5. 🟢 TRÌNH BÀY / TIỂU TIẾT

1. **Lỗi spacing/dính chữ** do xuất PDF: "thầyThS.", "chịLê Thị Thùy Trang", "trình bàyBridgeSentry", "ngữ nghĩaAtomic", "D¨ubler". Rà soát lại khoảng trắng quanh tên/thuật ngữ in đậm.
2. **Thiếu caption/diễn giải cho Hình 2.2** (chỉ có tiêu đề). Mọi hình cần 1–2 câu mô tả.
3. **Bảng 4.2** ký hiệu (smoke), †, ◦, ×, ✓/✓ hơi rối — nên có chú thích bảng đầy đủ và **bỏ "smoke"** (đã có full sweep).
4. **Thuật ngữ KB**: nên thống nhất "48 bản ghi" ở mọi nơi (kể cả Algorithm 3, Phụ lục B title + B.1).
5. Tài liệu tham khảo: format ổn, nguồn uy tín (WWW'25, FSE'24, ICSE'24, ISSTA'23). Giữ.

---

## 6. ĐÁNH GIÁ LUỒNG HỆ THỐNG (đúng/sai về mặt thiết kế)

**Luồng 3 module là ĐÚNG và khớp hiện thực:**
`*.sol → [M1: Extract→ATG→Invariant] → atg.json → [M2: KB→FAISS→Scenario] → hypotheses.json
→ [M3: dual-EVM fork + mock relay + sync snapshot + oracle] → violations/report`.

- Mô hình thực thi cầu nối (§2.1.1, Hình 2.1) đúng: deposit→lock→emit→relay→verify→mint.
- Dual-EVM + mock relay + **synchronized snapshot** (Alg.5,6) phản ánh đúng cơ chế cốt lõi.
- ATG-aware mutation (Alg.7: reorder/substitute/insert/relay_mode/time_shift) hợp lý, có ý nghĩa.
- **Điểm cần làm rõ:** mạch **reward/distance/waypoint (Alg.8–9) bị đứt logic** (xem §3.3–3.4 ở trên) — đây là chỗ luồng "guidance" chưa chặt chẽ về mặt hình thức.

→ **Kết luận luồng:** kiến trúc đúng, nhưng **phần định lượng hướng dẫn (reward/distance) cần
chỉnh cho nhất quán toán học** và **số liệu thực nghiệm phải thay bằng dữ liệu thật**.

---

## 7. CHECKLIST SỬA — ưu tiên từ trên xuống

**🔴 Bắt buộc trước khi nộp (liêm chính số liệu):**
- [ ] Thay **TTE 47s → 1.66s** (Tóm tắt, §4.3.3, Bảng 4.3).
- [ ] Thay **KB 51 → 48** ở MỌI vị trí (kể cả Alg.3, Phụ lục B).
- [ ] Thay **GPT-4o → gpt-oss-120b/NVIDIA NIM** (hoặc Gemini nếu chốt), sửa cấu hình + chi phí.
- [ ] **Viết lại Bảng 4.3 + §4.4 ablation** theo khung thật: DR bão hòa 12/12; −SE/−RAG sụp **coverage** (XCC 96%→≤3%, blocks→0) = hollow detection; −Sync **null trên detection**. Bỏ FPR bịa.
- [ ] **Viết lại §4.6 XCC**: XCC_ATG=96%, XCC_S=58.4%; bỏ Pearson r=0.94 + baseline XCC bịa.
- [ ] **Viết lại §4.5 RQ3**: k phẳng, β phẳng, chỉ T tác động. Bỏ "đỉnh 91.7%".
- [ ] Sửa **Bảng 4.2**: ItyFuzz/GPTScan **0/12 full sweep**, bỏ "smoke".
- [ ] Thêm **FPR 2 mức** (≈0% bug / 66.3% instance) thay cho 4.2% bịa.
- [ ] Bỏ/đo lại claim "**80% memory**" và "parallel execution".

**🟠 Lỗi logic (sửa để chắc về toán):**
- [ ] Chốt 1 dạng **Asset Conservation** (`=` / `≥` / `==`) nhất quán giữa (2.1), văn, và code.
- [ ] Thống nhất **Authorization** `≺` vs `≥` (giải thích same-block).
- [ ] **Kiểm lại dấu Algorithm 8** (`d=1−min(d_i)` có vẻ ngược) + định nghĩa rõ `d_i`.
- [ ] Định nghĩa `R(s)`, `ComputeReward`, `R_threshold` và nối với công thức β (Alg.9).

**🟡 Bổ sung (tăng chất lượng):**
- [ ] Thêm **1 hình ATG thật** + **1 ví dụ scenario inline**.
- [ ] Thêm **đồ thị DR/coverage vs time budget**.
- [ ] Nêu **tiêu chí predicate-match** khách quan.
- [ ] Đối chiếu **version reproducibility** đúng repo.

**🟢 Trình bày:**
- [ ] Sửa dính chữ, thêm caption hình, chú thích bảng đầy đủ.

---

## 8. Kết luận của người hướng dẫn

Báo cáo có **nền tảng tốt** (cấu trúc, related work, mô hình hóa hình thức, thuật toán đầy đủ,
benchmark trung thực) — đủ chất cho một đồ án chuyên ngành **khá/giỏi** *nếu* sửa xong số liệu.
Nhưng ở trạng thái hiện tại, **không thể nộp**: Chương 4 chứa **số liệu bịa và tự mâu thuẫn**
(TTE 47s, KB 51, GPT-4o, ablation DR rớt, FPR 4.2%, XCC 78/72%, RQ3 đỉnh β) — đối lập với
**dữ liệu thực nghiệm thật** đã đo (TTE 1.66s, KB 48, oss/Gemini, DR bão hòa + coverage là
discriminator, FPR 2 mức, XCC 96/58.4%, RQ3 chỉ T tác động).

**Ưu tiên số 1:** đồng bộ toàn bộ Chương 4 với dữ liệu thật trong `latex/paper.tex` (đã sửa) —
em chỉ cần "port" các con số đã sửa sang báo cáo tiếng Việt. **Ưu tiên số 2:** sửa 3 lỗi logic
(asset conservation, authorization, invariant-distance). Sau hai việc này, báo cáo sẽ vững.

> *Lưu ý quan trọng: số bịa trong đồ án/luận văn là lỗi liêm chính học thuật. Toàn bộ số phải
> truy về được self-run JSON / log thật trong repo. Đừng để con số nào không tái lập được.*
