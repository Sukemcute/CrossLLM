# Staging — Section "LLM Backend Comparison" (oss vs Gemini 2.5 Pro)

> Ready-to-paste **LaTeX (EN)** + **Vietnamese mirror** for the new backend-comparison
> subsection. The scenario-quality / blind-judge results are **measured (real)**. The
> detection/coverage impact on Gemini data is marked `% TODO(re-sweep)` — fill after the
> Module-3 re-sweep on Gemini canonical data (run `tools/aggregate_sweep.py <gemini_sweep_dir>`).
>
> Suggested placement: a new subsection in §6 (Discussion) or end of §5 (Evaluation),
> e.g. `\subsection{LLM Backend: Open-Weight vs Proprietary}`.

---

## A. English — LaTeX block (paste into paper.tex)

```latex
\subsection{LLM Backend: Open-Weight vs Proprietary}
\label{sec:backend}

Modules~1--2 are LLM-driven, so the choice of language model directly shapes the
extracted ATG and the generated attack scenarios. We compare two backends under an
\emph{identical} pipeline: \texttt{gpt-oss-120b} (open-weight, served free via NVIDIA
NIM) and \texttt{gemini-2.5-pro} (proprietary, via OpenRouter). For each of the 12
benchmarks we regenerate the ATG, invariants, and scenarios with each backend, holding
every other component fixed.

\paragraph{Count metrics are misleading.}
On surface statistics the open-weight backend appears \emph{richer}: it emits more
scenarios per bridge (mean 19.2 vs 16.2), a higher multi-step fraction (0.89 vs 0.68),
and more distinct vulnerability-class labels (18.2 vs 9.5). These quantity metrics,
however, reward verbosity rather than exploit quality.

\paragraph{Blind expert judging reveals the real gap.}
To assess quality rather than quantity, we run a \emph{blind} LLM-as-judge protocol: for
each bridge the two scenario sets are presented to independent judges as ``System~A''
and ``System~B'' with the backend identity hidden, and scored 1--10 on realism,
root-cause alignment, warranted multi-step depth, and breadth of genuinely distinct
attack angles. The judges are instructed to penalize padding, boilerplate, keyword
stuffing, and invented (non-existent) functions. Table~\ref{tab:backend} reports the
overall scores on three representative bridges (Nomad averaged over two independent
judges).

\begin{table}[t]
\centering
\caption{Blind scenario-quality judging (1--10, higher is better). The proprietary
backend wins on all three bridges despite lower count metrics.}
\label{tab:backend}
\begin{tabular}{@{}lccc@{}}
\toprule
Bridge & \texttt{gpt-oss-120b} & \texttt{gemini-2.5-pro} & Winner \\
\midrule
Nomad      & 3.5 & \textbf{8.0} & Gemini \\
FEGtoken   & 4   & \textbf{7}   & Gemini \\
Multichain & 5   & \textbf{7}   & Gemini \\
\bottomrule
\end{tabular}
\end{table}

The judges' rationales are consistent across bridges: the proprietary backend grounds
each exploit in the contract's actual functions and reconstructs the documented root
cause (e.g.\ for Nomad, the zero-root \texttt{initialize}/\texttt{process} bypass; for
Multichain, the MPC aggregate-key compromise via \texttt{anySwapOut}), whereas the
open-weight backend pads its larger scenario count with invented functions
(e.g.\ \texttt{setConsumedMessage}), ``assume-already-compromised'' premises, and
near-duplicate boilerplate. This explains why the count metrics invert the true ordering:
the open-weight model produces \emph{more} scenarios precisely by generating lower-fidelity
ones. We therefore adopt \texttt{gemini-2.5-pro} as the default backend.

% TODO(re-sweep): report the downstream effect of the backend on Module 3. Run the
% real-bytecode sweep on the Gemini-regenerated benchmarks and fill DR / TTE / XCC_ATG /
% instance-level FPR via tools/aggregate_sweep.py. Expectation given detection saturation
% (Section RQ1/RQ2): DR stays 12/12 on both backends; the backend difference shows up in
% scenario fidelity (judged above) and in coverage, not in the binary detection outcome.

\paragraph{Cost and latency.}
The quality gain is not free: \texttt{gemini-2.5-pro} is a reasoning model and runs at
roughly one LLM call per minute ($\approx$20 minutes per bridge for Modules~1--2),
about $2.7\times$ slower than the open-weight backend, and bills reasoning tokens as
output. The open-weight backend remains the pragmatic choice for rapid iteration; the
proprietary backend is preferable when scenario fidelity is the priority.

\paragraph{Threats to validity.}
The blind judging covers three bridges and uses LLM judges rather than human experts; a
full human study across all 12 bridges is left as future work. The judge prompt and the
per-bridge rationales are released with the artifact for inspection.
```

---

## B. Vietnamese — bản mirror (cho PAPER_TIENG_VIET.md / báo cáo NT114)

### 6.x. Lựa chọn LLM Backend: Mã nguồn mở vs Sở hữu

Module 1–2 dựa trên LLM nên lựa chọn mô hình ngôn ngữ ảnh hưởng trực tiếp tới ATG trích
xuất và kịch bản tấn công sinh ra. Chúng tôi so sánh hai backend trên **cùng một pipeline**:
`gpt-oss-120b` (mã nguồn mở, miễn phí qua NVIDIA NIM) và `gemini-2.5-pro` (sở hữu, qua
OpenRouter). Với cả 12 benchmark, ta tái sinh ATG, bất biến và kịch bản bằng mỗi backend,
giữ nguyên mọi thành phần còn lại.

**Metric đếm gây hiểu lầm.** Trên thống kê bề mặt, backend mã nguồn mở trông *phong phú
hơn*: nhiều kịch bản/bridge hơn (trung bình 19,2 vs 16,2), tỉ lệ đa-bước cao hơn
(0,89 vs 0,68), nhiều nhãn vuln-class hơn (18,2 vs 9,5). Nhưng các metric số lượng này
**thưởng cho sự dài dòng**, không phản ánh chất lượng exploit.

**Đánh giá mù bằng chuyên gia LLM mới lộ ra khác biệt thật.** Để đo chất lượng thay vì số
lượng, chúng tôi dùng giao thức **LLM-as-judge mù**: mỗi bridge, hai bộ kịch bản được đưa
cho các judge độc lập dưới tên "System A" / "System B" (giấu danh tính backend), chấm 1–10
theo: tính thực tế, độ khớp root cause, độ sâu đa-bước hợp lý, và độ rộng các góc tấn công
thực sự khác biệt. Judge được yêu cầu trừ điểm phần độn, boilerplate, nhồi keyword, và
hàm bịa (không tồn tại). Bảng dưới trình bày điểm tổng trên ba bridge đại diện (Nomad lấy
trung bình hai judge độc lập).

| Bridge | `gpt-oss-120b` | `gemini-2.5-pro` | Thắng |
|---|---|---|---|
| Nomad | 3,5 | **8,0** | Gemini |
| FEGtoken | 4 | **7** | Gemini |
| Multichain | 5 | **7** | Gemini |

Lý do của các judge nhất quán giữa các bridge: backend sở hữu **bám sát hàm thật** của hợp
đồng và tái dựng đúng root cause đã ghi nhận (vd Nomad: bypass zero-root
`initialize`/`process`; Multichain: chiếm khóa tổng hợp MPC qua `anySwapOut`), trong khi
backend mã nguồn mở **độn** số kịch bản lớn hơn bằng hàm bịa (vd `setConsumedMessage`),
giả định "đã bị compromise sẵn", và boilerplate gần-trùng-lặp. Điều này giải thích vì sao
metric đếm **đảo ngược** thứ tự thật: mô hình mã nguồn mở sinh *nhiều* kịch bản hơn chính
vì sinh ra các kịch bản **chất lượng thấp hơn**. Do đó chúng tôi chọn `gemini-2.5-pro` làm
backend mặc định.

> *(TODO — sau re-sweep: báo cáo tác động của backend tới Module 3. Chạy sweep real-bytecode
> trên benchmark đã tái sinh bằng Gemini và điền DR / TTE / XCC_ATG / FPR instance-level qua
> `tools/aggregate_sweep.py`. Kỳ vọng do detection bão hòa: DR vẫn 12/12 ở cả hai backend;
> khác biệt nằm ở độ trung thực kịch bản (đã chấm ở trên) và coverage, không phải ở kết quả
> phát hiện nhị phân.)*

**Chi phí và độ trễ.** Lợi ích chất lượng không miễn phí: `gemini-2.5-pro` là mô hình
reasoning, chạy ~1 call/phút (~20 phút/bridge cho Module 1–2), chậm hơn ~2,7× backend mã
nguồn mở, và tính reasoning token như output. Backend mã nguồn mở vẫn là lựa chọn thực dụng
khi cần lặp nhanh; backend sở hữu phù hợp khi ưu tiên độ trung thực kịch bản.

**Mối đe dọa hợp lệ.** Đánh giá mù phủ ba bridge và dùng judge LLM thay vì chuyên gia người;
một nghiên cứu người đầy đủ trên cả 12 bridge để dành cho tương lai. Prompt judge và lý do
từng bridge được công bố kèm artifact để kiểm tra.

---

## C. Số liệu nguồn (để đối chiếu khi điền)

- **Scenario count metrics (mean 12 bridge):** oss 19.2 scen / 3.46 act / 18.2 vuln-class / 22.3 funcs / 267.8 vocab; Gemini 16.2 / 3.31 / 9.5 / 15.4 / 304.3 vocab. → counts favor oss, **vocab richness favors Gemini** (304 vs 268).
- **Blind judge:** nomad 8.0 vs 3.5 (2 judges), fegtoken 7 vs 4, multichain 7 vs 5 → Gemini 3/3. Source: `results/judge_summary.json`, `results/judge_*.json`.
- **Speed:** Gemini ~20 min/bridge (Module 1–2) vs oss ~8 min → 2.7×.
- **Detection/coverage on Gemini:** PENDING re-sweep → `tools/aggregate_sweep.py <dir>`.
