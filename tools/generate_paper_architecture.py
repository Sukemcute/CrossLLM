"""Generate paper-ready BridgeSentry architecture figures.

The diagrams are intentionally split by abstraction level: one end-to-end
overview and three module details.  Outputs are written as SVG, PDF, and PNG.
"""

from pathlib import Path

import matplotlib.pyplot as plt
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch


ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "latex" / "figures"
OUT.mkdir(parents=True, exist_ok=True)

COLORS = {
    "blue": "#1769D2", "blue_bg": "#EDF5FF",
    "purple": "#6F42C1", "purple_bg": "#F5F0FF",
    "green": "#2E7D32", "green_bg": "#EFF8F0",
    "red": "#C62828", "red_bg": "#FFF1F0",
    "ink": "#172033", "muted": "#526070", "gray": "#F5F7FA",
}


def setup(figsize=(13.6, 5.6)):
    fig, ax = plt.subplots(figsize=figsize)
    ax.set_xlim(0, 100); ax.set_ylim(0, 100); ax.axis("off")
    fig.patch.set_facecolor("white")
    return fig, ax


def box(ax, x, y, w, h, title, lines=(), color="ink", bg="white",
        lw=1.5, title_size=12, text_size=9.5, radius=1.8, align="left"):
    p = FancyBboxPatch((x, y), w, h, boxstyle=f"round,pad=0.7,rounding_size={radius}",
                       facecolor=bg, edgecolor=COLORS.get(color, color), linewidth=lw)
    ax.add_patch(p)
    tx = x + (w / 2 if align == "center" else 2.2)
    ha = "center" if align == "center" else "left"
    ax.text(tx, y + h - 4.2, title, ha=ha, va="top", fontsize=title_size,
            fontweight="bold", color=COLORS.get(color, color))
    if lines:
        ax.text(tx, y + h - 11, "\n".join(lines), ha=ha, va="top", fontsize=text_size,
                color=COLORS["ink"], linespacing=1.35)
    return p


def arrow(ax, x1, y1, x2, y2, color="ink", label=None, dashed=False, rad=0.0):
    c = COLORS.get(color, color)
    a = FancyArrowPatch((x1, y1), (x2, y2), arrowstyle="-|>", mutation_scale=14,
                        linewidth=1.8, color=c, linestyle="--" if dashed else "-",
                        connectionstyle=f"arc3,rad={rad}")
    ax.add_patch(a)
    if label:
        ax.text((x1+x2)/2, (y1+y2)/2 + 2.4, label, ha="center", va="center",
                fontsize=9, fontweight="bold", color=c,
                bbox=dict(facecolor="white", edgecolor="none", pad=1.2))


def save(fig, stem):
    for ext in ("svg", "pdf", "png"):
        fig.savefig(OUT / f"{stem}.{ext}", bbox_inches="tight", pad_inches=0.08,
                    dpi=300 if ext == "png" else None)
    plt.close(fig)


def overview():
    fig, ax = setup((14.2, 5.1))
    ax.text(50, 97, "BridgeSentry: End-to-End Architecture", ha="center", va="top",
            fontsize=18, fontweight="bold", color=COLORS["ink"])
    box(ax, 1, 22, 14, 57, "Bridge Artifacts", ["Solidity contracts", "Relay code", "Protocol specification", "Deployment metadata"],
        bg=COLORS["gray"], align="center", text_size=8.7)
    box(ax, 18, 22, 20, 57, "1  Semantic Extraction", ["Parse contracts + roles", "Construct Atomic Transfer Graph", "Synthesize + validate invariants", "", "Output: atg.json"],
        color="blue", bg=COLORS["blue_bg"], align="center")
    box(ax, 42, 22, 20, 57, "2  RAG Scenario Generation", ["Query by ATG + invariant", "Retrieve relevant exploits", "Generate adversarial actions", "Derive semantic waypoints", "", "Output: hypotheses.json"],
        color="purple", bg=COLORS["purple_bg"], align="center")
    box(ax, 66, 22, 21, 57, "3  Dual-Chain Fuzzing", ["Source EVM ↔ mock relay", "↔ destination EVM", "ATG-aware mutation", "Synchronized snapshots", "Invariant + coverage reward", "", "Output: results.json"],
        color="green", bg=COLORS["green_bg"], align="center", text_size=8.7)
    box(ax, 91, 22, 8, 57, "Evidence", ["Trigger trace", "Violated", "invariant", "State diff", "Coverage"],
        color="red", bg=COLORS["red_bg"], align="center", text_size=7.9)
    arrow(ax, 15, 50, 18, 50, "blue", "inputs")
    arrow(ax, 38, 50, 42, 50, "purple", "G, Φ")
    arrow(ax, 62, 50, 66, 50, "green", "Sᵢ, Wᵢ")
    arrow(ax, 87, 50, 91, 50, "red", "V")
    box(ax, 40, 2, 24, 14, "Exploit Knowledge Base", ["Incidents • embeddings • retrieval"],
        color="purple", bg="white", align="center", title_size=10.5, text_size=8.2)
    arrow(ax, 52, 16, 52, 22, "purple", "top-k exploits")
    save(fig, "fig1_system_overview")


def module1():
    fig, ax = setup((13.5, 6.2))
    ax.text(50, 97, "Module 1 — LLM-Based Semantic Extraction", ha="center", va="top",
            fontsize=18, fontweight="bold", color=COLORS["blue"])
    box(ax, 2, 15, 18, 70, "Inputs", ["Bridge contracts", "Optional relay code", "Optional protocol specification"], bg=COLORS["gray"], align="center")
    box(ax, 25, 62, 22, 23, "1. Semantic parsing", ["Slither IR (primary)", "Regex fallback", "Optional LLM enrichment"], color="blue", bg=COLORS["blue_bg"])
    box(ax, 25, 32, 22, 23, "2. Entity & flow extraction", ["Entities and chain roles", "Functions, guards, limits", "Asset/message flows"], color="blue", bg=COLORS["blue_bg"])
    box(ax, 53, 45, 20, 32, "3. ATG construction", ["Nodes: users, contracts, relay", "Edges: asset/message transfers", "Labels: lock, burn, relay,", "verify, mint, unlock", "Typed edge conditions"], color="blue", bg="white")
    box(ax, 78, 45, 20, 32, "4. Invariant synthesis", ["Asset conservation", "Authorization", "Uniqueness / replay safety", "Timeliness / refundability"], color="blue", bg="white")
    box(ax, 53, 10, 45, 23, "Validation and serialization", ["Normal-trace filter  →  pairwise consistency  →  JSON Schema validation", "Output: G = (N, A, Λ, Φ) in atg.json"], color="blue", bg=COLORS["blue_bg"], align="center")
    arrow(ax, 20, 50, 25, 73, "blue")
    arrow(ax, 36, 62, 36, 55, "blue")
    arrow(ax, 47, 44, 53, 60, "blue")
    arrow(ax, 73, 61, 78, 61, "blue", "G")
    arrow(ax, 88, 45, 80, 33, "blue", "Φ")
    arrow(ax, 63, 45, 65, 33, "blue", "G")
    save(fig, "fig2_module1_semantic")


def module2():
    fig, ax = setup((13.5, 6.2))
    ax.text(50, 97, "Module 2 — Retrieval-Augmented Attack Scenario Generation", ha="center", va="top",
            fontsize=18, fontweight="bold", color=COLORS["purple"])
    box(ax, 2, 50, 19, 33, "Inputs from Module 1", ["Atomic Transfer Graph G", "Invariant set Φ", "Functions + typed guards"], color="purple", bg=COLORS["purple_bg"], align="center")
    box(ax, 2, 13, 19, 25, "Exploit Knowledge Base", ["Incident metadata", "Attack traces + root causes", "Vector embeddings / FAISS"], color="purple", bg="white", align="center")
    box(ax, 27, 62, 20, 21, "1. Query construction", ["Encode target invariant", "with relevant ATG context"], color="purple", bg=COLORS["purple_bg"])
    box(ax, 27, 32, 20, 21, "2. Top-k retrieval", ["Semantic similarity search", "Return relevant exploit records"], color="purple", bg=COLORS["purple_bg"])
    box(ax, 54, 46, 21, 37, "3. Scenario generation", ["Condition on G, φᵢ, exploits", "Generate ordered actions:", "• target + chain + function", "• operation + parameters", "• relay manipulation mode"], color="purple", bg="white")
    box(ax, 81, 46, 17, 37, "4. Waypoints", ["Convert actions into", "state predicates Wᵢ", "for reward guidance"], color="purple", bg="white", align="center")
    box(ax, 54, 12, 44, 22, "Scenario package (hypotheses.json)", ["Sᵢ = ⟨a₁, …, aₘ⟩  +  Wᵢ  +  target invariant  +  retrieved exploit IDs"], color="purple", bg=COLORS["purple_bg"], align="center")
    arrow(ax, 21, 67, 27, 73, "purple")
    arrow(ax, 21, 25, 27, 42, "purple")
    arrow(ax, 37, 62, 37, 53, "purple", "query")
    arrow(ax, 47, 42, 54, 64, "purple", "top-k")
    arrow(ax, 75, 64, 81, 64, "purple", "Sᵢ")
    arrow(ax, 89, 46, 85, 34, "purple", "Wᵢ")
    arrow(ax, 65, 46, 68, 34, "purple", "actions")
    save(fig, "fig3_module2_rag")


def module3():
    fig, ax = setup((14.0, 7.0))
    ax.text(50, 97, "Module 3 — Synchronized Dual-Chain Fuzzing", ha="center", va="top",
            fontsize=18, fontweight="bold", color=COLORS["green"])
    box(ax, 3, 70, 94, 17, "Execution environment", ["Source EVM (Cₛ)   ⇄   Mock Relay {faithful, delayed, tampered, replayed}   ⇄   Destination EVM (Cᴅ)",
        "Synchronized global state: S_global = (Sₛ, Sᴅ, Sᵣ)"], color="green", bg=COLORS["green_bg"], align="center")
    box(ax, 3, 42, 18, 19, "Scenario corpus", ["Seeds Sᵢ", "Reward weights", "Semantic waypoints Wᵢ"], color="green", bg="white", align="center")
    box(ax, 27, 42, 17, 19, "Seed selection", ["Reward-weighted", "sampling"], color="green", bg=COLORS["green_bg"], align="center")
    box(ax, 50, 42, 17, 19, "ATG-aware mutation", ["Reorder / insert actions", "Mutate parameters", "Switch relay mode / time"], color="green", bg=COLORS["green_bg"], align="center")
    box(ax, 73, 42, 24, 19, "Snapshot restore", ["Select longest matching action prefix", "Restore source + destination + relay"], color="green", bg=COLORS["green_bg"], align="center")
    box(ax, 73, 13, 24, 19, "Dual-EVM execution", ["Dispatch source / relay / destination", "Collect coverage + global state"], color="green", bg="white", align="center")
    box(ax, 43, 8, 23, 29, "Invariant & reward", ["Check Φ on global state", "Evaluate reached waypoints", "R = α·coverage + β·waypoints", "    + γ·invariant proximity"], color="green", bg="white", align="center")
    box(ax, 3, 8, 31, 25, "Update pools", ["If R > threshold:", "• add novel high-reward scenario", "• capture synchronized snapshot", "• update seed weight"], color="green", bg=COLORS["green_bg"], align="center")
    arrow(ax, 21, 51, 27, 51, "green")
    arrow(ax, 44, 51, 50, 51, "green")
    arrow(ax, 67, 51, 73, 51, "green")
    arrow(ax, 85, 42, 85, 32, "green")
    arrow(ax, 73, 22, 66, 22, "green")
    arrow(ax, 43, 22, 34, 22, "green")
    arrow(ax, 18, 33, 12, 42, "green", "reward-guided", rad=-0.15)
    arrow(ax, 66, 16, 99, 16, "red", "violation evidence")
    box(ax, 88, 1, 10, 9, "Evidence V", color="red", bg=COLORS["red_bg"], align="center", title_size=9.5)
    save(fig, "fig4_module3_fuzzing")


if __name__ == "__main__":
    overview(); module1(); module2(); module3()
    print(f"Generated figures in {OUT}")
