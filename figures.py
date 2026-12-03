"""All report figures (PNG, 200 dpi) -> figures/.

python -m src.figures
"""
import json

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from matplotlib.patches import FancyBboxPatch

from .config import DATA_PROC, FAMILIES, FIGURES, RESULTS, SEED

# Validated categorical order (blue, orange, aqua, yellow, magenta) - fixed per system
SYS_ORDER = ["baseline", "agent", "agent_no_check", "rf_alert19", "rf_all77"]  # majority_class reported in tables only
SYS_LABEL = {"baseline": "LLM baseline (single pass)", "agent": "LLM agent (full)",
             "agent_no_check": "Agent w/o self-check", "rf_alert19": "Random forest (19 feat.)",
             "rf_all77": "Random forest (77 feat.)"}
SYS_COLOR = {"baseline": "#257de0", "agent": "#f47230", "agent_no_check": "#00b894",
             "rf_alert19": "#f2a600", "rf_all77": "#ee7fac"}
SEQ = "Blues"
INK, INK2, GRID = "#191919", "#666666", "#e6e6e6"

plt.rcParams.update({
    "font.family": "DejaVu Sans", "font.size": 9.5, "axes.edgecolor": INK2, "axes.labelcolor": INK,
    "xtick.color": INK2, "ytick.color": INK2, "axes.spines.top": False, "axes.spines.right": False,
    "axes.grid": True, "grid.color": GRID, "grid.linewidth": 0.6, "axes.axisbelow": True,
    "axes.titleweight": "bold", "axes.titlesize": 10.5, "legend.frameon": False, "figure.dpi": 110,
})


def _save(fig, name):
    FIGURES.mkdir(exist_ok=True)
    fig.savefig(FIGURES / name, dpi=200, bbox_inches="tight", facecolor="white")
    plt.close(fig)
    print("saved", name)


# ------------------------------------------------------------------ fig 1 --
def fig_pipeline():
    fig, ax = plt.subplots(figsize=(10, 4.3))
    ax.set_xlim(0, 100); ax.set_ylim(0, 47); ax.axis("off")

    def box(x, y, w, h, title, body, fc="#f4f8fd", ec="#257de0"):
        ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.4,rounding_size=1.2",
                                    fc=fc, ec=ec, lw=1.3))
        ax.text(x + w / 2, y + h - 2.2, title, ha="center", va="top", fontsize=9, weight="bold", color=INK)
        ax.text(x + w / 2, y + h - 6.0, body, ha="center", va="top", fontsize=7.6, color=INK2, linespacing=1.35)

    def arrow(x0, y0, x1, y1):
        ax.annotate("", xy=(x1, y1), xytext=(x0, y0),
                    arrowprops=dict(arrowstyle="-|>", color=INK2, lw=1.2, shrinkA=2, shrinkB=2))

    box(0.5, 15, 15, 17, "CICIDS2017", "MachineLearningCSV\n2.83M flows\nclean -> 2.52M\n7 families")
    box(19.5, 15, 16, 17, "Frozen pilot split", "70/30 reference/test\n100 test flows\n28 benign + 6x12\nseed 42, SHA-256")
    box(39.5, 15, 15, 17, "Alert builder", "19 flow features\n+ level vs. benign\nreference percentiles\nno label / day / file")
    box(59, 27, 20, 16, "Baseline", "Qwen2.5-3B-Instruct\n1 LLM call -> JSON\n(family, ATT&CK ID,\nevidence, explanation)", ec="#257de0")
    box(59, 2, 20, 21, "Agent (ReAct-style)", "1 inspect_features tool\n2 LLM: candidate families\n3 attack_lookup (STIX 2.1)\n4 LLM: decide + cite\n5 evidence_check -> revise", fc="#fff5ef", ec="#f47230")
    box(83, 15, 16.5, 17, "Evaluation", "accuracy, macro F1\nFPR on benign\nATT&CK mapping\ngroundedness, cost")
    arrow(16.3, 23.5, 19.2, 23.5); arrow(36.3, 23.5, 39.2, 23.5)
    arrow(55, 26, 58.6, 34); arrow(55, 21, 58.6, 13)
    arrow(79.4, 34, 82.7, 26); arrow(79.4, 13, 82.7, 21)
    ax.text(69, 45.2, "both paths: same model, same alert text, same output schema", ha="center",
            fontsize=7.4, style="italic", color=INK2)
    ax.text(91.2, 11.5, "Random-forest reference\n(same 19 features)", ha="center", fontsize=7.4, color=INK2)
    _save(fig, "fig1_pipeline.png")


# ------------------------------------------------------------------ fig 2 --
def fig_dataset():
    log = json.loads((DATA_PROC / "prep_log.json").read_text())
    counts = pd.Series(log["family_counts_clean"]).reindex(FAMILIES)
    pilot = pd.Series(log["pilot_counts"]).reindex(FAMILIES)
    fig, axes = plt.subplots(1, 2, figsize=(10, 3.2), gridspec_kw={"width_ratios": [1.5, 1]})
    ax = axes[0]
    y = np.arange(len(FAMILIES))[::-1]
    ax.barh(y, counts.values, color="#257de0", height=0.62)
    ax.set_xscale("log"); ax.set_yticks(y, FAMILIES); ax.grid(axis="y", visible=False)
    for yi, v in zip(y, counts.values):
        ax.text(v * 1.12, yi, f"{v:,}", va="center", fontsize=8, color=INK)
    ax.set_xlim(1e3, 2e7); ax.set_xlabel("flows after cleaning (log scale)")
    ax.set_title("Cleaned CICIDS2017 is heavily imbalanced")
    ax = axes[1]
    ax.barh(y, pilot.values, color="#257de0", height=0.62)
    ax.set_yticks(y, FAMILIES); ax.grid(axis="y", visible=False)
    for yi, v in zip(y, pilot.values):
        ax.text(v + 0.4, yi, str(v), va="center", fontsize=8, color=INK)
    ax.set_xlabel("records"); ax.set_xlim(0, 33)
    ax.set_title("Frozen 100-record pilot (stratified)")
    fig.tight_layout()
    _save(fig, "fig2_dataset_and_split.png")


# ------------------------------------------------------------------ fig 3 --
def fig_feature_overlap():
    test = pd.read_parquet(DATA_PROC / "test_pool.parquet")
    samp = pd.concat([d.sample(min(len(d), 3000), random_state=SEED)
                      for _, d in test.groupby("family")])
    feats = [("Flow Packets/s", "flow packets / s"), ("Flow Duration", "flow duration (us)"),
             ("Total Fwd Packets", "forward packets"), ("Average Packet Size", "average packet size (bytes)")]
    fig, axes = plt.subplots(1, 4, figsize=(12, 3.4), sharey=True)
    for ax, (col, lab) in zip(axes, feats):
        data = [np.log10(samp.loc[samp.family == f, col].clip(lower=0) + 1) for f in FAMILIES]
        bp = ax.boxplot(data, orientation="horizontal", widths=0.55, showfliers=False, patch_artist=True,
                        medianprops=dict(color=INK, lw=1.4))
        for p in bp["boxes"]:
            p.set(facecolor="#cce3fd", edgecolor="#257de0", lw=1)
        for k in ("whiskers", "caps"):
            for l in bp[k]:
                l.set(color="#257de0", lw=1)
        ax.set_yticks(range(1, 8), FAMILIES); ax.invert_yaxis()
        ax.set_xlabel(f"log10({lab} + 1)"); ax.grid(axis="y", visible=False)
    fig.suptitle("Bot flows sit inside the benign range; most other families occupy narrow, distinctive ranges (test pool, <=3,000 flows/family)",
                 fontweight="bold", fontsize=10.5, x=0.01, ha="left")
    fig.tight_layout()
    _save(fig, "fig3_feature_overlap.png")


# ------------------------------------------------------------------ fig 4 --
def fig_confusion():
    cms = json.loads((RESULTS / "confusion_matrices.json").read_text())
    systems = [s for s in ["baseline", "agent", "rf_alert19"] if s in cms]
    fig, axes = plt.subplots(1, len(systems), figsize=(4.3 * len(systems), 4.1))
    for ax, s in zip(np.atleast_1d(axes), systems):
        cm = np.array(cms[s])
        norm = cm / cm.sum(1, keepdims=True).clip(min=1)
        ax.imshow(norm, cmap=SEQ, vmin=0, vmax=1)
        for i in range(7):
            for j in range(7):
                if cm[i, j]:
                    ax.text(j, i, cm[i, j], ha="center", va="center", fontsize=8,
                            color="white" if norm[i, j] > 0.55 else INK)
        ax.set_xticks(range(7), FAMILIES, rotation=45, ha="right", fontsize=8)
        ax.set_yticks(range(7), FAMILIES, fontsize=8)
        ax.set_xlabel("predicted"); ax.set_ylabel("true"); ax.grid(False)
        ax.set_title(SYS_LABEL[s], fontsize=9.5)
    fig.suptitle("Confusion matrices on the frozen pilot (counts; shading = row share)",
                 fontweight="bold", fontsize=10.5, x=0.01, ha="left")
    fig.tight_layout()
    _save(fig, "fig4_confusion_matrices.png")


# ------------------------------------------------------------------ fig 5 --
def fig_per_class():
    pc = pd.read_csv(RESULTS / "per_class_metrics.csv")
    systems = [s for s in SYS_ORDER if s in set(pc.system)]
    fig, ax = plt.subplots(figsize=(10.5, 3.6))
    w = 0.8 / len(systems)
    x = np.arange(len(FAMILIES))
    for k, s in enumerate(systems):
        v = pc[pc.system == s].set_index("family").reindex(FAMILIES)["f1"].values
        ax.bar(x + (k - (len(systems) - 1) / 2) * w, v, width=w * 0.88, color=SYS_COLOR[s], label=SYS_LABEL[s])
    ax.set_xticks(x, FAMILIES); ax.set_ylim(0, 1.05); ax.set_ylabel("F1 score")
    ax.grid(axis="x", visible=False)
    ax.legend(ncol=len(systems), loc="upper center", bbox_to_anchor=(0.5, -0.1), fontsize=8)
    ax.set_title("Per-family F1 on the 100-record pilot", loc="left")
    _save(fig, "fig5_per_class_f1.png")


# ------------------------------------------------------------------ fig 6 --
def fig_headline():
    m = json.loads((RESULTS / "metrics_summary.json").read_text())
    systems = [s for s in SYS_ORDER if s in m]
    panels = [("accuracy", "Accuracy (7-class)", True), ("macro_f1", "Macro F1", True),
              ("false_positive_rate", "Benign false-positive rate\n(lower is better)", False),
              ("attack_mapping_accuracy", "ATT&CK mapping\naccuracy", False),
              ("groundedness_mean", "Evidence\ngroundedness", False)]
    fig, axes = plt.subplots(1, 5, figsize=(13.5, 3.4))
    y_all = np.arange(len(systems))[::-1]
    for ax, (key, title, ci) in zip(axes, panels):
        for yi, s in zip(y_all, systems):
            v = m[s].get(key)
            if v is None or (isinstance(v, float) and np.isnan(v)):
                ax.text(0.02, yi, "n/a", va="center", fontsize=7.4, color=INK2)
                continue
            ax.barh(yi, v, color=SYS_COLOR[s], height=0.62)
            if ci:
                lo, hi = m[s][f"{key}_ci95"]
                ax.plot([lo, hi], [yi, yi], color=INK, lw=1.1)
                ax.plot([lo, lo], [yi - .12, yi + .12], color=INK, lw=1.1)
                ax.plot([hi, hi], [yi - .12, yi + .12], color=INK, lw=1.1)
            ax.text(min(v, 1) + 0.03, yi + 0.27, f"{v:.2f}", va="center", fontsize=7.6, color=INK)
        ax.set_xlim(0, 1.15); ax.set_ylim(-0.6, len(systems) - 0.4)
        ax.set_yticks(y_all, [SYS_LABEL[s].replace(" (", "\n(") for s in systems], fontsize=7.4)
        if ax is not axes[0]:
            ax.set_yticklabels([])
        ax.grid(axis="y", visible=False)
        ax.set_title(title, fontsize=8.6, loc="left")
    fig.suptitle("Headline metrics on the frozen pilot (n = 100; whiskers = bootstrap 95% CI)",
                 fontweight="bold", fontsize=10.5, x=0.01, ha="left")
    fig.tight_layout()
    _save(fig, "fig6_headline_metrics.png")


# ------------------------------------------------------------------ fig 7 --
def fig_cost():
    p = pd.read_csv(RESULTS / "all_predictions.csv")
    systems = [s for s in ["baseline", "agent"] if s in set(p.system)]
    fig, axes = plt.subplots(1, 2, figsize=(9.5, 2.8))
    for ax, (col, lab) in zip(axes, [("latency_s", "seconds per alert (CPU)"),
                                     ("total_tokens", "tokens per alert (prompt + completion)")]):
        if col == "total_tokens":
            p["total_tokens"] = p["prompt_tokens"] + p["completion_tokens"]
        data = [p.loc[p.system == s, col].dropna() for s in systems]
        bp = ax.boxplot(data, orientation="horizontal", widths=0.5, patch_artist=True, showfliers=True,
                        medianprops=dict(color=INK, lw=1.4), flierprops=dict(marker="o", ms=3, mec=INK2))
        for patch, s in zip(bp["boxes"], systems):
            patch.set(facecolor=SYS_COLOR[s], alpha=0.85, edgecolor=INK2)
        ax.set_yticks(range(1, len(systems) + 1), [SYS_LABEL[s] for s in systems], fontsize=8)
        ax.set_xlabel(lab); ax.grid(axis="y", visible=False)
        for i, d in enumerate(data, 1):
            ax.text(d.median(), i + 0.36, f"median {d.median():,.0f}", ha="center", fontsize=7.6, color=INK)
    axes[0].set_title("Latency", loc="left"); axes[1].set_title("Token use", loc="left")
    fig.tight_layout()
    _save(fig, "fig7_cost.png")


# ------------------------------------------------------------------ fig 8 --
def fig_calibration():
    p = pd.read_csv(RESULTS / "all_predictions.csv")
    fig, ax = plt.subplots(figsize=(4.6, 3.8))
    ax.plot([0, 1], [0, 1], ls="--", color=INK2, lw=1, label="perfect calibration")
    bins = np.linspace(0, 1, 6)
    for s in ["baseline", "agent"]:
        d = p[p.system == s].dropna(subset=["confidence"])
        if d.empty:
            continue
        ok = (d.pred == d.family).astype(float)
        idx = np.clip(np.digitize(d.confidence.clip(0, 1), bins) - 1, 0, 4)
        xs, ys, ns = [], [], []
        for b in range(5):
            m = idx == b
            if m.sum():
                xs.append(d.confidence[m].mean()); ys.append(ok[m].mean()); ns.append(m.sum())
        ax.plot(xs, ys, marker="o", ms=6, lw=2, color=SYS_COLOR[s], label=SYS_LABEL[s])
        for x_, y_, n_ in zip(xs, ys, ns):
            ax.text(x_, y_ + 0.04, f"n={n_}", fontsize=7, ha="center", color=INK2)
    ax.set_xlim(0, 1.02); ax.set_ylim(0, 1.05)
    ax.set_xlabel("stated confidence"); ax.set_ylabel("observed accuracy")
    ax.set_title("Reliability: stated confidence vs. accuracy", loc="left")
    ax.legend(fontsize=7.6, loc="upper left")
    _save(fig, "fig8_calibration.png")


# ------------------------------------------------------------------ fig 9 --
def fig_importance():
    s = json.loads((RESULTS / "classical_ml_summary.json").read_text())["rf_alert19"]["feature_importance"]
    top = list(s.items())[:10][::-1]
    fig, ax = plt.subplots(figsize=(5.6, 3.4))
    ax.barh([k for k, _ in top], [v for _, v in top], color="#257de0", height=0.62)
    ax.grid(axis="y", visible=False); ax.set_xlabel("mean decrease in impurity")
    ax.set_title("Random forest (19 alert features): top 10 importances", loc="left", fontsize=9.5)
    _save(fig, "fig9_rf_importance.png")


# ----------------------------------------------------------------- fig 10 --
def fig_grounding():
    p = pd.read_csv(RESULTS / "all_predictions.csv")
    systems = [s for s in ["baseline", "agent_no_check", "agent"] if s in set(p.system)]
    fig, ax = plt.subplots(figsize=(7.5, 2.6))
    cats = [("n_supported", "supported", "#257de0"), ("n_contradicted", "contradicted by alert", "#f47230"),
            ("n_unknown", "feature not in alert", "#00b894")]
    y = np.arange(len(systems))[::-1]
    left = np.zeros(len(systems))
    for col, lab, c in cats:
        tot = np.array([p.loc[p.system == s, "n_claims"].sum() for s in systems])
        v = np.array([p.loc[p.system == s, col].sum() for s in systems]) / np.maximum(tot, 1)
        ax.barh(y, v, left=left, color=c, height=0.6, label=lab, edgecolor="white", linewidth=2)
        for yi, l, vv in zip(y, left, v):
            if vv > 0.06:
                ax.text(l + vv / 2, yi, f"{vv:.1%}", ha="center", va="center", fontsize=8, color="white")
        left += v
    ax.set_yticks(y, [SYS_LABEL[s] for s in systems], fontsize=8); ax.set_xlim(0, 1)
    ax.set_xlabel("share of evidence claims"); ax.grid(axis="y", visible=False)
    ax.legend(ncol=3, loc="upper center", bbox_to_anchor=(0.5, -0.32), fontsize=8)
    ax.set_title("Are cited features actually in the alert, at the claimed level?", loc="left")
    _save(fig, "fig10_groundedness.png")


# ----------------------------------------------------------------- fig 11 --
def fig_agent_funnel():
    """Where does the agent lose the right answer? Step-1 candidate recall vs final accuracy."""
    lab = pd.read_csv(DATA_PROC / "pilot_labels.csv").set_index("record_id")["family"]
    rows = []
    for line in open(RESULTS / "agent_outputs.jsonl"):
        r = json.loads(line)
        cand = next((t["output"] or {}).get("candidates", []) for t in r["trace"] if t["step"] == "hypothesize")
        t = lab[r["alert_id"]]
        rows.append({"family": t, "in_candidates": t in cand,
                     "correct": (r["final"] or {}).get("attack_family") == t})
    d = pd.DataFrame(rows).groupby("family")[["in_candidates", "correct"]].mean().reindex(FAMILIES)
    d.to_csv(RESULTS / "agent_candidate_recall.csv")
    fig, ax = plt.subplots(figsize=(9, 3.3))
    x = np.arange(len(FAMILIES)); w = 0.38
    ax.bar(x - w / 2, d["in_candidates"], w * 0.92, color="#257de0", label="true family proposed at step 1")
    ax.bar(x + w / 2, d["correct"], w * 0.92, color="#f47230", label="true family chosen as final answer")
    for xi, (a, b) in enumerate(zip(d["in_candidates"], d["correct"])):
        ax.text(xi - w / 2, a + 0.02, f"{a:.0%}", ha="center", fontsize=7.6, color=INK)
        ax.text(xi + w / 2, b + 0.02, f"{b:.0%}", ha="center", fontsize=7.6, color=INK)
    ax.set_xticks(x, FAMILIES); ax.set_ylim(0, 1.12); ax.set_ylabel("share of pilot alerts")
    ax.grid(axis="x", visible=False)
    ax.legend(ncol=2, loc="upper center", bbox_to_anchor=(0.5, -0.12), fontsize=8)
    ax.set_title("Agent diagnosis: BENIGN is almost never proposed, so it can never be chosen", loc="left")
    _save(fig, "fig11_agent_candidate_recall.png")


def main():
    fig_pipeline(); fig_dataset(); fig_feature_overlap(); fig_importance()
    if (RESULTS / "metrics_summary.json").exists():
        fig_confusion(); fig_per_class(); fig_headline(); fig_cost(); fig_calibration(); fig_grounding()
    if (RESULTS / "agent_outputs.jsonl").exists():
        fig_agent_funnel()


if __name__ == "__main__":
    main()
