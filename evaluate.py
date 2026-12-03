"""Score every system on the frozen 100-record pilot.

Systems: baseline (single-pass LLM), agent (full), agent_no_check (agent's
draft before the evidence check - ablation), rf_alert19, rf_all77.

Metrics
  task      : accuracy, macro precision / recall / F1 (7 families),
              binary (benign vs malicious) accuracy, attack recall,
              false-positive rate on benign alerts
  ATT&CK    : mapping accuracy against the documented rubric (attack_kb.ACCEPTABLE)
  grounding : share of evidence claims supported by the alert, hallucinated-feature
              and contradicted-claim rates (tools.evidence_check)
  cost      : LLM calls, prompt/completion tokens, latency per alert
  stats     : bootstrap 95% CIs (2,000 resamples) and exact McNemar test
              baseline vs agent

python -m src.evaluate
"""
import json

import numpy as np
import pandas as pd
from scipy.stats import binomtest
from sklearn.metrics import (accuracy_score, confusion_matrix,
                             precision_recall_fscore_support)

from . import attack_kb, tools
from .config import DATA_PROC, FAMILIES, RESULTS, SEED


def load_llm(system: str, alerts: dict) -> pd.DataFrame:
    rows = []
    path = RESULTS / f"{system}_outputs.jsonl"
    for line in path.open():
        r = json.loads(line)
        for variant, ans in [(system, r["final"])] + ([("agent_no_check", r.get("draft"))] if system == "agent" else []):
            ans = ans or {}
            chk = tools.evidence_check(ans, alerts[r["alert_id"]]) if ans else {
                "n_claims": 0, "n_supported": 0, "groundedness": 0, "n_unknown_feature": 0, "n_contradicted": 0}
            calls = r["calls"] if variant != "agent_no_check" else r["calls"][:2]
            rows.append({
                "record_id": r["alert_id"], "system": variant,
                "pred": ans.get("attack_family", "PARSE_FAIL"),
                "classification": ans.get("classification"),
                "technique": ans.get("attack_technique", "none"),
                "confidence": float(ans.get("confidence", np.nan)) if ans else np.nan,
                "explanation": ans.get("explanation", ""),
                "n_claims": chk["n_claims"], "n_supported": chk["n_supported"],
                "groundedness": chk["groundedness"], "n_unknown": chk["n_unknown_feature"],
                "n_contradicted": chk["n_contradicted"],
                "parse_fail": int(not ans),
                "llm_calls": len(calls),
                "prompt_tokens": sum(c["prompt_tokens"] for c in calls),
                "completion_tokens": sum(c["completion_tokens"] for c in calls),
                "latency_s": sum(c["latency_s"] for c in calls),
                "revised": int(system == "agent" and "revise" in r.get("steps", [])),
            })
    return pd.DataFrame(rows)


def metrics(df: pd.DataFrame) -> dict:
    y, p = df["family"], df["pred"]
    pr, rc, f1, _ = precision_recall_fscore_support(y, p, labels=FAMILIES, average="macro", zero_division=0)
    yb, pb = (y != "BENIGN"), (p != "BENIGN")
    ben = y == "BENIGN"
    out = {"n": int(len(df)), "accuracy": accuracy_score(y, p), "macro_precision": pr,
           "macro_recall": rc, "macro_f1": f1,
           "binary_accuracy": float((yb == pb).mean()),
           "attack_recall": float(pb[yb].mean()),
           "false_positive_rate": float(pb[ben].mean())}
    if "technique" in df:
        out["attack_mapping_accuracy"] = float(np.mean([attack_kb.technique_ok(t, s)
                                                       for t, s in zip(df["family"], df["technique"])]))
        mal = df[df["family"] != "BENIGN"]
        out["attack_mapping_accuracy_malicious"] = float(np.mean(
            [attack_kb.technique_ok(t, s) for t, s in zip(mal["family"], mal["technique"])]))
        out["groundedness_mean"] = float(df["groundedness"].mean())
        claims = df["n_claims"].sum()
        out["claims_total"] = int(claims)
        out["hallucinated_feature_rate"] = float(df["n_unknown"].sum() / max(claims, 1))
        out["contradicted_claim_rate"] = float(df["n_contradicted"].sum() / max(claims, 1))
        out["parse_failures"] = int(df["parse_fail"].sum())
        out["llm_calls_mean"] = float(df["llm_calls"].mean())
        out["prompt_tokens_mean"] = float(df["prompt_tokens"].mean())
        out["completion_tokens_mean"] = float(df["completion_tokens"].mean())
        out["latency_s_mean"] = float(df["latency_s"].mean())
        out["latency_s_median"] = float(df["latency_s"].median())
        out["revised_share"] = float(df["revised"].mean())
        # Expected calibration error (5 bins) on stated confidence
        c, ok = df["confidence"].clip(0, 1).to_numpy(), (df["family"] == df["pred"]).to_numpy()
        bins = np.linspace(0, 1, 6)
        ece = 0.0
        for lo, hi in zip(bins[:-1], bins[1:]):
            m = (c > lo) & (c <= hi)
            if m.any():
                ece += m.mean() * abs(ok[m].mean() - c[m].mean())
        out["ece"] = float(ece)
        out["mean_confidence"] = float(np.nanmean(c))
    return {k: (round(v, 4) if isinstance(v, float) else v) for k, v in out.items()}


def bootstrap_ci(df, key, n=2000):
    rng = np.random.default_rng(SEED)
    vals = []
    idx = np.arange(len(df))
    for _ in range(n):
        s = df.iloc[rng.choice(idx, len(idx), replace=True)]
        if key == "macro_f1":
            vals.append(precision_recall_fscore_support(s["family"], s["pred"], labels=FAMILIES,
                                                        average="macro", zero_division=0)[2])
        else:
            vals.append(accuracy_score(s["family"], s["pred"]))
    return [round(float(np.percentile(vals, 2.5)), 4), round(float(np.percentile(vals, 97.5)), 4)]


def mcnemar(a: pd.DataFrame, b: pd.DataFrame) -> dict:
    m = a.merge(b, on="record_id", suffixes=("_a", "_b"))
    ca = m["pred_a"] == m["family_a"]
    cb = m["pred_b"] == m["family_b"]
    n01, n10 = int((~ca & cb).sum()), int((ca & ~cb).sum())
    p = binomtest(n01, n01 + n10, 0.5).pvalue if n01 + n10 else 1.0
    return {"a_wrong_b_right": n01, "a_right_b_wrong": n10, "p_value_exact": round(float(p), 4)}


def main():
    labels = pd.read_csv(DATA_PROC / "pilot_labels.csv")
    alerts = {json.loads(l)["alert_id"]: json.loads(l) for l in open(DATA_PROC / "pilot_alerts.jsonl")}
    frames = []
    for s in ["baseline", "agent"]:
        if (RESULTS / f"{s}_outputs.jsonl").exists():
            frames.append(load_llm(s, alerts))
    rf = pd.read_csv(RESULTS / "classical_ml_pilot_predictions.csv")
    for name in ["rf_alert19", "rf_all77"]:
        frames.append(pd.DataFrame({"record_id": rf["record_id"], "system": name, "pred": rf[name],
                                    "confidence": rf[name + "_conf"]}))
    frames.append(pd.DataFrame({"record_id": labels["record_id"], "system": "majority_class",
                                "pred": "BENIGN", "confidence": 1.0}))   # trivial floor
    allp = pd.concat(frames, ignore_index=True).merge(labels[["record_id", "family", "Label"]], on="record_id")
    allp.to_csv(RESULTS / "all_predictions.csv", index=False)

    summary, per_class, cms = {}, [], {}
    for s, d in allp.groupby("system", sort=False):
        is_llm = s in ("baseline", "agent", "agent_no_check")
        mets = metrics(d if is_llm else d.drop(columns=["technique"], errors="ignore"))
        mets["accuracy_ci95"] = bootstrap_ci(d, "accuracy")
        mets["macro_f1_ci95"] = bootstrap_ci(d, "macro_f1")
        summary[s] = mets
        pr, rc, f1, sup = precision_recall_fscore_support(d["family"], d["pred"], labels=FAMILIES, zero_division=0)
        for fam, a, b, c, n in zip(FAMILIES, pr, rc, f1, sup):
            per_class.append({"system": s, "family": fam, "precision": a, "recall": b, "f1": c, "support": n})
        cms[s] = confusion_matrix(d["family"], d["pred"], labels=FAMILIES).tolist()
    if {"baseline", "agent"} <= set(allp["system"]):
        b, a = allp[allp.system == "baseline"], allp[allp.system == "agent"]
        summary["mcnemar_baseline_vs_agent"] = mcnemar(b, a)
        summary["mcnemar_agent_no_check_vs_agent"] = mcnemar(allp[allp.system == "agent_no_check"], a)
    (RESULTS / "metrics_summary.json").write_text(json.dumps(summary, indent=2))
    (RESULTS / "confusion_matrices.json").write_text(json.dumps({"labels": FAMILIES, **cms}, indent=2))
    pd.DataFrame(per_class).round(4).to_csv(RESULTS / "per_class_metrics.csv", index=False)

    keys = ["n", "accuracy", "macro_f1", "binary_accuracy", "attack_recall", "false_positive_rate",
            "attack_mapping_accuracy", "groundedness_mean", "latency_s_mean"]
    tbl = pd.DataFrame({s: {k: summary[s].get(k) for k in keys} for s in summary if not s.startswith("mcnemar")}).T
    tbl.to_csv(RESULTS / "main_results_table.csv")
    print(tbl.to_string())
    for k in [k for k in summary if k.startswith("mcnemar")]:
        print(k, summary[k])


if __name__ == "__main__":
    main()
