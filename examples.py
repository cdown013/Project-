"""Qualitative evidence: side-by-side baseline vs agent outputs for selected alerts.

Picks (deterministically) one example of each situation:
  agent_fixed   - baseline wrong, agent right
  agent_broke   - baseline right, agent wrong
  both_wrong    - both wrong (most common confusion)
  revised       - agent's evidence check fired and the answer was revised
  both_right    - both right
Writes results/qualitative_examples.md and .json

python -m src.examples
"""
import json

import pandas as pd

from .alerts import alert_to_text
from .config import DATA_PROC, RESULTS


def main():
    lab = pd.read_csv(DATA_PROC / "pilot_labels.csv").set_index("record_id")
    alerts = {json.loads(l)["alert_id"]: json.loads(l) for l in open(DATA_PROC / "pilot_alerts.jsonl")}
    base = {json.loads(l)["alert_id"]: json.loads(l) for l in open(RESULTS / "baseline_outputs.jsonl")}
    agent = {json.loads(l)["alert_id"]: json.loads(l) for l in open(RESULTS / "agent_outputs.jsonl")}
    ids = sorted(set(base) & set(agent))

    def fam(r):
        return (r["final"] or {}).get("attack_family")

    picks = {}
    for i in ids:
        t = lab.loc[i, "family"]
        b, a = fam(base[i]) == t, fam(agent[i]) == t
        key = ("agent_fixed" if a and not b else "agent_broke" if b and not a else
               "both_wrong" if not (a or b) else "both_right")
        picks.setdefault(key, i)
        if "revise" in agent[i]["steps"]:
            picks.setdefault("revised", i)
    out, md = [], ["# Qualitative examples (frozen pilot)\n"]
    for key in ["agent_fixed", "revised", "both_wrong", "agent_broke", "both_right"]:
        if key not in picks:
            continue
        i = picks[key]
        ex = {"case": key, "alert_id": i, "true_family": lab.loc[i, "family"], "true_sublabel": lab.loc[i, "Label"],
              "alert_text": alert_to_text(alerts[i]), "baseline": base[i]["final"],
              "agent_trace": agent[i]["trace"], "agent_final": agent[i]["final"]}
        out.append(ex)
        md += [f"## {key}: {i} (true: {ex['true_family']} / {ex['true_sublabel']})\n",
               "```\n" + ex["alert_text"] + "\n```\n",
               "**Baseline:** `" + json.dumps(ex["baseline"]) + "`\n",
               "**Agent steps:** " + " -> ".join(agent[i]["steps"]) + "\n",
               "**Agent final:** `" + json.dumps(ex["agent_final"]) + "`\n"]
    (RESULTS / "qualitative_examples.json").write_text(json.dumps(out, indent=2))
    (RESULTS / "qualitative_examples.md").write_text("\n".join(md))
    print("\n".join(md)[:4000])


if __name__ == "__main__":
    main()
