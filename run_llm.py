"""Run the baseline or the agent on the frozen pilot split.

python -m src.run_llm --system baseline
python -m src.run_llm --system agent
python -m src.run_llm --system agent --limit 5        # smoke test

Results are appended to results/<system>_outputs.jsonl and the run resumes
where it stopped (useful because CPU inference is slow).
"""
import argparse
import json
import time

from .config import DATA_PROC, RESULTS
from .llm import LocalLLM
from .systems import run_agent, run_baseline


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--system", choices=["baseline", "agent"], required=True)
    ap.add_argument("--limit", type=int, default=None)
    ap.add_argument("--out", default=None)
    args = ap.parse_args()

    RESULTS.mkdir(exist_ok=True)
    out = RESULTS / (args.out or f"{args.system}_outputs.jsonl")
    done = set()
    if out.exists():
        done = {json.loads(l)["alert_id"] for l in out.open()}
    alerts = [json.loads(l) for l in open(DATA_PROC / "pilot_alerts.jsonl")]
    if args.limit:
        alerts = alerts[: args.limit]
    todo = [a for a in alerts if a["alert_id"] not in done]
    print(f"{args.system}: {len(done)} done, {len(todo)} to run -> {out}")

    llm = LocalLLM()
    fn = run_baseline if args.system == "baseline" else run_agent
    t0 = time.time()
    for i, a in enumerate(todo, 1):
        rec = fn(llm, a)
        with out.open("a") as fh:
            fh.write(json.dumps(rec) + "\n")
        f = rec["final"] or {}
        print(f"[{i}/{len(todo)}] {a['alert_id']} -> {f.get('attack_family')} "
              f"({sum(c['latency_s'] for c in rec['calls']):.0f}s, {time.time() - t0:.0f}s total)", flush=True)


if __name__ == "__main__":
    main()
