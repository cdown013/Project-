"""Turn numeric CICIDS2017 flow records into leakage-safe alert summaries.

Design decision (answers the Module 2 feedback "decide how alert summaries will
be built so the baseline and the agent see the same input"):

* Each alert shows the same 19 interpretable flow features (config.ALERT_FEATURES).
* Every numeric value is accompanied by a level ("very_low" ... "very_high")
  = its percentile among BENIGN flows of the *reference* partition only.
  No attack statistics and no label information are used to build the text,
  so the representation cannot encode the answer.
* The label, sub-label, capture day and source file are never included.

Run:  python -m src.alerts      (writes data/processed/pilot_alerts.jsonl)
"""
import json

import numpy as np
import pandas as pd

from .config import ALERT_FEATURES, DATA_PROC, FEATURE_ALIASES, LEVELS

PCTL_FILE = DATA_PROC / "benign_percentiles.json"
GRID = list(range(0, 101))


def fit_benign_percentiles(reference: pd.DataFrame) -> dict:
    ben = reference[reference["family"] == "BENIGN"]
    out = {}
    for col in ALERT_FEATURES:
        if col == "Destination Port":
            continue
        out[FEATURE_ALIASES[col]] = np.percentile(ben[col].to_numpy(dtype=float), GRID).tolist()
    PCTL_FILE.write_text(json.dumps(out))
    return out


def load_percentiles() -> dict:
    return json.loads(PCTL_FILE.read_text())


def percentile_of(value: float, grid: list) -> int:
    """Percentile rank of value within the benign reference grid (0-100)."""
    g = np.asarray(grid)
    lo = np.searchsorted(g, value, side="left")
    hi = np.searchsorted(g, value, side="right")
    return int(round(min(100, (lo + hi) / 2)))


def level_of(pctl: int) -> str:
    for cut, name in LEVELS:
        if pctl < cut:
            return name
    return LEVELS[-1][1]


def _fmt(v: float):
    v = float(v)
    if v.is_integer():
        return int(v)
    return round(v, 2) if abs(v) < 1000 else int(round(v))


def build_alert(row: pd.Series, pctl: dict) -> dict:
    feats = {}
    for col in ALERT_FEATURES:
        alias = FEATURE_ALIASES[col]
        if col == "Destination Port":
            continue
        p = percentile_of(float(row[col]), pctl[alias])
        feats[alias] = {"value": _fmt(row[col]), "level": level_of(p), "benign_pctl": p}
    return {"alert_id": row["record_id"], "dst_port": int(row["Destination Port"]), "features": feats}


def alert_to_text(alert: dict) -> str:
    """Compact, deterministic text form used in BOTH prompts."""
    lines = [f"alert_id: {alert['alert_id']}", f"dst_port: {alert['dst_port']}",
             "features (value | level vs. normal benign traffic):"]
    for k, f in alert["features"].items():
        lines.append(f"- {k}: {f['value']} | {f['level']}")
    return "\n".join(lines)


def main():
    ref = pd.read_parquet(DATA_PROC / "reference.parquet")
    pctl = fit_benign_percentiles(ref)
    pilot = pd.read_csv(DATA_PROC / "pilot_features.csv")
    with open(DATA_PROC / "pilot_alerts.jsonl", "w") as fh:
        for _, row in pilot.iterrows():
            fh.write(json.dumps(build_alert(row, pctl)) + "\n")
    first = json.loads(open(DATA_PROC / "pilot_alerts.jsonl").readline())
    print(alert_to_text(first))


if __name__ == "__main__":
    main()
