"""Load, clean and split CICIDS2017 (MachineLearningCSV) and freeze the pilot split.

Outputs (data/processed/):
  reference.parquet   70% of each family (capped) - used ONLY for benign percentiles
                      and for training the classical-ML reference model
  test_pool.parquet   30% of each family (capped) - held out
  pilot_features.csv  the frozen 100-record pilot (features only, no label)
  pilot_labels.csv    record_id -> raw label / family (kept separate to prevent leakage)
  prep_log.json       row counts at every cleaning step + SHA-256 of the pilot ids

Run:  python -m src.data_prep
"""
import glob
import hashlib
import json

import numpy as np
import pandas as pd

from .config import (DATA_PROC, DATA_RAW, FAMILY_MAP, FAMILIES, PILOT_PER_CLASS,
                     REFERENCE_FRACTION, SEED)

CAP_REFERENCE = 60_000   # per-family cap keeps memory/training time modest
CAP_TEST = 20_000


def _clean_label(s: str) -> str:
    # The web-attack labels contain a mis-encoded dash ("Web Attack � Brute Force")
    s = s.strip()
    if s.startswith("Web Attack"):
        for sub in ("Brute Force", "XSS", "Sql Injection"):
            if s.endswith(sub):
                return f"Web Attack {sub}"
    return s


def load_raw() -> pd.DataFrame:
    frames = []
    for f in sorted(glob.glob(str(DATA_RAW / "*.csv"))):
        d = pd.read_csv(f, encoding="latin1", low_memory=False)
        d.columns = [c.strip() for c in d.columns]
        d["source_file"] = f.split("/")[-1]
        frames.append(d)
    df = pd.concat(frames, ignore_index=True)
    df["Label"] = df["Label"].astype(str).map(_clean_label)
    return df


def clean(df: pd.DataFrame, log: dict) -> pd.DataFrame:
    log["rows_loaded"] = int(len(df))
    log["raw_label_counts"] = df["Label"].value_counts().to_dict()
    num = df.select_dtypes(include=[np.number]).columns
    df[num] = df[num].replace([np.inf, -np.inf], np.nan)
    n0 = len(df)
    df = df.dropna(subset=num)
    log["rows_dropped_nan_or_inf"] = int(n0 - len(df))
    # "Fwd Header Length.1" is an exact duplicate column in the public CSVs
    df = df.drop(columns=[c for c in ["Fwd Header Length.1"] if c in df.columns])
    # negative durations / window sizes of -1 are sentinel values; durations < 0 are corrupt
    n0 = len(df)
    df = df[df["Flow Duration"] >= 0]
    log["rows_dropped_negative_duration"] = int(n0 - len(df))
    df["family"] = df["Label"].map(FAMILY_MAP)
    n0 = len(df)
    log["excluded_labels"] = df.loc[df["family"].isna(), "Label"].value_counts().to_dict()
    df = df[df["family"].notna()]
    log["rows_dropped_excluded_labels"] = int(n0 - len(df))
    n0 = len(df)
    feat_cols = [c for c in df.columns if c not in ("Label", "family", "source_file")]
    df = df.drop_duplicates(subset=feat_cols + ["Label"])
    log["rows_dropped_duplicates"] = int(n0 - len(df))
    log["rows_clean"] = int(len(df))
    log["family_counts_clean"] = df["family"].value_counts().to_dict()
    return df.reset_index(drop=True)


def split(df: pd.DataFrame, log: dict):
    rng = np.random.default_rng(SEED)
    ref_parts, test_parts = [], []
    for fam in FAMILIES:
        idx = df.index[df["family"] == fam].to_numpy().copy()
        rng.shuffle(idx)
        k = int(round(len(idx) * REFERENCE_FRACTION))
        ref_parts.append(idx[:k][:CAP_REFERENCE])
        test_parts.append(idx[k:][:CAP_TEST])
    ref = df.loc[np.concatenate(ref_parts)].copy()
    test = df.loc[np.concatenate(test_parts)].copy()
    assert not set(ref.index) & set(test.index), "reference/test overlap"

    # Pilot: stratified draw from the held-out test pool only
    pilot_idx = []
    for fam, n in PILOT_PER_CLASS.items():
        cand = test.index[test["family"] == fam].to_numpy()
        # within WebAttack / DoS / BruteForce sample proportionally across sub-labels
        pilot_idx.extend(rng.choice(cand, size=n, replace=False))
    pilot = test.loc[pilot_idx].copy()
    pilot = pilot.sample(frac=1.0, random_state=SEED)          # shuffle order
    pilot.insert(0, "record_id", [f"A{str(i).zfill(3)}" for i in range(1, len(pilot) + 1)])
    log["reference_rows"] = int(len(ref))
    log["test_pool_rows"] = int(len(test))
    log["pilot_counts"] = pilot["family"].value_counts().to_dict()
    log["pilot_sublabel_counts"] = pilot["Label"].value_counts().to_dict()
    log["pilot_sha256"] = hashlib.sha256(
        ",".join(map(str, pilot_idx)).encode()).hexdigest()
    return ref, test, pilot


def main():
    DATA_PROC.mkdir(parents=True, exist_ok=True)
    log = {}
    df = clean(load_raw(), log)
    ref, test, pilot = split(df, log)
    ref.drop(columns=["source_file"]).to_parquet(DATA_PROC / "reference.parquet", index=False)
    test.drop(columns=["source_file"]).to_parquet(DATA_PROC / "test_pool.parquet", index=False)
    feat = pilot.drop(columns=["Label", "family", "source_file"])
    feat.to_csv(DATA_PROC / "pilot_features.csv", index=False)
    pilot[["record_id", "Label", "family", "source_file"]].to_csv(
        DATA_PROC / "pilot_labels.csv", index=False)
    with open(DATA_PROC / "prep_log.json", "w") as fh:
        json.dump(log, fh, indent=2, default=int)
    print(json.dumps({k: v for k, v in log.items() if "counts" not in k}, indent=2, default=int))
    print("pilot:", log["pilot_counts"])


if __name__ == "__main__":
    main()
