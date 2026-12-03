"""Conventional-ML reference model (cf. Daniel et al., 2025: classic ML vs. LLMs).

Random forest trained on the *reference* partition only, evaluated on
(a) the frozen 100-record pilot and (b) the full held-out test pool.
Two feature sets:
  rf_alert19 : the same 19 features the LLMs see (fair comparison)
  rf_all77   : every numeric CICIDS2017 flow feature (upper reference)

python -m src.classical_ml
"""
import json
import time

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report

from .config import ALERT_FEATURES, DATA_PROC, RESULTS, SEED


def main():
    RESULTS.mkdir(exist_ok=True)
    ref = pd.read_parquet(DATA_PROC / "reference.parquet")
    test = pd.read_parquet(DATA_PROC / "test_pool.parquet")
    pilot = pd.read_csv(DATA_PROC / "pilot_features.csv")
    all_feats = [c for c in ref.columns if c not in ("Label", "family")]
    preds, summary = {"record_id": pilot["record_id"]}, {}
    for name, feats in [("rf_alert19", ALERT_FEATURES), ("rf_all77", all_feats)]:
        clf = RandomForestClassifier(n_estimators=150, min_samples_leaf=2, class_weight="balanced",
                                     n_jobs=1, random_state=SEED)
        t0 = time.time()
        clf.fit(ref[feats].to_numpy(np.float32), ref["family"])
        fit_s = time.time() - t0
        yp = clf.predict(test[feats].to_numpy(np.float32))
        rep = classification_report(test["family"], yp, output_dict=True, zero_division=0)
        preds[name] = clf.predict(pilot[feats].to_numpy(np.float32))
        proba = clf.predict_proba(pilot[feats].to_numpy(np.float32)).max(1)
        preds[name + "_conf"] = proba
        summary[name] = {"n_features": len(feats), "fit_seconds": round(fit_s, 1),
                         "test_pool_rows": int(len(test)),
                         "test_pool_accuracy": rep["accuracy"],
                         "test_pool_macro_f1": rep["macro avg"]["f1-score"],
                         "test_pool_per_class_f1": {k: v["f1-score"] for k, v in rep.items()
                                                    if isinstance(v, dict) and k not in ("macro avg", "weighted avg")}}
        if name == "rf_alert19":
            imp = sorted(zip(feats, clf.feature_importances_), key=lambda x: -x[1])
            summary[name]["feature_importance"] = {k: round(float(v), 4) for k, v in imp}
        print(name, json.dumps({k: v for k, v in summary[name].items() if "per_class" not in k and "importance" not in k}))
    pd.DataFrame(preds).to_csv(RESULTS / "classical_ml_pilot_predictions.csv", index=False)
    (RESULTS / "classical_ml_summary.json").write_text(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
