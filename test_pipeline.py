"""Sanity tests: label leakage, split integrity, evidence checker, ATT&CK rubric.

pytest -q
"""
import json

import pandas as pd
import pytest

from src import attack_kb, tools
from src.alerts import alert_to_text, level_of
from src.config import DATA_PROC, FAMILIES, PILOT_PER_CLASS

FORBIDDEN = ["benign", "dos", "ddos", "portscan", "patator", "bot", "web attack", "xss", "sql",
             "infiltration", "heartbleed", "monday", "tuesday", "wednesday", "thursday", "friday",
             "label", "family"]


@pytest.fixture(scope="module")
def alerts():
    return [json.loads(l) for l in open(DATA_PROC / "pilot_alerts.jsonl")]


def test_pilot_is_frozen_and_stratified():
    lab = pd.read_csv(DATA_PROC / "pilot_labels.csv")
    assert len(lab) == 100 and lab.record_id.is_unique
    assert lab.family.value_counts().to_dict() == PILOT_PER_CLASS
    log = json.loads((DATA_PROC / "prep_log.json").read_text())
    assert log["pilot_sha256"] == "706da8d0651379e1b79a49b232058996cb1fc231ac33a5755fae67c9887cd9ca"


def test_feature_file_has_no_label_columns():
    cols = pd.read_csv(DATA_PROC / "pilot_features.csv", nrows=1).columns.str.lower()
    assert not {"label", "family", "source_file"} & set(cols)


def test_alert_text_has_no_label_words(alerts):
    for a in alerts:
        # skip the fixed header line ("... vs. normal benign traffic"), check record-specific lines
        txt = " ".join(l for l in alert_to_text(a).lower().splitlines() if not l.startswith("features ("))
        for w in FORBIDDEN:
            # "level" words like 'typical' are fine; check whole tokens only
            assert f" {w} " not in f" {txt} ", (a["alert_id"], w)


def test_levels():
    assert level_of(0) == "very_low" and level_of(50) == "typical" and level_of(99) == "very_high"


def test_evidence_check(alerts):
    a = alerts[0]
    feat, info = next(iter(a["features"].items()))
    good = {"classification": "malicious", "attack_family": "DoS", "attack_technique": "T1499",
            "evidence": [{"feature": feat, "level": info["level"]}]}
    assert tools.evidence_check(good, a)["groundedness"] == 1.0
    bad = dict(good, evidence=[{"feature": "made_up_feature", "level": "high"}])
    r = tools.evidence_check(bad, a)
    assert r["n_unknown_feature"] == 1 and not r["passed"]


def test_attack_rubric():
    assert attack_kb.technique_ok("BruteForce", "T1110.001")
    assert not attack_kb.technique_ok("BruteForce", "T1499")
    assert attack_kb.technique_ok("BENIGN", "none")
    assert set(attack_kb.ACCEPTABLE) == set(FAMILIES)
    assert attack_kb.get_technique("T1046")["name"] == "Network Service Discovery"
