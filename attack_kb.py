"""MITRE ATT&CK (Enterprise, STIX 2.1) knowledge base + retrieval tool.

* Parses the official STIX bundle from github.com/mitre-attack/attack-stix-data
* Keeps active (non-revoked, non-deprecated) techniques and sub-techniques
* TF-IDF retrieval over "name + description" for the agent's lookup tool
* Documents the family -> acceptable-technique rubric used to score
  ATT&CK mapping accuracy (CICIDS2017 has no per-flow technique labels,
  so a documented rubric is the ground truth - see report Section 4).
"""
import json
import re
from functools import lru_cache

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import linear_kernel

from .config import ATTACK_STIX

# Seed technique the agent looks up first for each candidate family.
FAMILY_SEED = {
    "DoS": ["T1499", "T1499.002"],
    "DDoS": ["T1498", "T1498.001"],
    "PortScan": ["T1046", "T1595.001"],
    "BruteForce": ["T1110", "T1110.001"],
    "WebAttack": ["T1190", "T1059.007"],
    "Bot": ["T1071", "T1071.001"],
}

# Scoring rubric: a predicted technique is "correct" if it starts with one of
# these IDs (so sub-techniques of an accepted parent are accepted).
ACCEPTABLE = {
    "BENIGN": ["none"],
    "DoS": ["T1499", "T1498"],
    "DDoS": ["T1498", "T1499"],
    "PortScan": ["T1046", "T1595"],
    "BruteForce": ["T1110"],
    "WebAttack": ["T1190", "T1110", "T1059.007", "T1189"],
    "Bot": ["T1071", "T1105", "T1571", "T1095", "T1102"],
}


def technique_ok(true_family: str, technique: str) -> bool:
    t = (technique or "none").strip().upper()
    if true_family == "BENIGN":
        return t in ("NONE", "")
    return any(t == a or t.startswith(a + ".") for a in ACCEPTABLE[true_family])


def _clean(text: str) -> str:
    text = re.sub(r"\(Citation:[^)]*\)", "", text)
    text = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", text)   # markdown links
    text = re.sub(r"<[^>]+>", "", text)
    return re.sub(r"\s+", " ", text).strip()


@lru_cache(maxsize=1)
def load_kb():
    bundle = json.loads(ATTACK_STIX.read_text())
    tech = {}
    for o in bundle["objects"]:
        if o.get("type") != "attack-pattern" or o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        ext = [r["external_id"] for r in o.get("external_references", [])
               if r.get("source_name") == "mitre-attack"]
        if not ext:
            continue
        tactics = [p["phase_name"] for p in o.get("kill_chain_phases", [])]
        tech[ext[0]] = {"id": ext[0], "name": o["name"], "tactics": tactics,
                        "description": _clean(o.get("description", ""))}
    version = next((o.get("x_mitre_version") for o in bundle["objects"]
                    if o.get("type") == "x-mitre-collection"), "unknown")
    ids = sorted(tech)
    vec = TfidfVectorizer(stop_words="english", sublinear_tf=True)
    mat = vec.fit_transform([tech[i]["name"] + ". " + tech[i]["description"] for i in ids])
    return {"tech": tech, "ids": ids, "vec": vec, "mat": mat, "version": version}


def get_technique(tid: str) -> dict | None:
    return load_kb()["tech"].get(tid)


def search(query: str, k: int = 3) -> list[dict]:
    kb = load_kb()
    sims = linear_kernel(kb["vec"].transform([query]), kb["mat"]).ravel()
    best = sims.argsort()[::-1][:k]
    return [{**kb["tech"][kb["ids"][i]], "score": round(float(sims[i]), 3)} for i in best]


def passage(t: dict, n_chars: int = 320) -> str:
    d = t["description"]
    cut = d[:n_chars].rsplit(". ", 1)[0] + "." if len(d) > n_chars else d
    return f"[{t['id']}] {t['name']} (tactic: {', '.join(t['tactics'])}): {cut}"
