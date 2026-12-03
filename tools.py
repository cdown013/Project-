"""Deterministic tools the agent can call (ReAct-style 'Act' steps).

1. inspect_features(alert)       -> ranked anomalies, service lookup, derived ratios
2. attack_lookup(families, notes)-> ATT&CK passages (seed techniques + TF-IDF search)
3. evidence_check(answer, alert) -> verifies every evidence claim against the alert

evidence_check is also used to score *groundedness* for both systems.
"""
from . import attack_kb

SERVICES = {20: "FTP-data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
            80: "HTTP", 88: "Kerberos", 123: "NTP", 135: "MS-RPC", 137: "NetBIOS-NS",
            139: "NetBIOS-SSN", 389: "LDAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS",
            8080: "HTTP-alt", 3389: "RDP", 3268: "LDAP-GC", 5353: "mDNS", 8443: "HTTPS-alt"}

LEVEL_ORDER = ["very_low", "low", "typical", "high", "very_high"]
SIDE = {"very_low": -1, "low": -1, "typical": 0, "high": 1, "very_high": 1}


def service_name(port: int) -> str:
    if port in SERVICES:
        return SERVICES[port]
    return "ephemeral/unregistered" if port >= 1024 else "other well-known"


def inspect_features(alert: dict, top_k: int = 6) -> dict:
    f = alert["features"]
    ranked = sorted(f.items(), key=lambda kv: abs(kv[1]["benign_pctl"] - 50), reverse=True)
    anomalies = [{"feature": k, "value": v["value"], "level": v["level"],
                  "benign_pctl": v["benign_pctl"]}
                 for k, v in ranked if v["level"] != "typical"][:top_k]
    fp, bp = f["fwd_packets"]["value"], f["bwd_packets"]["value"]
    fb, bb = f["fwd_bytes"]["value"], f["bwd_bytes"]["value"]
    derived = {
        "service": service_name(alert["dst_port"]),
        "fwd_to_bwd_packet_ratio": round(fp / max(bp, 1), 2),
        "payload_bytes_total": fb + bb,
        "no_payload": (fb + bb) == 0,
        "server_replied": bp > 0 and bb > 0,
        "very_short_flow": f["flow_duration_us"]["level"] in ("very_low",),
        "long_flow": f["flow_duration_us"]["level"] in ("high", "very_high"),
    }
    return {"top_anomalies": anomalies, "derived": derived}


def inspection_to_text(ins: dict) -> str:
    lines = ["Most unusual features (vs. benign reference):"]
    for a in ins["top_anomalies"]:
        lines.append(f"- {a['feature']}={a['value']} is {a['level']} (benign percentile {a['benign_pctl']})")
    if not ins["top_anomalies"]:
        lines.append("- none: every feature is in the typical benign range")
    d = ins["derived"]
    lines.append(f"Derived: service={d['service']}, fwd/bwd packet ratio={d['fwd_to_bwd_packet_ratio']}, "
                 f"payload bytes={d['payload_bytes_total']}, no_payload={d['no_payload']}, "
                 f"server_replied={d['server_replied']}, very_short_flow={d['very_short_flow']}, "
                 f"long_flow={d['long_flow']}")
    return "\n".join(lines)


def attack_lookup(families: list[str], notes: str = "", per_family: int = 1, extra: int = 1) -> list[dict]:
    """Return ATT&CK passages for candidate families (+ free-text search hits)."""
    seen, out = set(), []
    for fam in families:
        for tid in attack_kb.FAMILY_SEED.get(fam, [])[:per_family]:
            t = attack_kb.get_technique(tid)
            if t and tid not in seen:
                seen.add(tid)
                out.append({**t, "for_family": fam})
    if notes and extra:
        for t in attack_kb.search(notes, k=extra + len(seen)):
            if t["id"] not in seen and len(out) < len(families) * per_family + extra:
                seen.add(t["id"])
                out.append({**t, "for_family": "search"})
    return out


def evidence_check(answer: dict, alert: dict) -> dict:
    """Check each evidence claim {feature, level} against the alert.

    supported   : feature exists and the claimed level is on the same side
                  (low/very_low, typical, high/very_high) as the true level
    contradicted: feature exists but the claim points the other way
    unknown     : feature does not exist in the alert (hallucinated)
    Also flags label/evidence inconsistencies used for the self-check.
    """
    f = alert["features"]
    results = []
    for ev in answer.get("evidence", []) or []:
        feat = str(ev.get("feature", "")).strip()
        claim = str(ev.get("level", "")).strip()
        if feat == "dst_port":
            results.append({"feature": feat, "claim": claim, "status": "supported"})
            continue
        if feat not in f:
            results.append({"feature": feat, "claim": claim, "status": "unknown"})
            continue
        true = f[feat]["level"]
        ok = SIDE.get(claim, 99) == SIDE[true]
        results.append({"feature": feat, "claim": claim, "true_level": true,
                        "status": "supported" if ok else "contradicted"})
    n = len(results)
    sup = sum(r["status"] == "supported" for r in results)
    issues = [f"'{r['feature']}' was claimed {r['claim']} but is actually {r.get('true_level', 'NOT IN ALERT')}"
              for r in results if r["status"] != "supported"]
    fam = answer.get("attack_family")
    cls = answer.get("classification")
    if (cls == "benign") != (fam == "BENIGN"):
        issues.append(f"classification '{cls}' is inconsistent with attack_family '{fam}'")
    tech = str(answer.get("attack_technique", "none"))
    if fam == "BENIGN" and tech.lower() != "none":
        issues.append("a BENIGN verdict must use attack_technique 'none'")
    if fam != "BENIGN" and tech.lower() != "none" and attack_kb.get_technique(tech) is None:
        issues.append(f"technique {tech} does not exist in ATT&CK")
    if fam not in (None, "BENIGN") and tech.lower() != "none" and attack_kb.get_technique(tech) is not None \
            and not attack_kb.technique_ok(fam, tech):
        issues.append(f"technique {tech} is not a technique for the {fam} family; pick a technique that "
                      f"matches {fam} or change the family")
    if n == 0:
        issues.append("no evidence was cited")
    return {"n_claims": n, "n_supported": sup,
            "groundedness": (sup / n) if n else 0.0,
            "n_unknown_feature": sum(r["status"] == "unknown" for r in results),
            "n_contradicted": sum(r["status"] == "contradicted" for r in results),
            "claims": results, "issues": issues, "passed": not issues}
