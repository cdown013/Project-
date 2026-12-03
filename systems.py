"""The two systems being compared.

BASELINE  - one LLM call: alert -> answer JSON.
AGENT     - same LLM, ReAct-style loop with tools (Yao et al., 2023):
            Thought 1  : LLM reads alert + feature-inspection tool output and
                         proposes 2-3 candidate families + search terms
            Act        : attack_lookup tool retrieves ATT&CK passages
            Thought 2  : LLM decides, citing features and a retrieved technique
            Act/Check  : evidence_check tool verifies every claim; if it fails,
                         one revision call receives the list of problems.
The agent's pre-check ("draft") answer is stored, which gives the
"agent without self-check" ablation for free.
"""
from . import tools
from .alerts import alert_to_text
from .config import LLM
from .llm import ANSWER_SCHEMA, CANDIDATE_SCHEMA

FAMILY_GUIDE = """Attack families (choose exactly one):
- BENIGN: normal traffic.
- DoS: a single attacker exhausting a web/service (HTTP floods, slow-rate attacks that hold connections open).
- DDoS: many hosts flooding one target at the same time.
- PortScan: probing many ports/services to discover what is open, usually tiny flows with little or no payload.
- BruteForce: repeated login attempts against an authentication service such as FTP or SSH.
- WebAttack: malicious HTTP requests against a web application (login brute force, XSS, SQL injection).
- Bot: an infected host talking to a command-and-control server."""

OUTPUT_RULES = """Return ONLY a JSON object with these fields:
- classification: "benign" or "malicious"
- attack_family: one of BENIGN, DoS, DDoS, PortScan, BruteForce, WebAttack, Bot
- attack_technique: the MITRE ATT&CK technique ID (e.g. "T1110"), or "none" if benign
- confidence: number between 0 and 1
- evidence: 1-4 items {"feature": <exact feature name from the alert>, "level": <its level>}
- explanation: at most two sentences that only mention facts present in the alert
Cite only features that appear in the alert and copy their level exactly."""

SYSTEM = ("You are a Tier-1 SOC analyst triaging network-flow alerts from an intrusion-detection "
          "sensor. Each alert describes ONE bidirectional network flow. Levels compare each value "
          "with normal benign traffic on the same network.\n\n" + FAMILY_GUIDE + "\n\n" + OUTPUT_RULES)


def run_baseline(llm, alert: dict) -> dict:
    user = "Triage this alert.\n\n" + alert_to_text(alert)
    r = llm.chat(SYSTEM, user, ANSWER_SCHEMA, LLM["max_tokens_baseline"])
    return {"system": "baseline", "alert_id": alert["alert_id"], "final": r["parsed"],
            "calls": [r], "steps": ["answer"]}


def run_agent(llm, alert: dict, use_retrieval=True, use_check=True) -> dict:
    trace, calls = [], []
    alert_txt = alert_to_text(alert)

    # Tool 1: feature inspection --------------------------------------------
    ins = tools.inspect_features(alert)
    ins_txt = tools.inspection_to_text(ins)
    trace.append({"step": "inspect_features", "output": ins})

    # Thought 1: candidate hypotheses ----------------------------------------
    context = f"{alert_txt}\n\nFEATURE INSPECTION TOOL:\n{ins_txt}"   # shared prefix -> KV-cache reuse
    user1 = (context + "\n\nSTEP 1: list the 2-3 most plausible attack families (BENIGN allowed) and a few "
             "search terms describing the observed behaviour. Return JSON "
             "{\"candidates\": [...], \"search_terms\": \"...\"}.")
    r1 = llm.chat(SYSTEM, user1, CANDIDATE_SCHEMA, 60)
    calls.append(r1)
    cand = (r1["parsed"] or {}).get("candidates") or ["BENIGN", "DoS"]
    terms = (r1["parsed"] or {}).get("search_terms", "")
    trace.append({"step": "hypothesize", "output": r1["parsed"]})

    # Tool 2: ATT&CK retrieval ------------------------------------------------
    kb_txt = ""
    if use_retrieval:
        hits = tools.attack_lookup([c for c in cand if c != "BENIGN"], terms)
        trace.append({"step": "attack_lookup", "output": [h["id"] for h in hits]})
        from .attack_kb import passage
        kb_txt = "\n\nATT&CK LOOKUP TOOL (retrieved techniques):\n" + "\n".join(passage(h) for h in hits)

    # Thought 2: decision -----------------------------------------------------
    user2 = (context + kb_txt + "\n\nSTEP 2: candidate families from step 1: " + ", ".join(cand) + ". "
             "Compare the candidates against the evidence, pick the best one, and when malicious use the "
             "retrieved ATT&CK technique ID that matches the chosen family. The explanation must agree "
             "with the chosen family.")
    r2 = llm.chat(SYSTEM, user2, ANSWER_SCHEMA, LLM["max_tokens_agent"])
    calls.append(r2)
    draft = r2["parsed"]
    trace.append({"step": "decide", "output": draft})
    final = draft

    # Tool 3: evidence check + one revision -----------------------------------
    if use_check and draft is not None:
        chk = tools.evidence_check(draft, alert)
        trace.append({"step": "evidence_check", "output": {k: chk[k] for k in ("passed", "issues")}})
        if not chk["passed"]:
            user3 = (user2 + "\n\nYour previous answer was:\n" + r2["text"] +
                     "\n\nEVIDENCE CHECK TOOL found these problems:\n- " + "\n- ".join(chk["issues"]) +
                     "\nRevise the answer so that every cited feature and level matches the alert exactly. "
                     "Change the verdict only if the corrected evidence no longer supports it.")
            r3 = llm.chat(SYSTEM, user3, ANSWER_SCHEMA, LLM["max_tokens_agent"])
            calls.append(r3)
            if r3["parsed"] is not None:
                final = r3["parsed"]
            trace.append({"step": "revise", "output": r3["parsed"]})

    return {"system": "agent", "alert_id": alert["alert_id"], "final": final, "draft": draft,
            "calls": calls, "trace": trace, "steps": [t["step"] for t in trace]}
