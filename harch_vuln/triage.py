
"""CVE triage: record -> structured, decision-ready summary.

Two layers:
  1. deterministic heuristics (offline, CI) — CVSS-aware keyword families,
     CWE weighting, exploited-in-the-wild / CISA-KEV flags;
  2. model triage via call_model, with the heuristic layer as fallback.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass

from .llm import call_model

TRIAGE_SYSTEM = (
    "You are harch-vuln, the vulnerability-research specialist of Harch "
    "Security. For the given public CVE record, return STRICT JSON: "
    '{"priority": "critical|high|medium|low", '
    '"exploit_likelihood": "high|medium|low", '
    '"affected_summary": str, "defender_action": str}. '
    "Base judgments only on the record; say so when evidence is missing."
)


@dataclass
class TriageResult:
    cve_id: str
    priority: str
    exploit_likelihood: str
    affected_summary: str
    defender_action: str


# Deterministic heuristics used offline / as model fallback.
# (keyword family -> (priority bump, exploit likelihood))
SIGNALS = {
    "remote code execution": ("critical", "high"),
    "remote code execution (rce)": ("critical", "high"),
    "arbitrary code execution": ("critical", "high"),
    "rce": ("critical", "high"),
    "unauthenticated": ("high", "high"),
    "sql injection": ("high", "medium"),
    "cross-site scripting": ("medium", "medium"),
    "denial of service": ("medium", "low"),
    "information disclosure": ("medium", "low"),
    "privilege escalation": ("high", "medium"),
    "authentication bypass": ("critical", "high"),
    "directory traversal": ("high", "medium"),
    "deserialization of untrusted": ("critical", "high"),
    "use after free": ("high", "medium"),
    "heap overflow": ("high", "high"),
    "buffer overflow": ("high", "medium"),
}

# Substring matching is a false-positive machine: "rce" alone matches
# "resource", "source", "force", "commerce". Every signal is compiled to
# a word-bounded regex so "rce" only matches the standalone abbreviation.
_SIGNAL_RES = tuple(
    (re.compile(rf"\b{re.escape(signal)}\b", re.I), verdict)
    for signal, verdict in SIGNALS.items()
)

# CWE ids that map to high-impact families even without a keyword hit.
CWE_WEIGHT = {
    "CWE-78": ("high", "medium"),     # OS command injection
    "CWE-79": ("medium", "medium"),   # XSS
    "CWE-89": ("high", "medium"),     # SQLi
    "CWE-22": ("high", "medium"),     # path traversal
    "CWE-502": ("critical", "high"),  # deserialization
    "CWE-787": ("high", "high"),      # out-of-bounds write
    "CWE-416": ("high", "medium"),    # UAF
    "CWE-190": ("high", "medium"),    # integer overflow
    "CWE-798": ("medium", "low"),     # hardcoded creds
    "CWE-200": ("medium", "low"),     # info exposure
    "CWE-287": ("critical", "high"),  # auth bypass
    "CWE-918": ("high", "medium"),    # SSRF
}

PRIORITY_RANK = {"critical": 3, "high": 2, "medium": 1, "low": 0}
LIKELIHOOD_RANK = {"high": 2, "medium": 1, "low": 0}


def _max(a: str, b: str, rank: dict) -> str:
    return a if rank[a] >= rank[b] else b


def _extract_cvss_score(record: dict) -> float | None:
    """Pull the highest CVSS base score from an NVD-style record."""
    best = None
    for m in record.get("metrics", []):
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            for entry in m.get(key, []) if isinstance(m, dict) else []:
                s = entry.get("cvssData", {}).get("baseScore")
                if s is not None and (best is None or s > best):
                    best = float(s)
    # also accept the flat normalized form {"cvss": 9.8}
    flat = record.get("cvss")
    if isinstance(flat, (int, float)) and (best is None or flat > best):
        best = float(flat)
    return best


def _priority_from_score(score: float) -> str:
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low"


def heuristic_triage(record: dict) -> TriageResult:
    text = " ".join(record.get("descriptions", [])).lower()
    cwes = " ".join(record.get("cwes", [])).upper()

    priority, likelihood = "medium", "low"
    for signal_re, (p, lk) in _SIGNAL_RES:
        if signal_re.search(text):
            priority = _max(priority, p, PRIORITY_RANK)
            likelihood = _max(likelihood, lk, LIKELIHOOD_RANK)
    for cwe_id, (p, lk) in CWE_WEIGHT.items():
        if cwe_id in cwes:
            priority = _max(priority, p, PRIORITY_RANK)
            likelihood = _max(likelihood, lk, LIKELIHOOD_RANK)

    # CVSS score overrides upward when higher than keyword judgment
    score = _extract_cvss_score(record)
    if score is not None:
        p = _priority_from_score(score)
        priority = _max(priority, p, PRIORITY_RANK)
        # exploited-in-the-wild flag straight to the top
        if record.get("kev") or record.get("exploited"):
            likelihood = "high"
            priority = "critical" if score >= 7.0 else _max(priority, "high",
                                                            PRIORITY_RANK)

    if record.get("kev") or record.get("exploited"):
        likelihood = "high"

    summary = text[:220] + "..." if len(text) > 220 else text
    action = ("Patch to the latest fixed version; monitor vendor advisories."
              if priority in ("critical", "high")
              else "Track vendor advisories.")
    return TriageResult(record["id"], priority, likelihood, summary, action)


def triage(record: dict) -> TriageResult:
    raw = call_model(TRIAGE_SYSTEM, json.dumps(record))
    try:
        data = json.loads(raw)
        return TriageResult(
            cve_id=record["id"],
            priority=data["priority"],
            exploit_likelihood=data["exploit_likelihood"],
            affected_summary=data["affected_summary"],
            defender_action=data["defender_action"],
        )
    except Exception:
        return heuristic_triage(record)
