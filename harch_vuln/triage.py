
"""CVE triage: record -> structured, decision-ready summary."""
from __future__ import annotations

import json
from dataclasses import dataclass

from .llm import call_model

TRIAGE_SYSTEM = (
    "You are harch-vuln, the vulnerability-research specialist of Harch "
    "Security. For the given public CVE record, return STRICT JSON: "
    '{\"priority\": \"critical|high|medium|low\", '
    '"exploit_likelihood": \"high|medium|low\", '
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
SIGNALS = {
    "remote code execution": ("critical", "high"),
    "remote code execution (rce)": ("critical", "high"),
    "arbitrary code execution": ("critical", "high"),
    "sql injection": ("high", "medium"),
    "cross-site scripting": ("medium", "medium"),
    "denial of service": ("medium", "low"),
    "information disclosure": ("medium", "low"),
    "privilege escalation": ("high", "medium"),
}


def heuristic_triage(record: dict) -> TriageResult:
    text = " ".join(record.get("descriptions", [])).lower()
    for signal, (priority, likelihood) in SIGNALS.items():
        if signal in text:
            return TriageResult(record["id"], priority, likelihood,
                                text[:220] + "...",
                                "Patch to the latest fixed version; monitor "
                                "vendor advisories.")
    return TriageResult(record["id"], "medium", "low", text[:220] + "...",
                        "Track vendor advisories.")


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
