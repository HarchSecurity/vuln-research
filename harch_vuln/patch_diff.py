
"""Patch-diff analysis for public fixing commits."""
from __future__ import annotations

import json
from dataclasses import dataclass

from .llm import call_model

PATCH_SYSTEM = (
    "You are harch-vuln analyzing the PUBLIC fixing commit of a disclosed "
    "vulnerability. Return STRICT JSON: "
    '{\"root_cause\": str, \"vulnerable_pattern\": str, '
    '"detection": str, "mitigation": str}. The detection field must be a '
    "defender-usable signature or test; never an exploit payload."
)


@dataclass
class PatchAnalysis:
    cve_id: str
    root_cause: str
    vulnerable_pattern: str
    detection: str
    mitigation: str


def analyze_patch(cve_id: str, diff_text: str) -> PatchAnalysis:
    raw = call_model(PATCH_SYSTEM, f"CVE: {cve_id}\n```diff\n{diff_text[:8000]}\n```")
    try:
        data = json.loads(raw)
    except Exception:
        data = {}
    return PatchAnalysis(
        cve_id=cve_id,
        root_cause=data.get("root_cause", "n/a (offline)"),
        vulnerable_pattern=data.get("vulnerable_pattern", "n/a (offline)"),
        detection=data.get("detection", "n/a (offline)"),
        mitigation=data.get("mitigation", "n/a (offline)"),
    )
