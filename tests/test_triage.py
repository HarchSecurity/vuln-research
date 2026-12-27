
"""Tests for CVE triage, authorization gate, patch analysis, advisory."""
from harch_vuln.advisory import render_advisory
from harch_vuln.authz import AuthorizationError, AuthorizationGate, ResearchMode
from harch_vuln.patch_diff import analyze_patch
from harch_vuln.triage import (
    _extract_cvss_score,
    _priority_from_score,
    heuristic_triage,
)

RECORD = {
    "id": "CVE-2021-44228",
    "descriptions": ["The Apache Log4j2 library is vulnerable to Remote Code "
                     "Execution via JNDI lookup substitution."],
    "cwes": ["CWE-502 Deserialization of Untrusted Data"],
    "published": "2021-12-10",
    "references": ["https://logging.apache.org/log4j/2.x/security.html"],
}


def test_heuristic_triage_rce_is_critical():
    t = heuristic_triage(RECORD)
    assert t.priority == "critical"
    assert t.exploit_likelihood == "high"


# ---------------------------------------------------------------- CVSS-aware

def test_cvss_score_extracted_from_nvd_metrics():
    rec = dict(RECORD)
    rec["metrics"] = [{
        "cvssMetricV31": [{
            "cvssData": {"baseScore": 9.8},
            "type": "Primary",
        }]
    }]
    assert _extract_cvss_score(rec) == 9.8


def test_cvss_score_flat_field():
    assert _extract_cvss_score({"cvss": 7.5}) == 7.5


def test_priority_bands_from_score():
    assert _priority_from_score(9.8) == "critical"
    assert _priority_from_score(7.5) == "high"
    assert _priority_from_score(5.3) == "medium"
    assert _priority_from_score(2.1) == "low"


def test_high_cvss_raises_priority():
    rec = {
        "id": "CVE-2020-0001",
        "descriptions": ["A weakness in a component."],
        "cwes": [],
        "cvss": 9.1,
    }
    t = heuristic_triage(rec)
    assert t.priority == "critical"


def test_kev_flag_forces_high_likelihood():
    rec = {
        "id": "CVE-2021-44228",
        "descriptions": ["A weakness."],
        "cwes": [],
        "cvss": 10.0,
        "kev": True,
    }
    t = heuristic_triage(rec)
    assert t.exploit_likelihood == "high"
    assert t.priority == "critical"


def test_cwe_weighting_without_keywords():
    rec = {
        "id": "CVE-2022-0001",
        "descriptions": ["An issue was found in a library."],
        "cwes": ["CWE-89 SQL Injection"],
    }
    t = heuristic_triage(rec)
    assert t.priority == "high"


def test_medium_cvss_does_not_lower_keyword_priority():
    # keyword says high (SQLi), CVSS says medium -> stays high
    rec = {
        "id": "CVE-2022-0002",
        "descriptions": ["sql injection in the admin panel"],
        "cwes": ["CWE-89"],
        "cvss": 5.0,
    }
    t = heuristic_triage(rec)
    assert t.priority == "high"


def test_auth_bypass_is_critical():
    rec = {
        "id": "CVE-2023-0001",
        "descriptions": ["authentication bypass allows admin access"],
        "cwes": ["CWE-287"],
    }
    t = heuristic_triage(rec)
    assert t.priority == "critical"


def test_low_signal_stays_medium_low():
    rec = {
        "id": "CVE-2023-0002",
        "descriptions": ["minor information disclosure of a version string"],
        "cwes": ["CWE-200"],
    }
    t = heuristic_triage(rec)
    assert t.priority == "medium"
    assert t.exploit_likelihood == "low"


# ---------------------------------------------------------------- authz gate

def test_gate_public_cve_allowed_by_default():
    gate = AuthorizationGate.default()
    gate.check(ResearchMode.PUBLIC_CVE)
    out = gate.run(ResearchMode.PUBLIC_CVE, lambda: "ok")
    assert out == "ok"


def test_gate_engagement_requires_registered_ref():
    gate = AuthorizationGate(engagement_refs=("SOW-1",))
    gate.check(ResearchMode.ENGAGEMENT, "SOW-1")
    try:
        gate.check(ResearchMode.ENGAGEMENT, "SOW-999")
    except AuthorizationError:
        pass
    else:
        raise AssertionError("expected AuthorizationError")


def test_gate_engagement_requires_ref():
    gate = AuthorizationGate.default()
    try:
        gate.check(ResearchMode.ENGAGEMENT)
    except AuthorizationError:
        pass
    else:
        raise AssertionError("expected AuthorizationError")


# ---------------------------------------------------------------- patch + advisory

def test_offline_patch_analysis_falls_back():
    a = analyze_patch("CVE-2021-44228", "diff --git a/x b/x")
    assert a.cve_id == "CVE-2021-44228"
    assert "offline" in a.root_cause


def test_advisory_renders():
    t = heuristic_triage(RECORD)
    a = analyze_patch(RECORD["id"], "")
    md = render_advisory(RECORD, t, a)
    assert "CVE-2021-44228" in md
    assert "critical" in md


# ------------------------------------------------- word-boundary precision

def test_rce_substring_not_matched():
    # "resource"/"source"/"force" contain "rce" but are not RCE
    rec = {"id": "CVE-2026-0001",
           "descriptions": ["A resource exhaustion issue in the commerce "
                            "module allows denial of service."],
           "cwes": [], "cvss": 5.3}
    t = heuristic_triage(rec)
    assert t.priority == "medium"          # DoS band, not critical
    assert t.exploit_likelihood == "low"


def test_standalone_rce_abbreviation_matched():
    rec = {"id": "CVE-2026-0002",
           "descriptions": ["Unauthenticated RCE in the gateway component."],
           "cwes": []}
    t = heuristic_triage(rec)
    assert t.priority == "critical"
    assert t.exploit_likelihood == "high"


def test_source_phrase_no_false_positive():
    rec = {"id": "CVE-2026-0003",
           "descriptions": ["An open source driver leaks kernel memory "
                            "addresses to userspace."],
           "cwes": []}
    t = heuristic_triage(rec)
    assert t.priority in ("medium", "low")  # info disclosure band


def test_multiword_signals_still_match():
    # multiword signals never had the substring problem; guard regression
    rec = {"id": "CVE-2026-0004",
           "descriptions": ["SQL injection in the admin panel."],
           "cwes": []}
    t = heuristic_triage(rec)
    assert t.priority == "high"
