

from harch_vuln.advisory import render_advisory
from harch_vuln.authz import AuthorizationError, AuthorizationGate, ResearchMode
from harch_vuln.patch_diff import analyze_patch
from harch_vuln.triage import heuristic_triage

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
