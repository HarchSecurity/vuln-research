
---
license: other
license_name: harch-security-proprietary-weights
license_link: https://harchsecurity.tech
base_model: harch-zero-v0.1
tags: [vulnerability, cve, security-research, advisory]
---

# Model card — harch-vuln-v0.1

## Intended use
Defensive vulnerability research: triage of public CVE records, root-cause
analysis of public fixing commits, detection/mitigation drafting, advisory
writing. Offensive reasoning only inside signed engagements via the
authorization gate.

## Out-of-scope use
Weaponizing public flaws against third parties; mass scanning; anything the
authorization gate refuses.

## Weights & access
The weights of this specialist model are **proprietary Harch Security
property** and are never published, mirrored or redistributed. The harness
in this repository is open tooling (Apache-2.0), but the model itself is
served only through Harch-operated protected endpoints
([HarchSecurity/infra](https://github.com/HarchSecurity/infra)) under the
HARCH-ZERO Model Access Agreement.

## Relation to HARCH-ZERO
LoRA adapter on HARCH-ZERO v0.1, trained on public CVE metadata, CWE
taxonomy, and curated public post-mortems (see HarchSecurity/datasets).

## Evaluation
HarchSecBench `vuln_classify` and `cwe_id`. Published per release.
