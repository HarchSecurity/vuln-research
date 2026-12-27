
---
license: apache-2.0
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

## Relation to HARCH-ZERO
LoRA adapter on HARCH-ZERO v0.1, trained on public CVE metadata, CWE
taxonomy, and curated public post-mortems (see HarchSecurity/datasets).

## Evaluation
HarchSecBench `vuln_classify` and `cwe_id`. Published per release.
