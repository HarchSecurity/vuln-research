
# harch-vuln

> **Vulnerability research toolkit and specialist model**, derived from
> [HARCH-ZERO](https://github.com/HarchSecurity/model-zero).

`harch-vuln` supports the research workflow of Harch Security analysts:

- **CVE triage** — structure a raw NVD record into priority, affected
  surface and exploit-likelihood judgment.
- **Patch-diff analysis** — given the fixing commit of a public CVE, produce
  the root-cause analysis, the minimal detection signature and the
  mitigation for defenders.
- **Advisory drafting** — render a CNA-style advisory from the analysis.

## Authorization gate

Research modes differ by source:

| Mode | Data source | Gate |
| --- | --- | --- |
| `public-cve` | NVD / CVE.org public records | open — defensive analysis of published flaws |
| `engagement` | Authorized targets | requires the engagement reference from a signed scope |

`harch_vuln/authz.py` enforces the gate before any model call. Offensive
exploit development against third-party systems without authorization is out
of scope for this toolkit, by design.

## Install

```bash
pip install -e .
```

## Usage

```python
from harch_vuln.authz import AuthorizationGate, ResearchMode
from harch_vuln.sources.nvd import fetch_cve
from harch_vuln.triage import triage

gate = AuthorizationGate.default()                      # public-cve allowed
record = fetch_cve("CVE-2021-44228", offline=False)
result = gate.run(ResearchMode.PUBLIC_CVE, lambda: triage(record))
print(result.priority, result.summary)
```

Patch-diff analysis and advisory rendering work the same way — see
`harch_vuln/patch_diff.py` and `harch_vuln/advisory.py`.

## Components

| Module | Role |
| --- | --- |
| `sources/nvd.py` | NVD API client with on-disk caching + offline fixtures |
| `triage.py` | CVE record -> structured triage (priority, likelihood, summary) |
| `patch_diff.py` | fixing commit diff -> root cause + detection + mitigation |
| `advisory.py` | triage + analysis -> CNA-style markdown advisory |
| `authz.py` | authorization gate (`public-cve` vs `engagement`) |

## Evaluation

HarchSecBench `vuln_classify` (HarchSecurity/evals) tracks this specialist.
