
"""NVD API client with caching and offline fixtures."""
from __future__ import annotations

import json
import os
import urllib.request

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CACHE_DIR = os.environ.get("HARCH_NVD_CACHE", ".nvd_cache")


def fetch_cve(cve_id: str, offline: bool = False) -> dict:
    """Return a normalized record for a CVE id (e.g. CVE-2021-44228)."""
    os.makedirs(CACHE_DIR, exist_ok=True)
    cache = os.path.join(CACHE_DIR, f"{cve_id}.json")
    if os.path.exists(cache):
        return json.load(open(cache))
    if offline:
        raise RuntimeError(f"offline mode and no cached record for {cve_id}")

    req = urllib.request.Request(f"{NVD_API}?cveId={cve_id}",
                                 headers={"User-Agent": "harch-vuln/0.1"})
    with urllib.request.urlopen(req, timeout=30) as r:
        data = json.loads(r.read())
    v0 = data["vulnerabilities"][0]["cve"]
    record = {
        "id": v0["id"],
        "descriptions": [d["value"] for d in v0.get("descriptions", [])
                         if d["lang"] == "en"],
        "cwes": [w["description"] for w in v0.get("weaknesses", [])
                 for w in w.get("description", []) if w["lang"] == "en"],
        "published": v0.get("published", ""),
        "references": [r["url"] for r in v0.get("references", [])][:10],
        # keep the metrics block so triage can read CVSS base scores
        "metrics": [v0.get("metrics", {})],
    }
    with open(cache, "w", encoding="utf-8") as f:
        json.dump(record, f, indent=2)
    return record
