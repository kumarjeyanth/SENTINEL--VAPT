"""
modules/cti.py — Phase 4: Open-source CTI correlation

Reads:  vuln-<target>.txt   (the report produced by Phase 3)
Writes: CTI-<target>.txt

Every CVE discovered earlier in the pipeline is cross-checked against:
  - the public NVD API, for CVSS severity + a short description
  - CISA's Known Exploited Vulnerabilities (KEV) catalog, to flag
    anything that is confirmed to be actively exploited in the wild

Neither source requires an API key.
"""

import re
import time

import requests

import config

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}")
NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_API = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def extract_cves_from_file(path):
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        text = f.read()
    return sorted(set(CVE_RE.findall(text)))


def fetch_kev_catalog(rw):
    try:
        resp = requests.get(KEV_API, timeout=config.HTTP_TIMEOUT)
        if resp.ok:
            data = resp.json()
            return {v["cveID"] for v in data.get("vulnerabilities", [])}
    except Exception as e:
        rw.line(f"[!] Could not fetch CISA KEV catalog: {e}")
    return set()


def nvd_lookup(cve_id, rw):
    headers = {"apiKey": config.NVD_API_KEY} if config.NVD_API_KEY else {}
    try:
        resp = requests.get(
            NVD_API, params={"cveId": cve_id}, headers=headers, timeout=config.HTTP_TIMEOUT
        )
        if resp.status_code != 200:
            rw.line(f"  [!] NVD returned HTTP {resp.status_code} for {cve_id}")
            return None
        vulns = resp.json().get("vulnerabilities", [])
        if not vulns:
            rw.line(f"  [!] No NVD record found for {cve_id}")
            return None
        cve_data = vulns[0]["cve"]
        metrics = cve_data.get("metrics", {})
        severity, score = "N/A", "N/A"
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if key in metrics:
                m = metrics[key][0]["cvssData"]
                severity = metrics[key][0].get("baseSeverity", m.get("baseSeverity", "N/A"))
                score = m.get("baseScore", "N/A")
                break
        desc = ""
        for d in cve_data.get("descriptions", []):
            if d.get("lang") == "en":
                desc = d.get("value", "")
                break
        return {"severity": severity, "score": score, "desc": desc}
    except Exception as e:
        rw.line(f"  [!] NVD lookup failed for {cve_id}: {e}")
        return None


def run_cti_correlation(target, vuln_report_path, rw):
    rw.section("CVE INVENTORY")
    cves = extract_cves_from_file(vuln_report_path)
    if not cves:
        rw.line("[!] No CVEs found in the vulnerability report — nothing to correlate.")
        return
    for cve in cves:
        rw.line(cve)

    kev_set = fetch_kev_catalog(rw)

    rw.section("CISA KNOWN EXPLOITED VULNERABILITIES (KEV) CHECK")
    for cve in cves:
        flag = (
            "[ACTIVE] Listed in CISA KEV — actively exploited in the wild"
            if cve in kev_set
            else "Not currently listed in CISA KEV"
        )
        rw.line(f"{cve:<18} : {flag}")

    rw.section("CVE DETAIL & CVSS SEVERITY (NVD)")
    for cve in cves:
        rw.line(f"\n{cve}")
        result = nvd_lookup(cve, rw)
        if result:
            rw.line(f"  Severity     : {result['severity']}")
            rw.line(f"  CVSS Score   : {result['score']}")
            rw.line(f"  Description  : {result['desc'][:300]}")
        time.sleep(1.2 if not config.NVD_API_KEY else 0.2)  # respect NVD's public rate limits
