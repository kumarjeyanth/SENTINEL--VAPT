"""
modules/threat_intel.py — Phase 3 (part 2): Third-party reputation intelligence

Appends to: vuln-<target>.txt (same file exploit.py writes into)

Covers: VirusTotal domain reputation, AlienVault OTX threat pulses,
AbuseIPDB IP abuse confidence score, Shodan host exposure, and Censys
host exposure. All five degrade cleanly to a "skipped, not configured"
line if an API key/CLI login isn't set up.
"""

import requests

import config
from utils import run_tool, tool_available


def virustotal_lookup(domain, rw):
    rw.section("VIRUSTOTAL REPUTATION")
    if not config.VT_API_KEY:
        rw.line("[!] VT_API_KEY not set — skipping. See README for how to obtain a free key.")
        return
    headers = {"x-apikey": config.VT_API_KEY}
    url = f"https://www.virustotal.com/api/v3/domains/{domain}"
    try:
        resp = requests.get(url, headers=headers, timeout=config.HTTP_TIMEOUT)
        if resp.status_code == 200:
            data = resp.json().get("data", {}).get("attributes", {})
            stats = data.get("last_analysis_stats", {})
            rw.line(f"Malicious votes   : {stats.get('malicious', 0)}")
            rw.line(f"Suspicious votes  : {stats.get('suspicious', 0)}")
            rw.line(f"Harmless votes    : {stats.get('harmless', 0)}")
            rw.line(f"Reputation score  : {data.get('reputation', 'N/A')}")
        else:
            rw.line(f"[!] VirusTotal returned HTTP {resp.status_code}")
    except Exception as e:
        rw.line(f"[!] VirusTotal lookup failed: {e}")


def otx_lookup(domain, rw):
    rw.section("ALIENVAULT OTX THREAT PULSES")
    if not config.OTX_API_KEY:
        rw.line("[!] OTX_API_KEY not set — skipping. See README for how to obtain a free key.")
        return
    headers = {"X-OTX-API-KEY": config.OTX_API_KEY}
    url = f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/general"
    try:
        resp = requests.get(url, headers=headers, timeout=config.HTTP_TIMEOUT)
        if resp.status_code == 200:
            data = resp.json()
            pulse_count = data.get("pulse_info", {}).get("count", 0)
            rw.line(f"Related threat pulses: {pulse_count}")
            for pulse in data.get("pulse_info", {}).get("pulses", [])[:5]:
                rw.line(f"  - {pulse.get('name', 'unnamed')}")
        else:
            rw.line(f"[!] OTX returned HTTP {resp.status_code}")
    except Exception as e:
        rw.line(f"[!] OTX lookup failed: {e}")


def abuseipdb_lookup(ip, rw):
    rw.section("ABUSEIPDB REPUTATION")
    if not ip:
        rw.line("[!] No resolved IP available — skipping.")
        return
    if not config.ABUSEIPDB_API_KEY:
        rw.line("[!] ABUSEIPDB_API_KEY not set — skipping. See README for how to obtain a free key.")
        return
    headers = {"Key": config.ABUSEIPDB_API_KEY, "Accept": "application/json"}
    params = {"ipAddress": ip, "maxAgeInDays": 90}
    try:
        resp = requests.get(
            "https://api.abuseipdb.com/api/v2/check",
            headers=headers,
            params=params,
            timeout=config.HTTP_TIMEOUT,
        )
        if resp.status_code == 200:
            data = resp.json().get("data", {})
            rw.line(f"Abuse confidence score : {data.get('abuseConfidenceScore', 'N/A')}%")
            rw.line(f"Total reports          : {data.get('totalReports', 'N/A')}")
            rw.line(f"ISP                    : {data.get('isp', 'N/A')}")
            rw.line(f"Country                : {data.get('countryCode', 'N/A')}")
        else:
            rw.line(f"[!] AbuseIPDB returned HTTP {resp.status_code}")
    except Exception as e:
        rw.line(f"[!] AbuseIPDB lookup failed: {e}")


def shodan_lookup(ip, rw):
    rw.section("SHODAN HOST EXPOSURE (shodan CLI)")
    if not ip:
        rw.line("[!] No resolved IP available — skipping.")
        return
    if not tool_available("shodan"):
        rw.line(
            "[!] shodan CLI not installed — skipping.\n"
            "    Install with: pip install shodan --break-system-packages\n"
            "    Then authenticate once with: shodan init <YOUR_SHODAN_API_KEY>"
        )
        return
    ok, out = run_tool("shodan", ["host", ip], timeout=60)
    rw.line(out)


def censys_lookup(ip, rw):
    rw.section("CENSYS HOST EXPOSURE (censys CLI)")
    if not ip:
        rw.line("[!] No resolved IP available — skipping.")
        return
    if not tool_available("censys"):
        rw.line(
            "[!] censys CLI not installed — skipping.\n"
            "    Install with: pip install censys --break-system-packages\n"
            "    Then authenticate once with: censys config"
        )
        return
    ok, out = run_tool("censys", ["hosts", "view", ip], timeout=60)
    rw.line(out)


def run_threat_intel(target, ip, rw):
    virustotal_lookup(target, rw)
    otx_lookup(target, rw)
    abuseipdb_lookup(ip, rw)
    shodan_lookup(ip, rw)
    censys_lookup(ip, rw)
