"""
config.py — Centralized configuration for SENTINEL.

Edit the values below directly, OR export the equivalent environment
variables before running the tool (environment variables always win).
"""

import os

# ---------------------------------------------------------------------------
# API KEYS (all optional — every module degrades gracefully without them)
# ---------------------------------------------------------------------------

VT_API_KEY = os.environ.get("VT_API_KEY", "")
OTX_API_KEY = os.environ.get("OTX_API_KEY", "")
ABUSEIPDB_API_KEY = os.environ.get("ABUSEIPDB_API_KEY", "")
WPSCAN_API_KEY = os.environ.get("WPSCAN_API_KEY", "")

# NVD API key is optional but raises the public rate limit
# from 5 requests/30s to 50 requests/30s.
NVD_API_KEY = os.environ.get("NVD_API_KEY", "")

# ---------------------------------------------------------------------------
# NETWORK / TIMEOUT SETTINGS
# ---------------------------------------------------------------------------

HTTP_TIMEOUT = 15          # seconds, for all requests.* HTTP calls
SUBPROCESS_TIMEOUT = 600   # seconds, default ceiling for any external tool
NMAP_TIMING = "-T4"        # nmap timing template (T4 = fast, still reliable)

# ---------------------------------------------------------------------------
# EXTERNAL TOOL BINARY NAMES
# Override any of these if a tool is installed under a different name/path.
# ---------------------------------------------------------------------------

TOOLS = {
    "nmap": "nmap",
    "naabu": "naabu",
    "nikto": "nikto",
    "whatweb": "whatweb",
    "sslscan": "sslscan",
    "wafw00f": "wafw00f",
    "subfinder": "subfinder",
    "assetfinder": "assetfinder",
    "findomain": "findomain",
    "dnsx": "dnsx",
    "dig": "dig",
    "nslookup": "nslookup",
    "theharvester": "theHarvester",
    "nuclei": "nuclei",
    "wpscan": "wpscan",
    "ffuf": "ffuf",
    "katana": "katana",
    "gau": "gau",
    "gowitness": "gowitness",
    "dalfox": "dalfox",
    "sqlmap": "sqlmap",
    "searchsploit": "searchsploit",
    "shodan": "shodan",
    "censys": "censys",
}

# ---------------------------------------------------------------------------
# OUTPUT
# ---------------------------------------------------------------------------

DEFAULT_OUTPUT_DIR = "output"
