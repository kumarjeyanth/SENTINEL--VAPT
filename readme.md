<div align="center">

# 🛡️ SENTINEL

### Automated VAPT + Threat Intelligence Correlation Framework

*A single-pipeline Python tool that takes a target domain or IP and runs it through four chained phases — recon, active scanning, exploit-database correlation, and CTI enrichment — printing live progress to your terminal while persisting everything to four clean report files.*

![Python](https://img.shields.io/badge/Python-3.x-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Nmap](https://img.shields.io/badge/Nmap-Core%20Engine-000000?style=for-the-badge&logo=nmap&logoColor=white)
![Nuclei](https://img.shields.io/badge/Nuclei-Vuln%20Scan-DA0000?style=for-the-badge)
![ExploitDB](https://img.shields.io/badge/ExploitDB-Correlation-red?style=for-the-badge)
![NVD](https://img.shields.io/badge/NVD-CVSS%20Lookup-blue?style=for-the-badge)
![CISA KEV](https://img.shields.io/badge/CISA-KEV%20Catalog-1F1E37?style=for-the-badge)
![Linux](https://img.shields.io/badge/Linux-Only-FCC624?style=for-the-badge&logo=linux&logoColor=black)

</div>

```
 ███████╗███████╗███╗   ██╗████████╗██╗███╗   ██╗███████╗██╗
 ██╔════╝██╔════╝████╗  ██║╚══██╔══╝██║████╗  ██║██╔════╝██║
 ███████╗█████╗  ██╔██╗ ██║   ██║   ██║██╔██╗ ██║█████╗  ██║
 ╚════██║██╔══╝  ██║╚██╗██║   ██║   ██║██║╚██╗██║██╔══╝  ██║
 ███████║███████╗██║ ╚████║   ██║   ██║██║ ╚████║███████╗███████╗
 ╚══════╝╚══════╝╚═╝  ╚═══╝   ╚═╝   ╚═╝╚═╝  ╚═══╝╚══════╝╚══════╝
```

> ⚠️ **Legal notice**
>
> Only run SENTINEL against systems you own or have explicit written authorization to test.
>
> Unauthorized scanning is illegal in most jurisdictions and may violate the Computer Fraud and Abuse Act (US), the Computer Misuse Act (UK), or equivalent laws elsewhere.

---

## 📖 1. Pipeline Overview

| Phase | Module | Output File | What Happens |
| :---: | :--- | :--- | :--- |
| 1️⃣ Info Gathering | `modules/recon.py` | `info-<target>.txt` | IP resolution, **live/valid subdomain enumeration** (crt.sh + Subfinder + Assetfinder + Findomain, DNS-validated with dnsx), authoritative name servers, WAF detection, WhatWeb, Nikto, SSL/TLS certificate + cipher analysis, TheHarvester |
| 2️⃣ Active Scanning | `modules/scanning.py` | `scan-<target>.txt` | Full Nmap service/version scan, Naabu fast port sweep, **targeted NSE vuln scripts run against each specific open port found**, Nuclei template scan, WPScan, URL crawling (Katana + Gau), ffuf directory fuzzing, Gowitness screenshots, Dalfox XSS, optional SQLMap |
| 3️⃣ Exploit Correlation | `modules/exploit.py` + `modules/threat_intel.py` | `vuln-<target>.txt` | `searchsploit`/ExploitDB lookups for every service+version and every CVE found, plus VirusTotal / AlienVault OTX / AbuseIPDB reputation checks, plus **Shodan and Censys host exposure lookups** for full internet-wide visibility on the target IP |
| 4️⃣ CTI Correlation | `modules/cti.py` | `CTI-<target>.txt` | Every CVE discovered is cross-checked against the public **NVD** API for CVSS severity and against **CISA's Known Exploited Vulnerabilities (KEV)** catalog |

Every single step **prints to the terminal live** and **appends to its file** at the same time — there is no separate "generate report" step, the report builds itself as the scan runs.

---

## 🧩 2. Installation

### 2.1 Python Dependencies

```bash
pip install -r requirements.txt --break-system-packages
```

<br>

### 2.2 External Tools

SENTINEL auto-skips any tool that isn't installed, printing a clear warning instead of crashing, so you can install only what you need.

**Debian / Ubuntu / Kali:**

```bash
sudo apt update

sudo apt install -y nmap nikto whatweb sslscan dnsutils ruby-full exploitdb wafw00f
```

**Go-based tools** (Subfinder, Assetfinder, Findomain, dnsx, Naabu, Nuclei, Katana, ffuf, Gowitness, Dalfox) — install via `go install`, or grab prebuilt binaries from each project's GitHub Releases page and place them on your `PATH`.

**WPScan:**

```bash
sudo gem install wpscan
```

**Shodan CLI & Censys CLI** (internet-wide host exposure visibility):

```bash
pip install shodan censys --break-system-packages

shodan init <YOUR_SHODAN_API_KEY>      # free account: https://account.shodan.io/register

censys config                          # free account: https://censys.io/register
```

**SearchSploit** (ExploitDB) — if not packaged for your distro:

```bash
sudo git clone https://github.com/offensive-security/exploitdb /opt/exploitdb

sudo ln -sf /opt/exploitdb/searchsploit /usr/local/bin/searchsploit
```

<br>

### 🗂️ 2.3 Tool Reference Table

| Tool | Used For | Required? |
| :--- | :--- | :---: |
| 🧭 `nmap` | Port/service/version scan + targeted NSE vuln scripts | **Strongly recommended** |
| 🔎 `subfinder` / `assetfinder` / `findomain` | Passive subdomain enumeration | Optional |
| 🌐 `dnsx` | Bulk DNS validation of discovered subdomains | Optional |
| 🕵️ `nikto` | Web server misconfig/vuln scan | Optional |
| 🧬 `whatweb` | Web technology fingerprinting | Optional |
| 🔐 `sslscan` | Deep TLS cipher enumeration | Optional |
| 🧱 `wafw00f` | WAF detection | Optional |
| ⚡ `naabu` | Fast port discovery | Optional |
| 🎯 `nuclei` | Template-based vulnerability scanning | Optional |
| 📰 `wpscan` | WordPress-specific vulnerability scan | Optional |
| 🕷️ `katana` / `gau` | Live crawling + historic URL discovery | Optional |
| 📁 `ffuf` | Directory/content fuzzing | Optional |
| 📸 `gowitness` | Website screenshot capture | Optional |
| 💉 `dalfox` | XSS scanning | Optional |
| 💣 `sqlmap` | SQL injection testing (off by default) | Optional |
| 💥 `searchsploit` | Offline ExploitDB correlation | Optional but recommended |
| 🌾 `theHarvester` | Email/host OSINT tied to the domain | Optional |
| 🛰️ `shodan` CLI | Internet-wide host exposure visibility | Optional but recommended |
| 🛰️ `censys` CLI | Second independent host exposure source | Optional but recommended |

<br>

> 📄 **See [`TOOLS.txt`](./TOOLS.txt)** for a full breakdown of every tool considered for this project — including ones intentionally left manual or as future upgrades — with the reasoning behind each decision.

<br>

### 🔑 2.4 Getting Your API Keys (all optional, all free-tier)

**Nothing here is mandatory.** Every module checks for its key/login first — if it's missing, that section prints `[!] ... not set — skipping` and the rest of the pipeline keeps going. But for full visibility, here is exactly where to get each one.

<br>

**① VirusTotal — domain/IP reputation**

1. Go to https://www.virustotal.com/gui/join-us and create a free account.
2. Log in, click your profile icon (top right) → **API Key**.
3. Copy the key shown there.

<br>

**② AlienVault OTX — threat pulse correlation**

1. Go to https://otx.alienvault.com/ and create a free account.
2. Log in, click your profile icon (top right) → **Settings**.
3. Your **OTX Key** is shown on that page — copy it.

<br>

**③ AbuseIPDB — IP abuse confidence score**

1. Go to https://www.abuseipdb.com/register and create a free account.
2. Log in, go to **Account** → **API** (https://www.abuseipdb.com/account/api).
3. Click **Create Key**, then copy it.

<br>

**④ WPScan — raises the WordPress vulnerability database rate limit**

1. Go to https://wpscan.com/register and create a free account.
2. Log in, go to **Profile** (https://wpscan.com/profile).
3. Your **API Token** is shown there — copy it.
4. Free tier gives 25 requests/day, which is enough for occasional scans.

<br>

**⑤ NVD — raises the CVE/CVSS lookup rate limit (Phase 4)**

1. Go to https://nvd.nist.gov/developers/request-an-api-key and fill the short form (just an email).
2. The key is emailed to you within a few minutes.
3. This one only matters if you're scanning targets with a lot of CVEs — without it you get 5 requests/30s (SENTINEL already paces itself to respect this); with it you get 50 requests/30s.

<br>

**⑥ Shodan — internet-wide host exposure data**

1. Go to https://account.shodan.io/register and create a free account.
2. Log in, your **API Key** is shown right on your account page (https://account.shodan.io/).
3. Unlike the keys above, this is **not** set as an environment variable — instead, run this once in your terminal:
   ```bash
   shodan init <YOUR_SHODAN_API_KEY>
   ```
4. The Shodan CLI stores it locally after that; SENTINEL just calls `shodan host <ip>` and it works automatically from then on.

<br>

**⑦ Censys — second independent host exposure source**

1. Go to https://search.censys.io/register and create a free account.
2. Log in, go to **Account** → **API** to find your **API ID** and **Secret**.
3. Same as Shodan, this is set up once via the CLI itself, not an environment variable:
   ```bash
   censys config
   ```
   (it will interactively prompt you for the API ID and Secret, then store them locally.)
4. SENTINEL then calls `censys hosts view <ip>` automatically from then on.

<br>

### Plugging in keys ① – ⑤ (environment variables)

Export these in your shell (add them to `~/.bashrc` or `~/.zshrc` to make them permanent), or edit `config.py` directly and paste the values in:

```bash
export VT_API_KEY="..."          # from step ①

export OTX_API_KEY="..."         # from step ②

export ABUSEIPDB_API_KEY="..."   # from step ③

export WPSCAN_API_KEY="..."      # from step ④

export NVD_API_KEY="..."         # from step ⑤
```

Keys ⑥ and ⑦ (Shodan, Censys) are **not** environment variables — they're configured once via `shodan init` and `censys config` as shown above, and SENTINEL picks them up automatically through the CLI tools themselves.

> ℹ️ The **CISA KEV catalog** lookup in Phase 4 never needs a key of any kind — it's a public JSON feed.

---

## 🚀 3. Usage

```bash
python3 sentinel.py --help
```

```
usage: sentinel [-h] [-t TARGET] [-o OUTPUT_DIR] [--only ONLY] [--skip-cti]
                [--skip-threat-intel] [--enable-sqlmap] [--wordlist WORDLIST]
                [-v]

  -t, --target          Target domain or IP address to assess (required)
  -o, --output-dir      Directory to write the 4 output report files into
  --only PHASES         Run only specific phases: info,scan,exploit,cti
  --skip-cti            Skip the final NVD/CISA KEV correlation phase
  --skip-threat-intel   Skip VirusTotal/OTX/AbuseIPDB reputation lookups
  --enable-sqlmap       Enable the SQLMap injection test (off by default)
  --wordlist            Custom wordlist path for ffuf directory fuzzing
  -v, --version         Print version and exit
```

<br>

### 💡 Examples

```bash
# Full pipeline, default output dir
python3 sentinel.py -t example.com

# Custom output directory
python3 sentinel.py -t example.com -o /tmp/results

# Just recon + scanning, skip exploit/CTI phases
python3 sentinel.py -t example.com --only info,scan

# IP target, no CTI correlation
python3 sentinel.py -t 192.168.1.10 --skip-cti

# Include the intrusive SQLMap test with a custom fuzzing wordlist
python3 sentinel.py -t example.com --enable-sqlmap --wordlist /usr/share/wordlists/dirb/big.txt
```

Typing the command incorrectly (missing `-t`, an unknown flag, etc.) or running `-h`/`--help` both print the full banner + usage block — never a bare Python traceback.

---

## 📂 4. Output Files

Running `sentinel.py -t example.com` produces, in the output directory:

```
info-example.com.txt   <- Phase 1: info gathering
scan-example.com.txt   <- Phase 2: active scan results
vuln-example.com.txt   <- Phase 3: ExploitDB + reputation data
CTI-example.com.txt    <- Phase 4: NVD severity + CISA KEV correlation
screenshots/            <- Phase 2: Gowitness website screenshots
```

Each file is organized into clearly delimited sections (`---- SECTION NAME ----`) so they stay readable even when several thousand lines long.

---

## 🏗️ 5. Project Layout

```
sentinel/
├── sentinel.py              # CLI entry point / pipeline orchestrator
├── config.py                # API keys, timeouts, tool binary names
├── utils.py                 # banner, dual print+file logging, safe subprocess runner
├── requirements.txt
├── TOOLS.txt                 # full analysis of every candidate tool considered
├── modules/
│   ├── recon.py               # Phase 1 + base nmap scan
│   ├── scanning.py            # Phase 2: targeted port scans, crawling, fuzzing, XSS
│   ├── exploit.py             # Phase 3: searchsploit/ExploitDB + CVE extraction
│   ├── threat_intel.py        # Phase 3: VirusTotal / OTX / AbuseIPDB
│   └── cti.py                 # Phase 4: NVD + CISA KEV correlation
└── output/                    # generated report files land here
```

---

## 🔧 6. Extending It

- Add OpenVAS or Wapiti as a deeper alternative to Nuclei/Nikto in `modules/scanning.py`.

- Add Amass as an optional "deep mode" subdomain source alongside Subfinder/Assetfinder/Findomain.

- Add more CTI sources in `modules/cti.py` (e.g. MISP, Shodan, GreyNoise) — follow the same "return a dict, fold it into the report" pattern used by `threat_intel.py`.

- All phases are independent and resumable via `--only`, so you can re-run just the CTI phase against an existing `vuln-<target>.txt` without re-scanning.

---

<div align="center">

## 🖤 Crafted By

```
   ██████╗  █████╗ ██████╗ ██╗  ██╗ ██████╗ ██╗  ██╗ ██████╗ ███████╗████████╗
   ██╔══██╗██╔══██╗██╔══██╗██║ ██╔╝██╔════╝ ██║  ██║██╔═══██╗██╔════╝╚══██╔══╝
██║  ██║███████║██████╔╝█████╔╝ ██║  ███╗███████║██║   ██║███████╗   ██║
██║  ██║██╔══██║██╔══██╗██╔═██╗ ██║   ██║██╔══██║██║   ██║╚════██║   ██║
██████╔╝██║  ██║██║  ██║██║  ██╗╚██████╔╝██║  ██║╚██████╔╝███████║   ██║
╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═╝ ╚═════╝ ╚══════╝   ╚═╝
```

**⭐ If this project helped you, consider giving it a star! ⭐**

</div>
