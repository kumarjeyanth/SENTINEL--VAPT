"""
modules/scanning.py — Phase 2: Active Scanning

Writes to: scan-<target>.txt

Covers: full Nmap service/version scan, naabu fast port discovery,
NSE vuln scripts run against every specific open port found, Nuclei
template scanning, WPScan, URL discovery/crawling (katana + gau),
ffuf directory fuzzing, gowitness screenshots, Dalfox XSS scanning,
and an optional (off-by-default) SQLMap injection test.
"""

import os
import re

import config
from utils import run_tool, run_tool_stdin, tool_available

PORT_RE = re.compile(r"^(\d+)/tcp\s+open\s+(\S+)", re.MULTILINE)


def run_nmap_full(target, rw):
    rw.section("NMAP FULL SERVICE / VERSION SCAN")
    if not tool_available("nmap"):
        rw.line("[!] nmap not installed — this is a core dependency; most later steps rely on its output.")
        return []
    ok, out = run_tool("nmap", [config.NMAP_TIMING, "-sV", "-sC", "-Pn", target], timeout=900)
    rw.line(out)
    return PORT_RE.findall(out)  # list of (port, service)


def run_naabu_fast(target, rw):
    rw.section("NAABU FAST PORT DISCOVERY")
    if tool_available("naabu"):
        ok, out = run_tool("naabu", ["-host", target, "-silent"], timeout=180)
        rw.line(out)
    else:
        rw.line("[!] naabu not installed — skipping (the nmap scan above still covers port discovery).")


def run_targeted_vuln_scripts(target, ports, rw):
    rw.section("TARGETED NSE VULN SCRIPTS (run against each specific open port)")
    if not ports:
        rw.line("[!] No open ports discovered — skipping targeted script scan.")
        return
    port_list = ",".join(p for p, _ in ports)
    rw.line(f"[*] Running NSE 'vuln' script category against: {port_list}\n")
    ok, out = run_tool("nmap", ["-Pn", "-p", port_list, "--script", "vuln", target], timeout=900)
    rw.line(out)


def run_nuclei_scan(target, rw):
    rw.section("NUCLEI TEMPLATE-BASED VULN SCAN")
    if tool_available("nuclei"):
        ok, out = run_tool(
            "nuclei",
            ["-u", f"https://{target}", "-severity", "low,medium,high,critical", "-silent"],
            timeout=900,
        )
        rw.line(out)
    else:
        rw.line("[!] nuclei not installed — skipping.")


def run_wpscan(target, rw):
    rw.section("WPSCAN (WordPress-specific vulnerability scan)")
    if tool_available("wpscan"):
        args = ["--url", f"https://{target}", "--no-banner", "--random-user-agent"]
        if config.WPSCAN_API_KEY:
            args += ["--api-token", config.WPSCAN_API_KEY]
        ok, out = run_tool("wpscan", args, timeout=600)
        rw.line(out)
    else:
        rw.line("[!] wpscan not installed — skipping.")


def run_crawling(target, rw):
    rw.section("URL DISCOVERY & CRAWLING (katana + gau)")
    urls = set()

    if tool_available("katana"):
        ok, out = run_tool("katana", ["-u", f"https://{target}", "-silent", "-d", "2"], timeout=300)
        if ok:
            urls.update(u.strip() for u in out.splitlines() if u.strip())
            rw.line(f"[katana] {len(urls)} URLs discovered via live crawl.")
    else:
        rw.line("[!] katana not installed — skipping live crawl.")

    if tool_available("gau"):
        ok, out = run_tool("gau", [target], timeout=300)
        if ok:
            before = len(urls)
            urls.update(u.strip() for u in out.splitlines() if u.strip())
            rw.line(f"[gau] {len(urls) - before} additional historic URLs pulled from Wayback/CommonCrawl.")
    else:
        rw.line("[!] gau not installed — skipping historic URL pull.")

    rw.line(f"\nTotal unique URLs collected: {len(urls)}")
    return list(urls)


def run_ffuf_dirfuzz(target, rw, wordlist=None):
    rw.section("FFUF DIRECTORY / CONTENT FUZZING")
    if not tool_available("ffuf"):
        rw.line("[!] ffuf not installed — skipping.")
        return
    wordlist = wordlist or "/usr/share/wordlists/dirb/common.txt"
    if not os.path.isfile(wordlist):
        rw.line(f"[!] Wordlist not found at {wordlist} — skipping. Pass --wordlist to set a custom path.")
        return
    ok, out = run_tool(
        "ffuf",
        ["-u", f"https://{target}/FUZZ", "-w", wordlist, "-mc", "200,301,302,403", "-s"],
        timeout=600,
    )
    rw.line(out)


def run_gowitness(target, rw, outdir):
    rw.section("GOWITNESS SCREENSHOT CAPTURE")
    if tool_available("gowitness"):
        shots_dir = os.path.join(outdir, "screenshots")
        os.makedirs(shots_dir, exist_ok=True)
        ok, out = run_tool(
            "gowitness", ["single", f"https://{target}", "--destination", shots_dir], timeout=120
        )
        rw.line(out or f"Screenshot saved under: {shots_dir}")
    else:
        rw.line("[!] gowitness not installed — skipping.")


def run_dalfox_xss(urls, rw):
    rw.section("DALFOX XSS SCAN")
    if not tool_available("dalfox"):
        rw.line("[!] dalfox not installed — skipping.")
        return
    if not urls:
        rw.line("[!] No URLs collected from the crawling step — skipping.")
        return
    sample = "\n".join(urls[:200])  # keep the run bounded and fast
    ok, out = run_tool_stdin("dalfox", ["pipe", "--silence"], sample, timeout=600)
    rw.line(out)


def run_sqlmap(target, rw, enabled):
    rw.section("SQLMAP INJECTION TEST")
    if not enabled:
        rw.line("[i] Skipped by default — pass --enable-sqlmap to run this (it is an active, intrusive test).")
        return
    if not tool_available("sqlmap"):
        rw.line("[!] sqlmap not installed — skipping.")
        return
    ok, out = run_tool(
        "sqlmap", ["-u", f"https://{target}", "--batch", "--level=1", "--risk=1"], timeout=900
    )
    rw.line(out)


def run_scanning(target, rw, outdir, enable_sqlmap=False, wordlist=None):
    ports = run_nmap_full(target, rw)
    run_naabu_fast(target, rw)
    run_targeted_vuln_scripts(target, ports, rw)
    run_nuclei_scan(target, rw)
    run_wpscan(target, rw)
    urls = run_crawling(target, rw)
    run_ffuf_dirfuzz(target, rw, wordlist)
    run_gowitness(target, rw, outdir)
    run_dalfox_xss(urls, rw)
    run_sqlmap(target, rw, enable_sqlmap)
    return ports
