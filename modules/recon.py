"""
modules/recon.py — Phase 1: Information Gathering

Writes to: info-<target>.txt

Covers: IP resolution, live/valid subdomain enumeration (crt.sh +
subfinder + assetfinder + findomain, deduped and DNS-validated),
authoritative name servers, SSL/TLS certificate summary, WAF detection,
WhatWeb fingerprinting, Nikto, and optional theHarvester OSINT.
"""

import socket
import ssl

import requests

import config
from utils import run_tool, run_tool_stdin, tool_available


def resolve_ip(target):
    try:
        return socket.gethostbyname(target)
    except socket.gaierror:
        return None


def get_nameservers(target):
    if tool_available("dig"):
        ok, out = run_tool("dig", ["+short", "NS", target], timeout=30)
        if ok and out.strip():
            lines = [l.strip().rstrip(".") for l in out.splitlines() if l.strip()]
            if lines:
                return lines

    if tool_available("nslookup"):
        ok, out = run_tool("nslookup", ["-type=NS", target], timeout=30)
        if ok:
            ns = [
                l.split("=")[-1].strip().rstrip(".")
                for l in out.splitlines()
                if "nameserver" in l.lower()
            ]
            if ns:
                return ns

    return ["[!] Could not resolve NS records — install 'dig' (dnsutils/bind-utils) for this check."]


def enum_subdomains(target, rw):
    """
    Passive, multi-source subdomain enumeration:
      - crt.sh certificate transparency logs (no install required)
      - subfinder   (fast, passive, primary source)
      - assetfinder (lightweight, secondary source)
      - findomain   (fast single-binary, tertiary source)
    Results are deduplicated, then DNS-validated (dnsx if available,
    otherwise a per-host socket resolve fallback) so ONLY live/valid
    subdomains make it into the report.
    """
    found = set()

    try:
        resp = requests.get(
            f"https://crt.sh/?q=%25.{target}&output=json", timeout=config.HTTP_TIMEOUT
        )
        if resp.ok:
            for entry in resp.json():
                for name in entry.get("name_value", "").split("\n"):
                    name = name.strip().lstrip("*.")
                    if name.endswith(target):
                        found.add(name)
    except Exception as e:
        rw.line(f"[!] crt.sh lookup failed: {e}")

    if tool_available("subfinder"):
        ok, out = run_tool("subfinder", ["-d", target, "-silent"], timeout=180)
        if ok:
            found.update(l.strip() for l in out.splitlines() if l.strip())

    if tool_available("assetfinder"):
        ok, out = run_tool("assetfinder", ["--subs-only", target], timeout=120)
        if ok:
            found.update(l.strip() for l in out.splitlines() if l.strip())

    if tool_available("findomain"):
        ok, out = run_tool("findomain", ["-t", target, "-q"], timeout=120)
        if ok:
            found.update(l.strip() for l in out.splitlines() if l.strip())

    if not found:
        found.add(target)

    live = []
    if tool_available("dnsx") and found:
        ok, out = run_tool_stdin(
            "dnsx", ["-silent", "-a", "-resp"], "\n".join(sorted(found)), timeout=180
        )
        if ok:
            for line in out.splitlines():
                parts = line.strip().split()
                if len(parts) >= 2:
                    live.append((parts[0], parts[1].strip("[]")))

    if not live:
        for sub in sorted(found):
            ip = resolve_ip(sub)
            if ip:
                live.append((sub, ip))

    return live


def ssl_cert_summary(target, port=443):
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((target, port), timeout=config.HTTP_TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=target) as ssock:
                cert = ssock.getpeercert()
                cipher = ssock.cipher()
        subject = dict(x[0] for x in cert.get("subject", []))
        issuer = dict(x[0] for x in cert.get("issuer", []))
        lines = [
            f"Subject CN     : {subject.get('commonName', 'N/A')}",
            f"Issuer         : {issuer.get('organizationName', issuer.get('commonName', 'N/A'))}",
            f"Valid Until    : {cert.get('notAfter', 'N/A')}",
            f"Cipher Suite   : {cipher[0] if cipher else 'N/A'}",
            f"TLS Version    : {cipher[1] if cipher else 'N/A'}",
        ]
        return "\n".join(lines)
    except Exception as e:
        return f"[!] Could not retrieve certificate on port {port}: {e}"


def run_recon(target, rw):
    rw.section("TARGET RESOLUTION")
    ip = resolve_ip(target)
    rw.line(f"Target        : {target}")
    rw.line(f"Resolved IP   : {ip or '[!] Could not resolve'}")

    rw.section("AUTHORITATIVE NAME SERVERS")
    for ns in get_nameservers(target):
        rw.line(ns)

    rw.section("SUBDOMAIN ENUMERATION (live / valid only)")
    subs = enum_subdomains(target, rw)
    if subs:
        for sub, sip in subs:
            rw.line(f"{sub:<45} -> {sip}")
    else:
        rw.line("[!] No live subdomains found.")

    rw.section("SSL / TLS CERTIFICATE SUMMARY")
    rw.line(ssl_cert_summary(target))
    if tool_available("sslscan"):
        rw.line("\n--- sslscan deep cipher enumeration ---")
        ok, out = run_tool("sslscan", [target], timeout=120)
        rw.line(out)
    else:
        rw.line("\n[!] sslscan not installed — deep cipher enumeration skipped (basic summary above still ran).")

    rw.section("WAF DETECTION (wafw00f)")
    if tool_available("wafw00f"):
        ok, out = run_tool("wafw00f", [f"https://{target}"], timeout=90)
        rw.line(out)
    else:
        rw.line("[!] wafw00f not installed — skipping.")

    rw.section("WHATWEB TECHNOLOGY FINGERPRINTING")
    if tool_available("whatweb"):
        ok, out = run_tool("whatweb", ["-a", "3", target], timeout=120)
        rw.line(out)
    else:
        rw.line("[!] whatweb not installed — skipping.")

    rw.section("NIKTO WEB SERVER SCAN")
    if tool_available("nikto"):
        ok, out = run_tool("nikto", ["-h", target], timeout=600)
        rw.line(out)
    else:
        rw.line("[!] nikto not installed — skipping.")

    rw.section("THEHARVESTER OSINT (emails / hosts)")
    if tool_available("theharvester"):
        ok, out = run_tool(
            "theharvester", ["-d", target, "-b", "crtsh,otx,urlscan"], timeout=300
        )
        rw.line(out)
    else:
        rw.line("[!] theHarvester not installed — skipping.")

    return ip, [s for s, _ in subs]
