#!/usr/bin/env python3
"""
sentinel.py — SENTINEL: Automated VAPT + Threat Intelligence Correlation Framework

Entry point / pipeline orchestrator. Chains four phases:
  1. info    -> Reconnaissance / information gathering
  2. scan    -> Active scanning (port, vuln, web)
  3. exploit -> ExploitDB correlation + third-party threat intel
  4. cti     -> NVD severity + CISA KEV correlation

Run `python3 sentinel.py --help` for full usage.
"""

import argparse
import os
import socket
import sys

import config
from modules import cti, exploit, recon, scanning, threat_intel
from utils import ReportWriter, die_usage, print_banner

VERSION = "1.0.0"


class SentinelArgParser(argparse.ArgumentParser):
    """Any usage mistake prints the banner + full help — never a bare traceback."""

    def error(self, message):
        die_usage(self, message)


def build_parser():
    parser = SentinelArgParser(
        prog="sentinel",
        description="SENTINEL — Automated VAPT + Threat Intelligence Correlation Framework",
        epilog=(
            "Examples:\n"
            "  python3 sentinel.py -t example.com\n"
            "  python3 sentinel.py -t example.com -o /tmp/results\n"
            "  python3 sentinel.py -t example.com --only info,scan\n"
            "  python3 sentinel.py -t 192.168.1.10 --skip-cti\n"
            "  python3 sentinel.py -t example.com --enable-sqlmap --wordlist /path/list.txt\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("-t", "--target", help="Target domain or IP address to assess (required)")
    parser.add_argument(
        "-o", "--output-dir", default=config.DEFAULT_OUTPUT_DIR,
        help="Directory to write the 4 output report files into (default: ./output)",
    )
    parser.add_argument("--only", help="Run only specific phases, comma-separated: info,scan,exploit,cti")
    parser.add_argument("--skip-cti", action="store_true", help="Skip the final NVD/CISA KEV correlation phase")
    parser.add_argument(
        "--skip-threat-intel", action="store_true",
        help="Skip VirusTotal / AlienVault OTX / AbuseIPDB reputation lookups",
    )
    parser.add_argument(
        "--enable-sqlmap", action="store_true",
        help="Enable the SQLMap injection test (OFF by default — it is an active, intrusive check)",
    )
    parser.add_argument("--wordlist", help="Custom wordlist path for ffuf directory fuzzing")
    parser.add_argument("-v", "--version", action="store_true", help="Print version and exit")
    return parser


def main():
    parser = build_parser()
    args = parser.parse_args()

    if args.version:
        print_banner()
        print(f"SENTINEL version {VERSION}")
        sys.exit(0)

    if not args.target:
        die_usage(parser, "the following argument is required: -t/--target")

    print_banner()
    print(f"[*] Target            : {args.target}")
    print(f"[*] Output directory  : {args.output_dir}\n")
    print(
        "==============================================================\n"
        " LEGAL NOTICE: Only scan systems you own, or are explicitly\n"
        " authorized in writing to test. Unauthorized scanning may be\n"
        " a criminal offence under laws such as the CFAA (US), the\n"
        " Computer Misuse Act (UK), or equivalent legislation elsewhere.\n"
        "==============================================================\n"
    )

    os.makedirs(args.output_dir, exist_ok=True)
    target = args.target

    phases = [p.strip().lower() for p in (args.only.split(",") if args.only else
              ["info", "scan", "exploit", "cti"])]

    info_path = os.path.join(args.output_dir, f"info-{target}.txt")
    scan_path = os.path.join(args.output_dir, f"scan-{target}.txt")
    vuln_path = os.path.join(args.output_dir, f"vuln-{target}.txt")
    cti_path = os.path.join(args.output_dir, f"CTI-{target}.txt")

    ip = None

    # ---------------- Phase 1: Information Gathering ----------------
    if "info" in phases:
        print("\n[PHASE 1] Information Gathering ...\n")
        rw = ReportWriter(info_path)
        ip, _subs = recon.run_recon(target, rw)
        print(f"\n[+] Phase 1 complete -> {info_path}\n")

    # ---------------- Phase 2: Active Scanning ----------------
    if "scan" in phases:
        print("\n[PHASE 2] Active Scanning ...\n")
        rw = ReportWriter(scan_path)
        if ip is None:
            try:
                ip = socket.gethostbyname(target)
            except socket.gaierror:
                ip = None
        scanning.run_scanning(
            target, rw, args.output_dir, enable_sqlmap=args.enable_sqlmap, wordlist=args.wordlist
        )
        print(f"\n[+] Phase 2 complete -> {scan_path}\n")

    # ---------------- Phase 3: Exploit Correlation + Threat Intel ----------------
    if "exploit" in phases:
        print("\n[PHASE 3] ExploitDB Correlation + Threat Intelligence ...\n")
        rw = ReportWriter(vuln_path)
        if not os.path.isfile(scan_path):
            rw.line(f"[!] {scan_path} not found — run the 'scan' phase first. Skipping exploit correlation.")
        else:
            exploit.run_exploit_correlation(target, scan_path, rw)

        if not args.skip_threat_intel:
            threat_intel.run_threat_intel(target, ip, rw)
        else:
            rw.line("\n[i] Threat intel lookups skipped via --skip-threat-intel.")
        print(f"\n[+] Phase 3 complete -> {vuln_path}\n")

    # ---------------- Phase 4: CTI Correlation ----------------
    if "cti" in phases and not args.skip_cti:
        print("\n[PHASE 4] CTI Correlation (NVD + CISA KEV) ...\n")
        rw = ReportWriter(cti_path)
        if not os.path.isfile(vuln_path):
            rw.line(f"[!] {vuln_path} not found — run the 'exploit' phase first. Skipping CTI correlation.")
        else:
            cti.run_cti_correlation(target, vuln_path, rw)
        print(f"\n[+] Phase 4 complete -> {cti_path}\n")
    elif args.skip_cti:
        print("[i] CTI phase skipped via --skip-cti.\n")

    print("=" * 70)
    print(" SENTINEL run complete.")
    print("=" * 70)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[!] Interrupted by user. Exiting.")
        sys.exit(130)
