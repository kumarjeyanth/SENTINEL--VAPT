"""
utils.py — Shared helpers used across every SENTINEL module:
  - the ASCII banner
  - a dual print+file "ReportWriter" (everything shown on screen is
    simultaneously appended to the correct report file)
  - safe subprocess wrappers that NEVER raise or crash the pipeline —
    a missing or failing tool always degrades to a clear warning line
  - a shared usage/error printer for argparse
"""

import shutil
import subprocess
import sys

import config

BANNER = r"""
 ███████╗███████╗███╗   ██╗████████╗██╗███╗   ██╗███████╗██╗
 ██╔════╝██╔════╝████╗  ██║╚══██╔══╝██║████╗  ██║██╔════╝██║
 ███████╗█████╗  ██╔██╗ ██║   ██║   ██║██╔██╗ ██║█████╗  ██║
 ╚════██║██╔══╝  ██║╚██╗██║   ██║   ██║██║╚██╗██║██╔══╝  ██║
 ███████║███████╗██║ ╚████║   ██║   ██║██║ ╚████║███████╗███████╗
 ╚══════╝╚══════╝╚═╝  ╚═══╝   ╚═╝   ╚═╝╚═╝  ╚═══╝╚══════╝╚══════╝
        Automated VAPT + Threat Intelligence Correlation Framework
"""


def print_banner():
    print(BANNER)


class ReportWriter:
    """
    Writes every line to the terminal AND appends it to a report file
    at the same time, so the report builds itself live as the scan runs —
    there is no separate "generate report" step.
    """

    def __init__(self, filepath):
        self.filepath = filepath
        # Touch the file so it exists even if a phase produces nothing.
        open(self.filepath, "a", encoding="utf-8").close()

    def section(self, title):
        header = f"\n{'=' * 70}\n---- {title} ----\n{'=' * 70}"
        self._emit(header)

    def line(self, text=""):
        self._emit(text)

    def _emit(self, text):
        print(text)
        with open(self.filepath, "a", encoding="utf-8") as f:
            f.write(str(text) + "\n")


def tool_available(name):
    """Checks whether an external tool binary exists on PATH."""
    binary = config.TOOLS.get(name, name)
    return shutil.which(binary) is not None


def run_tool(name, args, timeout=None):
    """
    Runs an external tool safely via argv (no shell=True, no injection risk).
    Returns (ok: bool, output: str). Never raises.
    """
    binary = config.TOOLS.get(name, name)
    if shutil.which(binary) is None:
        return False, f"[!] '{binary}' not found on PATH — skipping this check."
    cmd = [binary] + args
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout or config.SUBPROCESS_TIMEOUT,
        )
        output = (result.stdout or "") + (result.stderr or "")
        return True, output.strip()
    except subprocess.TimeoutExpired:
        return False, f"[!] '{binary}' timed out after {timeout or config.SUBPROCESS_TIMEOUT}s — skipping."
    except Exception as e:
        return False, f"[!] '{binary}' failed to run: {e}"


def run_tool_stdin(name, args, input_text, timeout=None):
    """Same as run_tool(), but pipes input_text into the tool's stdin."""
    binary = config.TOOLS.get(name, name)
    if shutil.which(binary) is None:
        return False, f"[!] '{binary}' not found on PATH — skipping this check."
    cmd = [binary] + args
    try:
        result = subprocess.run(
            cmd,
            input=input_text,
            capture_output=True,
            text=True,
            timeout=timeout or config.SUBPROCESS_TIMEOUT,
        )
        output = (result.stdout or "") + (result.stderr or "")
        return True, output.strip()
    except subprocess.TimeoutExpired:
        return False, f"[!] '{binary}' timed out after {timeout or config.SUBPROCESS_TIMEOUT}s — skipping."
    except Exception as e:
        return False, f"[!] '{binary}' failed to run: {e}"


def die_usage(parser, message=None):
    """
    Prints the banner + an optional error line + the FULL help/usage block,
    then exits. Used for both -h/--help and any incorrect invocation, so the
    user never sees a bare Python traceback for a usage mistake.
    """
    print_banner()
    if message:
        print(f"[ERROR] {message}\n")
    parser.print_help()
    sys.exit(1 if message else 0)
