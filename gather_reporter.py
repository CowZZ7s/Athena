"""
Athena Gather — Session Reporter

Collects post-exploitation section results, saves the combined
Gather RC script, and writes the session JSON that report.py
loads (reports/gather_<timestamp>.json, with "target",
"target_os", and "sections" keys).


Linux/cross-platform compatible.

"""


import os

import sys

import json

import datetime

import re


# ─── Path Resolution ─────────────────────────────────────────────────────────

# Use the directory of THIS file as the anchor so the tool works regardless

# of the working directory it is launched from.

_BASE_DIR   = os.path.dirname(os.path.abspath(__file__))

REPORTS_DIR = os.path.join(_BASE_DIR, "reports")

RC_DIR      = os.path.join(_BASE_DIR, "rc_scripts")


# ─── Colour Support ───────────────────────────────────────────────────────────

def _supports_colour():

    if os.environ.get("NO_COLOR"):

        return False

    if not hasattr(sys.stdout, "isatty") or not sys.stdout.isatty():

        return False

    return os.environ.get("TERM", "") != "dumb"


_C = _supports_colour()

CYAN   = "\033[96m" if _C else ""

GREEN  = "\033[92m" if _C else ""

YELLOW = "\033[93m" if _C else ""

GREY   = "\033[90m" if _C else ""

RESET  = "\033[0m"  if _C else ""


# ─── Helpers ─────────────────────────────────────────────────────────────────

def _safe_filename(name, max_len=64):

    """Strip path separators and unsafe chars. Prevent traversal."""

    name = os.path.basename(name.replace("\\", "/"))

    name = re.sub(r'[^\w\.\-]', '_', name)

    name = re.sub(r'_+', '_', name)

    name = name.lstrip('.')

    return name[:max_len] or "output"


_SECTION_TITLES = {

    "privesc": "Privilege Escalation",

    "creds":   "Credential Harvesting",

    "pivot":   "Network Pivoting",

}


# ─── Reporter Class ───────────────────────────────────────────────────────────

class GatherReporter:

    def __init__(self, target, target_os, session_id):

        self.target     = target

        self.target_os  = target_os

        self.session_id = str(session_id)

        self.timestamp  = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")

        self.sections   = {}

        # Ensure output dirs exist with secure permissions on Linux (0o700)

        for d in (RC_DIR, REPORTS_DIR):

            os.makedirs(d, mode=0o700, exist_ok=True)

    def add_section(self, name, results):

        """Record one module's results under its section name."""

        self.sections[name] = results

        title = _SECTION_TITLES.get(name, name)

        print(f"{GREEN}[✓]  Section recorded: {title}{RESET}")

    def save_rc(self):

        """Write the combined Gather RC script from recorded sections."""

        ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        lines = [

            "# ═══════════════════════════════════════════════════════",

            "# Athena Gather Mode — Post-Exploitation RC Script",

            f"# Target   : {self.target} ({self.target_os})",

            f"# Session  : {self.session_id}",

            f"# Generated: {ts}",

            "# WARNING  : Authorised home lab use only",

            "# ═══════════════════════════════════════════════════════",

            "",

        ]

        if not self.sections:

            lines += [

                "# No sections recorded yet — run a Gather module first.",

                "",

            ]

        for name, results in self.sections.items():

            title = _SECTION_TITLES.get(name, name)

            lines.append(f"# ── Section: {title} ──")

            lines.append("")

            lines.extend(results.get("rc_lines", []))

            lines.append("")

        filename = f"athena_gather_{self.timestamp}.rc"

        path     = os.path.join(RC_DIR, filename)

        with open(path, "w", encoding="utf-8") as f:

            f.write("\n".join(lines))

        # Restrict RC scripts to owner-only on Linux

        try:

            os.chmod(path, 0o600)

        except OSError:

            pass

        print(f"{GREEN}[✓]  Gather RC script saved: {path}{RESET}")

        return path

    def print_notes(self):

        """Show session notes: what has been recorded so far."""

        print(f"\n{CYAN}  Gather session notes{RESET}")

        print(f"  Target     : {self.target} ({self.target_os})")

        print(f"  Session ID : {self.session_id}")

        if not self.sections:

            print(f"\n{YELLOW}  No sections recorded yet.{RESET}\n")

            return

        print()

        for name, results in self.sections.items():

            title  = _SECTION_TITLES.get(name, name)

            checks = results.get("checks", [])

            print(f"  {title}: {len(checks)} check(s) prepared "
                  f"at {results.get('timestamp', '?')[:19]}")

            for check in checks:

                print(f"    {GREY}- {check.get('name', '?')}{RESET}")

        print()

    def save_session(self):

        """Write reports/gather_<timestamp>.json for report.py."""

        session = {

            "session_id": self.session_id,

            "target":     self.target,

            "target_os":  self.target_os,

            "timestamp":  datetime.datetime.now().isoformat(),

            "sections":   self.sections,

        }

        path = os.path.join(REPORTS_DIR, f"gather_{self.timestamp}.json")

        with open(path, "w", encoding="utf-8") as f:

            json.dump(session, f, indent=2)

        try:

            os.chmod(path, 0o600)

        except OSError:

            pass

        print(f"{GREEN}[✓]  Gather session saved: {path}{RESET}")

        return path
