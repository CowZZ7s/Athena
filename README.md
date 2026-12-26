# Project Athena

> *A modular home-lab penetration testing framework built around Metasploit.*

---

## Legal Disclaimer

**This tool is intended for authorised security testing and educational use only.**

- You must have **explicit written permission** from the system owner before running any module against a target.
- This toolkit is designed for use in **isolated home lab environments** (e.g. VMs, CTF platforms, HackTheBox, TryHackMe).
- The author(s) accept **no responsibility** for misuse or for any damage caused by this software.
- Unauthorised use against systems you do not own or have permission to test **is illegal** under the Computer Misuse Act 1990 (UK), the CFAA (US), and equivalent laws worldwide.

> **By using this software you confirm you are acting lawfully and with appropriate authorisation.**

---

## Overview

Project Athena is a modular penetration testing assistant for home lab environments. It follows a structured kill-chain workflow:

```
Reconnaissance → Vulnerability Analysis → Exploitation → Post-Exploitation → Reporting
```

This repository contains the Attack, Gather, and Report modules, plus shared validation utilities. Each module validates its inputs, sessions persist between phases, and the workflow ends with automatic HTML/PDF report generation. Athena is designed to help you practise structured pentesting methodology in a repeatable, documented way — not just run tools ad hoc.

### Modules

| Module | File | Description |
| --- | --- | --- |
| Attack | `attack.py` | Payload generation and Metasploit RC script builder |
| Gather | `gather.py` | Post-exploitation: privilege escalation, credential harvesting, pivoting |
| Report | `report.py` | Unified HTML/PDF pentest report generator |
| Validators | `validators.py` | Shared input validation and sanitisation utilities |

---

## Requirements

- Python 3.8+
- Metasploit Framework (`msfconsole`, `msfvenom`)
- Optional for PDF export: `weasyprint` or `pdfkit` + `wkhtmltopdf`

Athena's core modules use only the Python standard library. The optional PDF dependencies are listed in `requirements.txt`:

```
pip install -r requirements.txt
```

---

## Installation

```
git clone https://github.com/CowZZ7s/Athena.git
cd Athena
pip install -r requirements.txt
```

---

## Usage

Each module runs independently. Sessions are saved automatically, and later phases load context from earlier ones. Gather, for example, loads the most recent Attack session; Attack can load a Chase session file from `reports/` if one is present.

### Attack Mode

```
python attack.py
```

Generates Metasploit RC scripts and msfvenom payloads for a given target. Supports meterpreter reverse shells, bind shells, web shells (PHP/ASPX/JSP), and custom msfvenom formats. Requires explicit target IP entry and a `CONFIRMED` target-lock prompt before any output is generated.

### Gather Mode

```
python gather.py
```

Post-exploitation module. Loads the most recent Attack session automatically, or accepts a new target. Covers privilege escalation suggestions, credential harvesting, and network pivot RC generation.

### Report Mode

```
python report.py
```

Aggregates session data from all previous phases and generates a formatted pentest report. Outputs a standalone HTML file by default; PDF export is available if `weasyprint` or `pdfkit` is installed.

---

## Project Structure

```
Athena/
├── attack.py               # Attack mode — payload builder
├── gather.py               # Gather mode — post-exploitation
├── report.py               # Report mode — HTML/PDF output
├── validators.py           # Shared input validation utilities
├── attack_payloads.py      # Payload and RC script generation logic
├── attack_reporter.py      # Attack session logging
├── gather_modules.py       # PrivEsc / CredHarvest / Pivot check builders
├── gather_reporter.py      # Gather session logging and RC generation
├── requirements.txt        # Optional PDF-export dependencies
├── reports/                # [gitignored] Generated session JSON + HTML reports
├── rc_scripts/             # [gitignored] Generated Metasploit RC scripts
└── web_shells/             # [gitignored] Generated web shell files
```

---

## Security Notes

- All user inputs are validated before use (IPs, ports, CIDR ranges, module paths, filenames, session IDs)
- File paths are sanitised to prevent path traversal attacks
- HTML report output is fully escaped to prevent injection
- RC scripts spool to a project-local `reports/` directory, not world-readable `/tmp`
- Generated RC scripts, session data, and web shells are excluded from version control via `.gitignore`
- Target lock confirmation (`CONFIRMED`) is required before any exploit module runs

---

## Author

CowZZ7s — https://github.com/CowZZ7s

---

## Licence

MIT — see [LICENSE](LICENSE).

---

## Acknowledgements

Built around the [Metasploit Framework](https://www.metasploit.com/) by Rapid7 and the open-source community.
