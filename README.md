# When Encryption Is Not Enough

CTF Jeopardy practical project for **Network Security (UET.CN3124)**, VNU University of Engineering and Technology.

The project investigates **niteCTF 2025 "Quick Mistake"** (forensics): a TLS key log leaks through an unauthenticated telemetry feature, and the attacker uses it to take over a legitimate QUIC/HTTP/3 connection.

**Report:** [`submit/CTF_report_v2_draft.pdf`](submit/CTF_report_v2_draft.pdf), draft v2 from 24 December 2026; the detection part is still in progress. The first interim draft is [`submit/CTF_report_v1.pdf`](submit/CTF_report_v1.pdf) (13 December 2026).

> Spoiler warning: this repository contains the full solution and the flag.

## Contents

| Path | Content |
|---|---|
| `report/report.html` | Source of the report (HTML with SVG figures) |
| `report/build_report.py` | Prints the report to PDF with headless Google Chrome |
| `anchor/` | Challenge files with their sources and SHA-256 hashes (`anchor/SOURCES.md`) |
| `scripts/` | Solver scripts; how to run them is in `scripts/README.md` |
| `detection/` | Blind test for the detection script: simulated captures, script frame, scoring; see `detection/README.md` |
| `lab/` | Local copy of another CTF challenge (myTLS), studied separately and not part of the report |
| `evidence/` | Recovered key log, stolen archive, flag token, flag |
| `logbook.md` | Hour-by-hour working log in Vietnamese, with every hint and AI use labelled |

`evidence/03_app/` is the source archive the attacker stole in the challenge. Its `.env` holds the challenge's fake secrets. Read it; never run it.

## Reproduce

Requirements: Wireshark/tshark 4.x, and Python 3 with the `cryptography` package.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install cryptography

# From the capture to the flag in one command
.venv/bin/python -I scripts/03_solve.py --expect evidence/03_flag.txt

# Rebuild the PDF (macOS + Google Chrome)
python3 -I report/build_report.py
```

The two step-by-step scripts are described in `scripts/README.md`.
