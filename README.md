# When Encryption Is Not Enough

CTF Jeopardy practical project for **Network Security (UET.CN3124)**, VNU University of Engineering and Technology.

The project investigates **niteCTF 2025 "Quick Mistake"** (forensics): a TLS key log leaks through an unauthenticated telemetry feature, and the attacker uses it to take over a legitimate QUIC/HTTP/3 connection.

**Report:** the final report (31 December 2026) and the summary of changes are submitted as two separate PDF files. Their sources are `report/report.html` and `report/changes.html`. In the repository, PDF files are in `submit/`; the provisional version is `submit/CTF_report_v1.pdf` (13 December 2026).

> Spoiler warning: this repository contains the full solution and the flag.

## Contents

| Path | Content |
|---|---|
| `report/report.html` | Source of the report (HTML with SVG figures) |
| `report/build_report.py` | Prints the report to PDF with headless Google Chrome |
| `anchor/` | Challenge files with their sources and SHA-256 hashes (`anchor/SOURCES.md`). The ZIP holds only the two challenges used in the report |
| `scripts/` | Solver scripts; how to run them is in `scripts/README.md` |
| `detection/` | Detection script and its partly blind test: simulated captures, results, answer key, scoring; see `detection/README.md` |
| `lab/` | Local copy of another CTF challenge (myTLS), studied separately and not part of the report (repository only) |
| `evidence/` | Recovered key log, stolen archive, flag token, flag |
| `logbook.md` | Hour-by-hour working log in Vietnamese, with hints and AI use labelled |

`evidence/03_app/` is the source archive the attacker stole in the challenge. Its `.env` holds the challenge's fake secrets. Read it; never run it.

## Reproduce

Requirements: Wireshark/tshark 4.x, and Python 3 with the `cryptography` package. If tshark is not found on macOS, run `export PATH=/usr/local/bin:$PATH` first. Run all commands from the folder that contains this file.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install cryptography

# From the capture to the flag in one command
.venv/bin/python -I scripts/03_solve.py --expect evidence/03_flag.txt

# Run the three detection rules on the challenge capture
python3 -I detection/detect.py anchor/03_quick_mistake/Chal.pcap

# Score the stored results of the partly blind test
python3 -I detection/score.py --mo

# Rebuild the report PDF into submit/ (macOS + Google Chrome)
python3 -I report/build_report.py
```

The two step-by-step scripts are described in `scripts/README.md`.
