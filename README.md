# When Encryption Is Not Enough

CTF Jeopardy practical project for **Network Security (UET.CN3124)**, VNU University of Engineering and Technology.

The project investigates **niteCTF 2025 "Quick Mistake"** (forensics): a TLS key log leaks through an unauthenticated telemetry feature, and the attacker uses it to take over a legitimate QUIC/HTTP/3 connection.

**Report:** [`submit/CTF_report_v1.pdf`](submit/CTF_report_v1.pdf). This is the interim draft v1 from 13 December 2026; the customization part is still in progress.

> Spoiler warning: this repository contains the full solution and the flag.

## Contents

| Path | Content |
|---|---|
| `report/report.html` | Source of the report (HTML with SVG figures) |
| `report/build_report.py` | Prints the report to PDF with headless Google Chrome |
| `anchor/` | Challenge files with their sources and SHA-256 hashes (`anchor/SOURCES.md`) |
| `scripts/` | Solver scripts; how to run them is in `scripts/README.md` |
| `evidence/` | Recovered key log, stolen archive, flag token, flag |
| `logbook.md` | Hour-by-hour working log in Vietnamese, with every hint and AI use labelled |

`evidence/03_app/` is the source archive the attacker stole in the challenge. Its `.env` holds the challenge's fake secrets. Read it; never run it.

## Reproduce

Requirements: Wireshark/tshark 4.x, and Python 3 with the `cryptography` package.

```sh
# 1. Recover the TLS key log from the sniffed telemetry
python3 -I scripts/03_decrypt_telemetry_keylog.py        # writes evidence/03_sslkeylog_recovered.txt

# 2. Read the hijacked connection
tshark -r anchor/03_quick_mistake/Chal.pcap \
  -o tls.keylog_file:evidence/03_sslkeylog_recovered.txt -Y http3.headers.method

# 3. Decrypt the /flag token with the stolen key
env $(cat evidence/03_app/.env | xargs) python3 -I scripts/03_decrypt_flag_token.py

# Rebuild the PDF (macOS + Google Chrome)
python3 -I report/build_report.py
```
