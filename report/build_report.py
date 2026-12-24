#!/usr/bin/env python3
"""Print report/report.html to PDF with headless Google Chrome (no LaTeX needed).

Usage (from the project root):  python3 -I report/build_report.py [output.pdf]
Default output: submit/CTF_report_v2_draft.pdf
"""
import pathlib
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
SRC = HERE / 'report.html'
OUT = pathlib.Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else HERE.parent / 'submit' / 'CTF_report_v2_draft.pdf'
CHROME = '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome'

OUT.parent.mkdir(exist_ok=True)
with tempfile.TemporaryDirectory() as profile:
    r = subprocess.run([CHROME, '--headless=new', '--disable-gpu', '--no-pdf-header-footer',
                        '--print-to-pdf-no-header', '--print-to-pdf=%s' % OUT,
                        '--user-data-dir=%s' % profile, SRC.as_uri()],
                       capture_output=True, text=True, timeout=180)
print(OUT if OUT.exists() else 'FAILED (rc=%d): %s' % (r.returncode, r.stderr[-500:]))
