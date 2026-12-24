#!/bin/bash
# Chạy server myTLS cục bộ bằng Python (không cần Docker). Dừng: Ctrl+C
set -e; cd "$(dirname "$0")"
VENV=../../.venv/bin/python
[ -x "$VENV" ] || { echo "Chưa có .venv — chạy: python3.13 -m venv ../../.venv && ../../.venv/bin/pip install cryptography"; exit 1; }
exec "$VENV" -I serve_local.py
