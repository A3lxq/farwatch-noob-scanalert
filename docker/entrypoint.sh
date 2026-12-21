#!/bin/bash
set -e

: "${CTF_SECRET:?CTF_SECRET must be set}"
export CTF_SECRET

echo "[*] Northbeacon SOC -- Day 1 triage queue starting..."
exec python3 /app/app.py
