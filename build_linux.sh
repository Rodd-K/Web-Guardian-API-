#!/usr/bin/env bash
# Build the Linux program. Needs Python 3.10+ (python3-venv). Run:  bash build_linux.sh
set -euo pipefail
cd "$(dirname "$0")"
python3 -m venv .build-venv
. .build-venv/bin/activate
pip install --quiet --upgrade pip
pip install --quiet -r requirements.txt -r requirements-dev.txt pyinstaller
python tools/build_release.py "$@"
