#!/usr/bin/env bash
# Creates a virtual environment, installs dependencies, trains a model if none exists, starts the server.
set -e
cd "$(dirname "$0")"
PY=${PYTHON:-python3}
[ -d .venv ] || $PY -m venv .venv
source .venv/bin/activate
pip install -q -r requirements.txt
[ -f .env ] || cp .env.example .env
if ! ls ml/models/*/model.joblib >/dev/null 2>&1; then echo "No ML model found - training one from local files..."; python -m ml.train; fi
python scripts/run_server.py
