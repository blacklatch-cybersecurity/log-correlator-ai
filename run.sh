#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"
# If you have a project venv at ./venv:
if [ -f "./venv/bin/activate" ]; then
  source ./venv/bin/activate
fi
export FLASK_APP=app.py
python3 app.py
