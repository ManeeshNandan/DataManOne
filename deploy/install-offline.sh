#!/usr/bin/env bash
# Fresh local validation environment only; never migrates an existing database.
set -euo pipefail
cd "$(dirname "$0")/.."
wheelhouse=$(realpath "${1:-../dmo-wheelhouse}")
[[ ! -e .venv && ! -L .venv ]] || { echo 'Refusing existing .venv' >&2; exit 1; }
python3 -m operations.release verify
python3 -m operations.native_install verify-wheelhouse "$wheelhouse"
python3 -m venv .venv
.venv/bin/python -m pip --isolated install --no-index --find-links "$wheelhouse" --only-binary=:all: -r requirements.txt
.venv/bin/python -m pip check
evidence=$(mktemp -d)
printf 'Isolated validation report: %s\n' "$evidence/validation.json"
.venv/bin/python -m operations.validate_release --out "$evidence/validation.json"
printf '%s\n' 'Local development validation passed. Production approval remains separate.'
