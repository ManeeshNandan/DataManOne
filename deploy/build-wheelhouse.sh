#!/usr/bin/env bash
# Run on matching OS/architecture/Python with trusted package index access.
set -euo pipefail
cd "$(dirname "$0")/.."
wheelhouse=${1:-../dmo-wheelhouse}
[[ ! -e "$wheelhouse" && ! -L "$wheelhouse" ]] || { echo 'Use a fresh wheelhouse directory.' >&2; exit 1; }
mkdir -m 700 "$wheelhouse"
python -m pip download --only-binary=:all: --dest "$wheelhouse" -r requirements.txt
(cd "$wheelhouse" && sha256sum ./*.whl > SHA256SUMS)
python -m operations.native_install verify-wheelhouse "$wheelhouse"
