#!/usr/bin/env bash
# The second cut, NOT run in 64.0.0 yet: the Python glue goes once the Server has
# taken it. `pyo3-sqlite` and `_pyffi` are the features that remain for it.
# Same tool, same rules: `--check` first.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
exec python3 scripts/cut/cut_feature.py --false pyo3-sqlite --false _pyffi "$@"
