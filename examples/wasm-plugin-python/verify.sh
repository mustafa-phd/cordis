#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if ! command -v componentize-py >/dev/null 2>&1; then
  echo "SKIP: componentize-py not found on PATH; skipping examples/wasm-plugin-python build."
  exit 0
fi

cd "${SCRIPT_DIR}"
mkdir -p build
componentize-py -d wit -w plugin bindings .
componentize-py -d wit -w plugin componentize app \
  -o build/cordis_example_wasm_plugin_python.wasm
echo "Built ${SCRIPT_DIR}/build/cordis_example_wasm_plugin_python.wasm"
