#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if ! command -v jco >/dev/null 2>&1; then
  echo "SKIP: jco not found on PATH; skipping examples/wasm-plugin-js build."
  exit 0
fi

cd "${SCRIPT_DIR}"
mkdir -p build
jco componentize src/plugin.js --wit wit --world-name plugin \
  -o build/cordis_example_wasm_plugin_js.wasm
echo "Built ${SCRIPT_DIR}/build/cordis_example_wasm_plugin_js.wasm"
