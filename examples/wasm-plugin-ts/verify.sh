#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if ! command -v tsc >/dev/null 2>&1; then
  echo "SKIP: tsc not found on PATH; skipping examples/wasm-plugin-ts build."
  exit 0
fi

if ! command -v jco >/dev/null 2>&1; then
  echo "SKIP: jco not found on PATH; skipping examples/wasm-plugin-ts build."
  exit 0
fi

cd "${SCRIPT_DIR}"
tsc
mkdir -p build
jco componentize dist/plugin.js --wit wit --world-name plugin \
  -o build/cordis_example_wasm_plugin_ts.wasm
echo "Built ${SCRIPT_DIR}/build/cordis_example_wasm_plugin_ts.wasm"
