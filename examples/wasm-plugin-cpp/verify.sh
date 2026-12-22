#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WASI_SDK_PATH="${WASI_SDK_PATH:-/opt/wasi-sdk}"

if ! command -v wit-bindgen >/dev/null 2>&1; then
  echo "SKIP: wit-bindgen not found on PATH; skipping examples/wasm-plugin-cpp build."
  exit 0
fi

if [ ! -x "${WASI_SDK_PATH}/bin/clang++" ]; then
  echo "SKIP: wasi-sdk clang++ not found at ${WASI_SDK_PATH}/bin/clang++; skipping examples/wasm-plugin-cpp build."
  exit 0
fi

make -C "${SCRIPT_DIR}" WASI_SDK_PATH="${WASI_SDK_PATH}"
echo "Built ${SCRIPT_DIR}/build/cordis_example_wasm_plugin_cpp.wasm"
