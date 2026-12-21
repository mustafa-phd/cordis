#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if ! command -v tinygo >/dev/null 2>&1; then
  echo "SKIP: tinygo not found on PATH; skipping examples/wasm-plugin-go build."
  exit 0
fi

if ! command -v wit-bindgen-go >/dev/null 2>&1; then
  echo "SKIP: wit-bindgen-go not found on PATH; skipping examples/wasm-plugin-go build."
  exit 0
fi

cd "${SCRIPT_DIR}"
wit-bindgen-go generate --world plugin --out internal/gen ./wit
mkdir -p build
tinygo build -target=wasip2 --wit-package ./wit --wit-world plugin \
  -o build/cordis_example_wasm_plugin_go.wasm .
echo "Built ${SCRIPT_DIR}/build/cordis_example_wasm_plugin_go.wasm"
