#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
WASI_SDK_PATH="${WASI_SDK_PATH:-/opt/wasi-sdk}"
REQUIRE_POLYGLOT="${CORDIS_REQUIRE_POLYGLOT:-0}"
WASM_PATH="${SCRIPT_DIR}/build/cordis_example_wasm_plugin_cpp.wasm"
TMP_DIR=""

cleanup() {
  if [ -n "${TMP_DIR}" ] && [ -d "${TMP_DIR}" ]; then
    rm -rf "${TMP_DIR}"
  fi
  rm -f "${WASM_PATH}.sig"
  rm -rf "${SCRIPT_DIR}/build" "${SCRIPT_DIR}/gen"
}
trap cleanup EXIT

missing_tool() {
  local msg="$1"
  if [ "${REQUIRE_POLYGLOT}" = "1" ]; then
    echo "ERROR: ${msg} (CORDIS_REQUIRE_POLYGLOT=1)." >&2
    exit 1
  fi
  echo "SKIP: ${msg}; skipping examples/wasm-plugin-cpp verification."
  exit 0
}

if ! command -v wit-bindgen >/dev/null 2>&1; then
  missing_tool "wit-bindgen not found on PATH"
fi

if [ ! -x "${WASI_SDK_PATH}/bin/clang" ]; then
  missing_tool "wasi-sdk clang not found at ${WASI_SDK_PATH}/bin/clang"
fi

if [ ! -x "${WASI_SDK_PATH}/bin/clang++" ]; then
  missing_tool "wasi-sdk clang++ not found at ${WASI_SDK_PATH}/bin/clang++"
fi

if ! command -v wasm-tools >/dev/null 2>&1; then
  missing_tool "wasm-tools not found on PATH"
fi

run_cordis() {
  if command -v cordis >/dev/null 2>&1; then
    cordis "$@"
  else
    cargo run --locked --manifest-path "${REPO_ROOT}/Cargo.toml" -p cordis-cli -- "$@"
  fi
}

make -C "${SCRIPT_DIR}" WASI_SDK_PATH="${WASI_SDK_PATH}"
wasm-tools validate --features component-model "${WASM_PATH}"

TMP_DIR="$(mktemp -d)"
run_cordis keygen --out-secret "${TMP_DIR}/plugin.sk" --out-public "${TMP_DIR}/plugin.pk" --force
run_cordis sign-wasm "${WASM_PATH}" --key "${TMP_DIR}/plugin.sk" --out "${WASM_PATH}.sig"
run_cordis verify-wasm "${WASM_PATH}" --sig "${WASM_PATH}.sig" --trust-key "${TMP_DIR}/plugin.pk"

CORDIS_WASM_PLUGIN_PATH="${WASM_PATH}" \
  cargo run --locked --manifest-path "${REPO_ROOT}/examples/wasmtime-plugin/Cargo.toml" -- --profile standard

echo "Verified ${WASM_PATH} (component-model, ML-DSA-65 signed, executed in cordis-package-wasm)"
