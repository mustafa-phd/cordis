#!/usr/bin/env bash
set -euo pipefail

STRICT="${CORDIS_REQUIRE_POLYGLOT:-0}"
LANG=""

while [ "$#" -gt 0 ]; do
  case "$1" in
    --strict)
      STRICT="1"
      shift
      ;;
    -h | --help)
      echo "Usage: $0 [--strict] <c|cpp|go|js|python|ts>" >&2
      exit 0
      ;;
    -*)
      echo "ERROR: unknown option '$1'." >&2
      echo "Usage: $0 [--strict] <c|cpp|go|js|python|ts>" >&2
      exit 2
      ;;
    *)
      if [ -n "${LANG}" ]; then
        echo "ERROR: unexpected extra argument '$1'." >&2
        echo "Usage: $0 [--strict] <c|cpp|go|js|python|ts>" >&2
        exit 2
      fi
      LANG="$1"
      shift
      ;;
  esac
done

if [ -z "${LANG}" ]; then
  echo "Usage: $0 [--strict] <c|cpp|go|js|python|ts>" >&2
  exit 2
fi

EXAMPLES_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPO_ROOT="$(cd "${EXAMPLES_DIR}/.." && pwd)"
WIT_DIR="${EXAMPLES_DIR}/wit"
EXAMPLE_NAME="wasm-plugin-${LANG}"
EXAMPLE_DIR="${EXAMPLES_DIR}/${EXAMPLE_NAME}"
WASI_SDK_PATH="${WASI_SDK_PATH:-/opt/wasi-sdk}"
WASM_PATH="${EXAMPLE_DIR}/build/cordis_example_wasm_plugin_${LANG}.wasm"
TMP_DIR=""
EXTRA_CLEANUP_DIRS=()
PROFILE="standard"

case "${LANG}" in
  c | cpp)
    EXTRA_CLEANUP_DIRS=("${EXAMPLE_DIR}/gen")
    PROFILE="standard"
    ;;
  go)
    EXTRA_CLEANUP_DIRS=("${EXAMPLE_DIR}/internal/gen")
    PROFILE="standard"
    ;;
  js)
    PROFILE="polyglot"
    ;;
  python)
    EXTRA_CLEANUP_DIRS=("${EXAMPLE_DIR}/plugin")
    PROFILE="polyglot"
    ;;
  ts)
    EXTRA_CLEANUP_DIRS=("${EXAMPLE_DIR}/dist")
    PROFILE="polyglot"
    ;;
  *)
    echo "ERROR: unsupported plugin language '${LANG}' (expected c|cpp|go|js|python|ts)." >&2
    exit 2
    ;;
esac

cleanup() {
  if [ -n "${TMP_DIR}" ] && [ -d "${TMP_DIR}" ]; then
    rm -rf "${TMP_DIR}"
  fi
  rm -f "${WASM_PATH}.sig"
  rm -rf "${EXAMPLE_DIR}/build" ${EXTRA_CLEANUP_DIRS[@]+"${EXTRA_CLEANUP_DIRS[@]}"}
}
trap cleanup EXIT

missing_tool() {
  local msg="$1"
  if [ "${STRICT}" = "1" ]; then
    echo "ERROR: ${msg} (strict verification enabled)." >&2
    exit 1
  fi
  echo "WARNING: ${msg}; skipping examples/${EXAMPLE_NAME} verification (pass --strict or set CORDIS_REQUIRE_POLYGLOT=1 to fail)." >&2
  exit 0
}

require_cmd() {
  local cmd="$1"
  if ! command -v "${cmd}" >/dev/null 2>&1; then
    missing_tool "${cmd} not found on PATH"
  fi
}

require_exec() {
  local path="$1"
  local label="$2"
  if [ ! -x "${path}" ]; then
    missing_tool "${label} not found at ${path}"
  fi
}

run_cordis() {
  if command -v cordis >/dev/null 2>&1; then
    cordis "$@"
  else
    cargo run --locked --manifest-path "${REPO_ROOT}/Cargo.toml" -p cordis-cli -- "$@"
  fi
}

case "${LANG}" in
  c)
    require_cmd wit-bindgen
    require_exec "${WASI_SDK_PATH}/bin/clang" "wasi-sdk clang"
    require_cmd wasm-tools
    make -C "${EXAMPLE_DIR}" WASI_SDK_PATH="${WASI_SDK_PATH}"
    ;;
  cpp)
    require_cmd wit-bindgen
    require_exec "${WASI_SDK_PATH}/bin/clang" "wasi-sdk clang"
    require_exec "${WASI_SDK_PATH}/bin/clang++" "wasi-sdk clang++"
    require_cmd wasm-tools
    make -C "${EXAMPLE_DIR}" WASI_SDK_PATH="${WASI_SDK_PATH}"
    ;;
  go)
    require_cmd tinygo
    require_cmd wit-bindgen-go
    require_cmd wasm-tools
    cd "${EXAMPLE_DIR}"
    wit-bindgen-go generate --world plugin --out internal/gen "${WIT_DIR}"
    mkdir -p build
    tinygo build -target=wasip2 --wit-package "${WIT_DIR}" --wit-world plugin \
      -o "${WASM_PATH}" .
    ;;
  js)
    if [ -d "${EXAMPLE_DIR}/node_modules/.bin" ]; then
      PATH="${EXAMPLE_DIR}/node_modules/.bin${PATH:+:${PATH}}"
      export PATH
    fi
    require_cmd jco
    require_cmd wasm-tools
    cd "${EXAMPLE_DIR}"
    mkdir -p build
    jco componentize src/plugin.js --wit "${WIT_DIR}" --world-name plugin \
      -o "${WASM_PATH}"
    ;;
  python)
    require_cmd componentize-py
    require_cmd wasm-tools
    cd "${EXAMPLE_DIR}"
    mkdir -p build
    componentize-py -d "${WIT_DIR}" -w plugin bindings .
    componentize-py -d "${WIT_DIR}" -w plugin componentize app \
      -o "${WASM_PATH}"
    ;;
  ts)
    if [ -d "${EXAMPLE_DIR}/node_modules/.bin" ]; then
      PATH="${EXAMPLE_DIR}/node_modules/.bin${PATH:+:${PATH}}"
      export PATH
    fi
    require_cmd tsc
    require_cmd jco
    require_cmd wasm-tools
    cd "${EXAMPLE_DIR}"
    tsc
    mkdir -p build
    jco componentize dist/plugin.js --wit "${WIT_DIR}" --world-name plugin \
      -o "${WASM_PATH}"
    ;;
esac

wasm-tools validate --features component-model "${WASM_PATH}"

TMP_DIR="$(mktemp -d)"
run_cordis keygen --out-secret "${TMP_DIR}/plugin.sk" --out-public "${TMP_DIR}/plugin.pk" --force
run_cordis sign-wasm "${WASM_PATH}" --key "${TMP_DIR}/plugin.sk" --out "${WASM_PATH}.sig"
run_cordis verify-wasm "${WASM_PATH}" --sig "${WASM_PATH}.sig" --trust-key "${TMP_DIR}/plugin.pk"

CORDIS_WASM_PLUGIN_PATH="${WASM_PATH}" \
  cargo run --manifest-path "${REPO_ROOT}/examples/wasmtime-plugin/Cargo.toml" -- --profile "${PROFILE}" --config-mode raw

CORDIS_WASM_PLUGIN_PATH="${WASM_PATH}" \
  cargo run --manifest-path "${REPO_ROOT}/examples/wasmtime-plugin/Cargo.toml" -- --profile "${PROFILE}" --config-mode wire

CORDIS_WASM_PLUGIN_PATH="${WASM_PATH}" \
  cargo run --manifest-path "${REPO_ROOT}/examples/wasmtime-plugin/Cargo.toml" -- --profile "${PROFILE}" --config-mode empty

echo "Verified ${WASM_PATH} (component-model, ML-DSA-65 signed, raw + WireConfigValue + empty configs executed in cordis-package-wasm)"
