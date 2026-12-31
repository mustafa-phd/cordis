#!/usr/bin/env bash
set -euo pipefail

STRICT="${CORDIS_REQUIRE_POLYGLOT:-0}"
LANG=""

USAGE="Usage: $0 [--strict] <rust|c|cpp|go|js|python|ts|all>"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --strict)
      STRICT="1"
      shift
      ;;
    -h | --help)
      echo "${USAGE}" >&2
      exit 0
      ;;
    -*)
      echo "ERROR: unknown option '$1'." >&2
      echo "${USAGE}" >&2
      exit 2
      ;;
    *)
      if [ -n "${LANG}" ]; then
        echo "ERROR: unexpected extra argument '$1'." >&2
        echo "${USAGE}" >&2
        exit 2
      fi
      LANG="$1"
      shift
      ;;
  esac
done

if [ -z "${LANG}" ]; then
  echo "${USAGE}" >&2
  exit 2
fi

if [ "${LANG}" = "all" ]; then
  STRICT_ARGS=()
  if [ "${STRICT}" = "1" ]; then
    STRICT_ARGS=("--strict")
  fi
  for target_lang in rust c cpp go js python ts; do
    "${BASH_SOURCE[0]}" ${STRICT_ARGS[@]+"${STRICT_ARGS[@]}"} "${target_lang}"
  done
  exit 0
fi

EXAMPLES_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPO_ROOT="$(cd "${EXAMPLES_DIR}/.." && pwd)"
WASI_SDK_PATH="${WASI_SDK_PATH:-/opt/wasi-sdk}"
TMP_DIR=""
EXTRA_CLEANUP_DIRS=()
BUILD_ARGS=()
CLEAN_BUILD_DIR="1"
PROFILE="standard"

case "${LANG}" in
  rust)
    EXAMPLE_NAME="wasm-plugin"
    EXAMPLE_DIR="${EXAMPLES_DIR}/${EXAMPLE_NAME}"
    WASM_PATH="${EXAMPLE_DIR}/target/wasm32-wasip2/release/cordis_example_wasm_plugin.wasm"
    BUILD_ARGS=("--release")
    CLEAN_BUILD_DIR="0"
    PROFILE="standard"
    ;;
  c | cpp)
    EXAMPLE_NAME="wasm-plugin-${LANG}"
    EXAMPLE_DIR="${EXAMPLES_DIR}/${EXAMPLE_NAME}"
    WASM_PATH="${EXAMPLE_DIR}/build/cordis_example_wasm_plugin_${LANG}.wasm"
    EXTRA_CLEANUP_DIRS=("${EXAMPLE_DIR}/gen")
    PROFILE="standard"
    ;;
  go)
    EXAMPLE_NAME="wasm-plugin-${LANG}"
    EXAMPLE_DIR="${EXAMPLES_DIR}/${EXAMPLE_NAME}"
    WASM_PATH="${EXAMPLE_DIR}/build/cordis_example_wasm_plugin_${LANG}.wasm"
    EXTRA_CLEANUP_DIRS=("${EXAMPLE_DIR}/internal/gen")
    PROFILE="standard"
    ;;
  js)
    EXAMPLE_NAME="wasm-plugin-${LANG}"
    EXAMPLE_DIR="${EXAMPLES_DIR}/${EXAMPLE_NAME}"
    WASM_PATH="${EXAMPLE_DIR}/build/cordis_example_wasm_plugin_${LANG}.wasm"
    PROFILE="polyglot"
    ;;
  python)
    EXAMPLE_NAME="wasm-plugin-${LANG}"
    EXAMPLE_DIR="${EXAMPLES_DIR}/${EXAMPLE_NAME}"
    WASM_PATH="${EXAMPLE_DIR}/build/cordis_example_wasm_plugin_${LANG}.wasm"
    EXTRA_CLEANUP_DIRS=("${EXAMPLE_DIR}/plugin")
    PROFILE="polyglot"
    ;;
  ts)
    EXAMPLE_NAME="wasm-plugin-${LANG}"
    EXAMPLE_DIR="${EXAMPLES_DIR}/${EXAMPLE_NAME}"
    WASM_PATH="${EXAMPLE_DIR}/build/cordis_example_wasm_plugin_${LANG}.wasm"
    EXTRA_CLEANUP_DIRS=("${EXAMPLE_DIR}/dist")
    PROFILE="polyglot"
    ;;
  *)
    echo "ERROR: unsupported plugin language '${LANG}' (expected rust|c|cpp|go|js|python|ts|all)." >&2
    exit 2
    ;;
esac

cleanup() {
  if [ -n "${TMP_DIR}" ] && [ -d "${TMP_DIR}" ]; then
    rm -rf "${TMP_DIR}"
  fi
  rm -f "${WASM_PATH}.sig"
  if [ "${CLEAN_BUILD_DIR}" = "1" ]; then
    rm -rf "${EXAMPLE_DIR}/build" ${EXTRA_CLEANUP_DIRS[@]+"${EXTRA_CLEANUP_DIRS[@]}"}
  fi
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

require_rust_target() {
  local target="$1"
  if command -v rustup >/dev/null 2>&1; then
    if ! rustup target list --installed 2>/dev/null | grep -qx "${target}"; then
      missing_tool "Rust target ${target} is not installed (run: rustup target add ${target})"
    fi
  elif command -v rustc >/dev/null 2>&1; then
    local target_libdir=""
    target_libdir="$(rustc --print target-libdir --target "${target}" 2>/dev/null || true)"
    if [ -z "${target_libdir}" ] || [ ! -d "${target_libdir}" ]; then
      missing_tool "Rust target ${target} is not installed"
    fi
  else
    missing_tool "rustup/rustc not found on PATH"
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
  rust)
    require_cmd cargo
    require_rust_target wasm32-wasip2
    require_cmd wasm-tools
    ;;
  c)
    require_cmd wit-bindgen
    require_exec "${WASI_SDK_PATH}/bin/clang" "wasi-sdk clang"
    require_cmd wasm-tools
    export WASI_SDK_PATH
    ;;
  cpp)
    require_cmd wit-bindgen
    require_exec "${WASI_SDK_PATH}/bin/clang" "wasi-sdk clang"
    require_exec "${WASI_SDK_PATH}/bin/clang++" "wasi-sdk clang++"
    require_cmd wasm-tools
    export WASI_SDK_PATH
    ;;
  go)
    require_cmd tinygo
    require_cmd wit-bindgen-go
    require_cmd wasm-tools
    ;;
  js)
    if [ -d "${EXAMPLE_DIR}/node_modules/.bin" ]; then
      PATH="${EXAMPLE_DIR}/node_modules/.bin${PATH:+:${PATH}}"
      export PATH
    fi
    require_cmd jco
    require_cmd wasm-tools
    ;;
  python)
    require_cmd componentize-py
    require_cmd wasm-tools
    ;;
  ts)
    if [ -d "${EXAMPLE_DIR}/node_modules/.bin" ]; then
      PATH="${EXAMPLE_DIR}/node_modules/.bin${PATH:+:${PATH}}"
      export PATH
    fi
    require_cmd tsc
    require_cmd jco
    require_cmd wasm-tools
    ;;
esac

TMP_DIR="$(mktemp -d)"
run_cordis keygen --out-secret "${TMP_DIR}/plugin.sk" --out-public "${TMP_DIR}/plugin.pk" --force
run_cordis build "${EXAMPLE_DIR}/cordis.yml" ${BUILD_ARGS[@]+"${BUILD_ARGS[@]}"} --sign-key "${TMP_DIR}/plugin.sk"
run_cordis check "${EXAMPLE_DIR}/cordis.yml"
wasm-tools validate --features component-model "${WASM_PATH}"
run_cordis verify-wasm "${WASM_PATH}" --sig "${WASM_PATH}.sig" --trust-key "${TMP_DIR}/plugin.pk"

if [ "${LANG}" != "rust" ]; then
  CORDIS_WASM_PLUGIN_PATH="${WASM_PATH}" \
    cargo run --manifest-path "${REPO_ROOT}/examples/wasmtime-plugin/Cargo.toml" -- --profile "${PROFILE}" --config-mode raw
fi

CORDIS_WASM_PLUGIN_PATH="${WASM_PATH}" \
  cargo run --manifest-path "${REPO_ROOT}/examples/wasmtime-plugin/Cargo.toml" -- --profile "${PROFILE}" --config-mode wire

CORDIS_WASM_PLUGIN_PATH="${WASM_PATH}" \
  cargo run --manifest-path "${REPO_ROOT}/examples/wasmtime-plugin/Cargo.toml" -- --profile "${PROFILE}" --config-mode empty

if [ "${LANG}" = "rust" ]; then
  echo "Verified ${WASM_PATH} (component-model, ML-DSA-65 signed, WireConfigValue + empty configs executed in cordis-package-wasm)"
else
  echo "Verified ${WASM_PATH} (component-model, ML-DSA-65 signed, raw + WireConfigValue + empty configs executed in cordis-package-wasm)"
fi
