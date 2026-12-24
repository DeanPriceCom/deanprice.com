#!/usr/bin/env bash
set -euo pipefail

for arg in "$@"; do
    case "${arg}" in
        --dev)
            export DEV_BUILD=1
            ;;
        *)
            echo "FATAL: unknown argument '${arg}'. Usage: bash scripts/build.sh [--dev]" >&2
            exit 1
            ;;
    esac
done

echo "==> Starting build pipeline..."

# 0. Resolve Go & Git commands
GO_CMD="go"
if ! command -v go >/dev/null 2>&1 && command -v go.exe >/dev/null 2>&1; then
    GO_CMD="go.exe"
fi

GIT_CMD=""
if command -v git >/dev/null 2>&1; then
    GIT_CMD="git"
elif command -v git.exe >/dev/null 2>&1; then
    GIT_CMD="git.exe"
fi

# 0.5. Resolve & validate WASM build mode via Go single source of truth
BUILD_MODE="$("${GO_CMD}" run ./tools -task=buildmode | tr -d '\r')"
case "${BUILD_MODE}" in
    prod|dev) ;;
    *)
        echo "FATAL: unexpected build mode '${BUILD_MODE}'" >&2
        exit 1
        ;;
esac
echo "==> Build mode: ${BUILD_MODE}"

TOOLS_DIR="$(pwd)/.tools"

require_linux_amd64_for_tools() {
    local tool_desc="$1"
    local os_name arch_name
    os_name="$(uname -s 2>/dev/null || echo unknown)"
    arch_name="$(uname -m 2>/dev/null || echo unknown)"
    if [ "${os_name}" != "Linux" ] || [ "${arch_name}" != "x86_64" ]; then
        echo "FATAL: ${tool_desc} not found in PATH, and automatic fallback downloads only support linux-amd64 (detected ${os_name}/${arch_name}). Please install ${tool_desc} in PATH." >&2
        exit 1
    fi
}

# 1. Resolve & Cache TinyGo if not in PATH
TINYGO_CMD="tinygo"
if ! command -v tinygo >/dev/null 2>&1; then
    if command -v tinygo.exe >/dev/null 2>&1; then
        TINYGO_CMD="tinygo.exe"
    else
        TINYGO_VERSION="0.41.1"
        TINYGO_SHA256="e156d1d93a376eef639a4143d13be07e8c463fb6cf2d7d447698ed4474d23e91"
        require_linux_amd64_for_tools "TinyGo v${TINYGO_VERSION}"
        if [ ! -d "${TOOLS_DIR}/tinygo/bin" ]; then
            mkdir -p "${TOOLS_DIR}"
            echo "==> TinyGo not found in PATH. Downloading TinyGo v${TINYGO_VERSION}..."
            curl -fsSL --retry 5 --retry-delay 2 --retry-connrefused "https://github.com/tinygo-org/tinygo/releases/download/v${TINYGO_VERSION}/tinygo${TINYGO_VERSION}.linux-amd64.tar.gz" -o "${TOOLS_DIR}/tinygo.tar.gz"
            echo "${TINYGO_SHA256}  ${TOOLS_DIR}/tinygo.tar.gz" | sha256sum -c -
            tar -xzf "${TOOLS_DIR}/tinygo.tar.gz" -C "${TOOLS_DIR}"
            rm -f "${TOOLS_DIR}/tinygo.tar.gz"
        fi
        export PATH="${TOOLS_DIR}/tinygo/bin:${PATH}"
    fi
fi

echo "==> Using Go: $(${GO_CMD} version)"
echo "==> Using TinyGo: $(${TINYGO_CMD} version)"

# 2. Resolve & Cache Binaryen (wasm-opt) if not in PATH
WASM_OPT_CMD="wasm-opt"
if ! command -v wasm-opt >/dev/null 2>&1; then
    if command -v wasm-opt.exe >/dev/null 2>&1; then
        WASM_OPT_CMD="wasm-opt.exe"
    else
        BINARYEN_VERSION="version_126"
        BINARYEN_SHA256="e487e0eac1f02a6739816c617270b033e5d3f8ca90439301fd0286460322fd76"
        BINARYEN_DIR="binaryen-${BINARYEN_VERSION}"
        require_linux_amd64_for_tools "Binaryen ${BINARYEN_VERSION} (wasm-opt)"
        if [ ! -d "${TOOLS_DIR}/${BINARYEN_DIR}/bin" ]; then
            mkdir -p "${TOOLS_DIR}"
            echo "==> wasm-opt not found in PATH. Downloading Binaryen ${BINARYEN_VERSION}..."
            curl -fsSL --retry 5 --retry-delay 2 --retry-connrefused "https://github.com/WebAssembly/binaryen/releases/download/${BINARYEN_VERSION}/binaryen-${BINARYEN_VERSION}-x86_64-linux.tar.gz" -o "${TOOLS_DIR}/binaryen.tar.gz"
            echo "${BINARYEN_SHA256}  ${TOOLS_DIR}/binaryen.tar.gz" | sha256sum -c -
            tar -xzf "${TOOLS_DIR}/binaryen.tar.gz" -C "${TOOLS_DIR}"
            rm -f "${TOOLS_DIR}/binaryen.tar.gz"
        fi
        export PATH="${TOOLS_DIR}/${BINARYEN_DIR}/bin:${PATH}"
    fi
fi

echo "==> Using wasm-opt: $(${WASM_OPT_CMD} --version)"

# 3. Generate obfuscated keystreams and sync CSP in _headers
echo "==> Running go generate..."
"${GO_CMD}" generate .

# 4. Compile Micro-WASM binary with TinyGo
if [ "${BUILD_MODE}" = "dev" ]; then
    echo "==> Compiling WebAssembly binary with TinyGo (-tags dev: local dev hosts enabled)..."
    "${TINYGO_CMD}" build -tags dev -opt=z -no-debug -panic=trap -target wasm -o main.wasm .
else
    echo "==> Compiling WebAssembly binary with TinyGo (production strict domain lock)..."
    "${TINYGO_CMD}" build -opt=z -no-debug -panic=trap -target wasm -o main.wasm .
fi

# 5. Post-optimize with wasm-opt
echo "==> Optimizing with wasm-opt -Oz..."
"${WASM_OPT_CMD}" -Oz --strip-debug --strip-dwarf --strip-producers -o main.wasm main.wasm

# 5.5. Verify compiled WASM binary matches target build mode (DCE / -tags dev parity)
echo "==> Verifying main.wasm matches ${BUILD_MODE} build mode..."
"${GO_CMD}" run ./tools -task=verify-wasm

# 6. Synchronize README.md WASM size metrics (production builds only)
if [ "${BUILD_MODE}" = "prod" ]; then
    echo "==> Synchronizing README.md WASM size metrics..."
    "${GO_CMD}" run ./tools -task=readme
else
    echo "==> Skipping README.md WASM size sync in dev build mode..."
fi

# 7. Ensure wasm_exec.js exists in workspace root (with ES5 optional-chaining patch matching CI)
if [ ! -f wasm_exec.js ]; then
    TINYGOROOT="$(${TINYGO_CMD} env TINYGOROOT)"
    echo "==> Provisioning patched wasm_exec.js from ${TINYGOROOT}..."
    sed 's/this\._goRefCounts?\.\[id\]/this._goRefCounts \&\& this._goRefCounts[id]/' "${TINYGOROOT}/targets/wasm_exec.js" > wasm_exec.js
fi

# 8. Assemble isolated dist/ deployment bundle
if [ -n "${GIT_CMD}" ] && [ "$("${GIT_CMD}" rev-parse --is-shallow-repository 2>/dev/null)" = "true" ]; then
    HEAD_SHA="$("${GIT_CMD}" rev-parse HEAD 2>/dev/null || true)"
    echo "==> Unshallowing git history for sitemap lastmod (${CF_PAGES_COMMIT_SHA:-${HEAD_SHA}})..."
    GIT_TERMINAL_PROMPT=0 "${GIT_CMD}" fetch --unshallow --quiet origin "${CF_PAGES_COMMIT_SHA:-${HEAD_SHA}}" \
        || GIT_TERMINAL_PROMPT=0 "${GIT_CMD}" fetch --unshallow --quiet origin \
        || echo "WARN: git unshallow failed; sitemap <lastmod> may be omitted" >&2
fi
echo "==> Assembling isolated dist/ bundle..."
"${GO_CMD}" run ./tools -task=dist

echo "==> Build completed successfully!"
