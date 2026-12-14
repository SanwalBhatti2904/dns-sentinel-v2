#!/usr/bin/env bash
#
# build-release.sh - build an optimized release archive of DNS Sentinel.
#
# Run from anywhere:   ./build-release.sh
# Output:              release/dns-sentinel-<version>-<os>-<arch>.tar.gz
#

set -euo pipefail

# Always work from the directory where this script is located (Project Root)
cd "$(dirname "${BASH_SOURCE[0]}")"

APP_NAME="dns-sentinel"
WORKER_NAME="dns-pcap-worker"
OUT_ROOT="release"

echo "=== DNS Sentinel Release Build ==="
echo ""

# --- Check required tools ----------------------------------------------------
for tool in go cargo gcc tar sha256sum; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "Error: '$tool' is required but was not found in PATH." >&2
        exit 1
    fi
done

# --- Read the version from the Go source -------------------------------------
MAIN_GO=$(find . -name "main.go" -not -path "*/target/*" -not -path "*/vendor/*" | head -n 1)

VERSION="$(sed -n -E 's/^[[:space:]]*(const|var)?[[:space:]]*version[[:space:]]*=[[:space:]]*"([^"]+)".*/\2/p' "$MAIN_GO" | head -n 1)"

if [ -z "$VERSION" ]; then
    VERSION="2.0.0"
fi

GOOS_NAME="$(go env GOOS)"
GOARCH_NAME="$(go env GOARCH)"
PKG="${APP_NAME}-${VERSION}-${GOOS_NAME}-${GOARCH_NAME}"
STAGE="${OUT_ROOT}/${PKG}"

echo "Version:  $VERSION"
echo "Platform: ${GOOS_NAME}/${GOARCH_NAME}"
echo ""

# --- Clean previous output of THIS version only ------------------------------
rm -rf "${STAGE}" "${OUT_ROOT}/${PKG}.tar.gz" "${OUT_ROOT}/${PKG}.tar.gz.sha256"
mkdir -p "${STAGE}/bin" "${STAGE}/data" "${STAGE}/scripts"

# --- 1. Go binary ------------------------------------------------------------
echo "[1/4] Building Go binary..."
CGO_ENABLED=1 CGO_CFLAGS="-Wno-discarded-qualifiers" go build \
    -trimpath \
    -ldflags="-s -w" \
    -o "${STAGE}/bin/${APP_NAME}" \
    ./cmd/dns-sentinel
echo "  OK: ${STAGE}/bin/${APP_NAME}"

# --- 2. Rust worker ----------------------------------------------------------
echo "[2/4] Building Rust worker..."
cargo build --release --manifest-path rust/dns-pcap-worker/Cargo.toml
cp "rust/dns-pcap-worker/target/release/${WORKER_NAME}" "${STAGE}/bin/${WORKER_NAME}"
echo "  OK: ${STAGE}/bin/${WORKER_NAME}"

# --- 3. Web assets, docs and installer ---------------------------------------
echo "[3/4] Copying web assets and docs..."
cp -r web "${STAGE}/web"
[ -f README.md ] && cp README.md "${STAGE}/README.md"
[ -f LICENSE ] && cp LICENSE "${STAGE}/LICENSE"

cp scripts/install.sh scripts/run.sh "${STAGE}/scripts/"
chmod +x "${STAGE}/scripts/"*.sh
[ -d docs ] && cp -r docs "${STAGE}/docs"
echo "  OK"

# --- 4. Smoke test the built binaries, then package --------------------------
echo "[4/4] Smoke-testing and packaging..."
"${STAGE}/bin/${APP_NAME}" version
"${STAGE}/bin/${WORKER_NAME}" --help >/dev/null 2>&1

tar -czf "${OUT_ROOT}/${PKG}.tar.gz" -C "${OUT_ROOT}" "${PKG}"
(cd "${OUT_ROOT}" && sha256sum "${PKG}.tar.gz" > "${PKG}.tar.gz.sha256")

echo ""
echo "=== Build Complete ==="
echo ""
ls -lh "${OUT_ROOT}/${PKG}.tar.gz" "${OUT_ROOT}/${PKG}.tar.gz.sha256"
echo ""
echo "To try the archive:"
echo "  mkdir -p /tmp/dns-sentinel-test"
echo "  tar -xzf ${OUT_ROOT}/${PKG}.tar.gz -C /tmp/dns-sentinel-test"
echo "  cd /tmp/dns-sentinel-test/${PKG}"
echo "  ./bin/dns-sentinel version"
echo "  ./bin/dns-sentinel serve --port 8080"