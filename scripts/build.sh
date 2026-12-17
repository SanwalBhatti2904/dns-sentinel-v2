#!/usr/bin/env bash
# Build the Rust PCAP worker and the Go program into ./bin (Linux / macOS).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
export PATH="$ROOT/.toolchain/go/bin:${CARGO_HOME:-$HOME/.cargo}/bin:$PATH"

for t in go cargo; do
  command -v "$t" >/dev/null 2>&1 || { echo "[x] '$t' not found. Run ./scripts/install-linux.sh first." >&2; exit 1; }
done
CC_BIN="${CC:-$(command -v gcc || command -v cc || command -v clang || true)}"
[ -n "$CC_BIN" ] || { echo "[x] No C compiler found (needed by the SQLite driver)." >&2; exit 1; }

# The SQLite driver triggers a harmless warning on newer gcc; silence it when the compiler is gcc.
export CGO_ENABLED=1
if "$CC_BIN" --version 2>/dev/null | head -n1 | grep -qi 'gcc'; then
  export CGO_CFLAGS="${CGO_CFLAGS:-} -Wno-discarded-qualifiers"
fi

mkdir -p bin data
echo "[*] Building the Rust PCAP worker..."
cargo build --release --locked --manifest-path rust/dns-pcap-worker/Cargo.toml
cp rust/dns-pcap-worker/target/release/dns-pcap-worker bin/dns-pcap-worker
echo "[*] Building the Go program (first build downloads modules and compiles SQLite; this can take a few minutes)..."
go build -trimpath -ldflags="-s -w" -o bin/dns-sentinel ./cmd/dns-sentinel
./bin/dns-sentinel version
echo "[+] Built: bin/dns-sentinel and bin/dns-pcap-worker"
