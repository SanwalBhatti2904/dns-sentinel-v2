#!/usr/bin/env bash
# Install build dependencies on Kali / Debian / Ubuntu and build DNS Sentinel.
#   ./scripts/install-kali.sh            install packages (sudo) and build
#   ./scripts/install-kali.sh --no-apt   skip package installation
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

if [ "${1:-}" != "--no-apt" ]; then
    echo "[*] Installing build dependencies (golang, gcc, cargo, sqlite3)…"
    sudo apt-get update
    sudo apt-get install -y golang-go gcc cargo rustc sqlite3 ca-certificates
fi

need_ver() { # name, have, want
    printf '%s\n%s\n' "$3" "$2" | sort -V -C || { echo "Error: $1 $2 is older than the required $3." >&2; exit 1; }
}
GO_VER=$(go version | sed -E 's/.*go([0-9]+\.[0-9]+).*/\1/')
need_ver "Go" "$GO_VER" "1.21"
CARGO_VER=$(cargo --version | awk '{print $2}')
# Cargo.lock uses lockfile version 4, which needs cargo >= 1.78.
if ! printf '%s\n%s\n' "1.78.0" "$CARGO_VER" | sort -V -C; then
    echo "[!] cargo $CARGO_VER is older than 1.78; regenerating Cargo.lock for the build."
    rm -f rust/dns-pcap-worker/Cargo.lock
fi

echo "[*] Building…"
make build-rust build-go
mkdir -p data
echo
echo "[+] Done. Start the dashboard with:  ./scripts/run.sh"
echo "    then open http://127.0.0.1:8080"
