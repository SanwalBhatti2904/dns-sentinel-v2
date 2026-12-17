#!/usr/bin/env bash
# Start the DNS Sentinel dashboard (Linux / macOS) from the project root.
#   ./scripts/run.sh [--port 8080] [--host 127.0.0.1] [other serve flags]
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

if [ ! -x bin/dns-sentinel ]; then
    echo "bin/dns-sentinel not found. Build it first:  ./scripts/install-linux.sh" >&2
    exit 1
fi
if [ ! -x bin/dns-pcap-worker ]; then
    echo "Note: bin/dns-pcap-worker is missing; the PCAP Analyzer needs it (run ./scripts/build.sh)." >&2
fi
mkdir -p data
echo "Starting DNS Sentinel (dashboard defaults to http://127.0.0.1:8080; Ctrl+C to stop)"
exec ./bin/dns-sentinel serve "$@"
