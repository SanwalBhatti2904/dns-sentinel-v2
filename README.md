# DNS Sentinel v2

[![CI](https://github.com/SanwalBhatti2904/dns-sentinel-v2/actions/workflows/ci.yml/badge.svg)](https://github.com/SanwalBhatti2904/dns-sentinel-v2/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Repository: <https://github.com/SanwalBhatti2904/dns-sentinel-v2> &nbsp;|&nbsp; Releases: <https://github.com/SanwalBhatti2904/dns-sentinel-v2/releases>

**A lightweight DNS intelligence and defensive-security platform with a full web dashboard.**

DNS Sentinel resolves and inspects DNS records, checks a domain's email and DNS security configuration, monitors domains for changes, analyzes offline packet captures, and presents all of it in a dashboard — no terminal required. The original command-line interface is unchanged and still available.

> **Authorized use only.** DNS Sentinel is a defensive tool. Only analyze domains, networks and capture files that you own or are explicitly permitted to assess. See [License](#license) and [responsible use](docs/RESPONSIBLE-USE.md).

## Features

| Area | What you get |
|---|---|
| **Overview** | Live stat cards (monitored domains, investigations, new results, average risk, monthly lookups, active alerts), five Chart.js charts (risk trend, findings by severity, investigation activity, record distribution, monitoring activity) and sortable/paged tables. Every number comes from the database; unavailable metrics show "n/a". |
| **Domain Intelligence** | Look up any of the 15 supported record types (A, AAAA, MX, NS, TXT, CAA, SOA, PTR, SRV, CNAME, DNSKEY, DS, RRSIG, NSEC, NSEC3) against the default, a preset or a custom resolver. **Propagation check** queries 2–8 resolvers concurrently and groups identical answers. |
| **Investigations** | Stored runs (records + security analysis) with search, severity/kind/tag/date filters, sorting, paging, **tags and notes**, delete, exports, and a **side-by-side comparison** of two runs (record changes, new/resolved findings, score delta). |
| **DNS Monitoring** | Add / pause / resume / remove profiles, "check now", last-check status and latency, change list, alerts with acknowledge, bounded background worker pool, duplicate prevention, optional **webhook notifications**. |
| **PCAP Analyzer** | Upload a classic PCAP (≤ 50 MB) with a progress bar; the Rust worker extracts DNS queries/responses; results are streamed to disk, browsable with search/filters/paging and exportable as CSV/JSON. |
| **Security Findings** | SPF, DMARC, DKIM (selector you provide), CAA and DNSSEC checks with severity, **evidence** and remediation, plus a documented 0–100 posture score. Stored findings are filterable and exportable. |
| **History** | Advanced search over every query (domain, type, response, source, resolver, date range) with CSV/JSON export, plus a per-domain **change timeline**. |
| **Reports** | Per-investigation reports as standalone **HTML**, **JSON** or **CSV**, previewed in the dashboard. |
| **Settings** | Theme (light / dark / system), default resolver, timeout, retries, propagation resolvers, webhook notifications, system status and the scoring methodology. |

The dashboard has two hand-tuned themes (light and dark) built on CSS design tokens, a collapsible sidebar, keyboard-accessible controls and a responsive layout. The preference is stored in `localStorage` and applied before first paint; with no stored choice it follows the operating-system theme.

## Architecture

```
   CLI (dns-sentinel ...)               Dashboard (browser: HTML templates + vanilla JS + Chart.js)
            |                                     |
            |                              HTTP  /api/v1/*
            v                                     v
   +--------------------------------------------------------+
   |                       Go engine                        |
   |  resolver | security | investigate | monitoring | api  |
   |  database (versioned migrations) | report | notify     |
   +--------------------------------------------------------+
         |                    |                     |
         v                    v                     v
    DNS servers       SQLite (WAL mode)       Rust PCAP worker
   (UDP/TCP 53)    data/dns_sentinel.db     (JSON Lines on stdout)
```

* **Go 1.21+** — engine, API, CLI, database, monitoring. Pages are rendered with `html/template`.
* **Rust** — `dns-pcap-worker` parses classic PCAP files offline and prints one JSON object per line. It never touches the network or the database.
* **SQLite** — one local file; schema changes are versioned migrations (see [Database](#database)).
* **Frontend** — no Node.js, React, Angular or Vue. Vanilla ES modules, CSS custom properties and a vendored copy of Chart.js 4.4.1 (`web/static/vendor`), so the dashboard works **offline**.

## Requirements

**Build:** Go ≥ 1.21, Rust/Cargo ≥ 1.71 (the committed `Cargo.lock` is lockfile v3, readable by old Cargo), a C compiler (the SQLite driver uses CGO). Make is optional (the scripts do not need it).
**Run:** Linux and Windows 10/11 (64-bit) — see [`docs/PLATFORMS.md`](docs/PLATFORMS.md). macOS can be built from source but is not tested and has no prebuilt download. Original target: Intel Core i3-2100 / 4 GB RAM / Kali Linux. The PCAP analyzer streams data to disk instead of loading files into memory.

Go dependencies (unchanged from 0.5): `github.com/mattn/go-sqlite3`, `github.com/miekg/dns`. Rust: `serde`, `serde_json`. No new dependencies were added in v2.

## Quick start

Pick your platform. Linux and Windows use **separate scripts**. Details, supported versions and troubleshooting: [`docs/PLATFORMS.md`](docs/PLATFORMS.md). Cloning the repository creates the folder `dns-sentinel-v2` that all commands below use.

### Download a ready-made build (no compilers needed)

Open [Releases](https://github.com/SanwalBhatti2904/dns-sentinel-v2/releases), download the archive for your system and extract it:

- **Windows 10/11 (64-bit):** `dns-sentinel-<version>-windows.zip`, then double-click `run-windows.bat`
- **Linux (x86-64):** `dns-sentinel-<version>-linux.tar.gz`, then `./scripts/run.sh`

Then open http://127.0.0.1:8080. The Windows programs are unsigned, so SmartScreen may ask you to confirm the first start ("More info", then "Run anyway"). If Windows reports a missing `VCRUNTIME140.dll`, install Microsoft's Visual C++ Redistributable. The Linux archive is built on a recent Ubuntu, so on much older distributions build from source instead (below).

### Linux (Kali, Ubuntu, Debian, Fedora, Arch, openSUSE, Alpine ...)

```bash
git clone https://github.com/SanwalBhatti2904/dns-sentinel-v2.git
cd dns-sentinel-v2
./scripts/install-kali.sh      # detects apt/dnf/pacman/zypper/apk, installs missing tools, builds
./scripts/run.sh               # open http://127.0.0.1:8080
```

No `git`? Download the ZIP from the green **Code** button on GitHub (or `curl -L -o dns-sentinel-v2.zip https://github.com/SanwalBhatti2904/dns-sentinel-v2/archive/refs/heads/main.zip`), then `unzip dns-sentinel-v2.zip` (the folder is named `dns-sentinel-v2-main`; `cd` into it). If the scripts are not executable after unzipping, use `bash scripts/install-linux.sh` and `bash scripts/run.sh`.

(`install-kali.sh` is the same as `install-linux.sh`; it works on every supported distribution. If your distribution's Go is older than 1.21 the installer downloads the official, checksum-verified Go into `./.toolchain` automatically.)

### Windows 10 / 11 (64-bit)

Open PowerShell (install Git first if needed: `winget install Git.Git`). Use a short folder that is **not** synced by OneDrive:

```powershell
cd C:\
git clone https://github.com/SanwalBhatti2904/dns-sentinel-v2.git
cd dns-sentinel-v2
.\install-windows.bat          # installs Go, MinGW gcc and Rust via winget/rustup (asks first), builds
.\run-windows.bat              # starts the dashboard and opens it in your browser
```

If the compiler step fails (antivirus often removes freshly installed compiler files), run the installer from an **Administrator** PowerShell with `.\install-windows.bat -TrustTools`; see [`docs/PLATFORMS.md`](docs/PLATFORMS.md#windows-troubleshooting). Windows 7, 8 and 8.1 are **not supported**: the Go and Rust versions this project needs require Windows 10 or newer.

### macOS (not tested)

There is no prebuilt macOS download. `./scripts/install-linux.sh` should work with Homebrew (`brew install go rust`) and the Xcode command-line tools, but this has not been tested.

### Manual build

```bash
# needs: Go >= 1.21, Rust/cargo >= 1.71, a C compiler (gcc/clang)
./scripts/build.sh                      # Windows: .\scripts\windows\build.ps1
./bin/dns-sentinel serve --port 8080
```

Optional system-wide Linux install: `sudo ./scripts/install.sh`. Release archive: `./build-release.sh`.

## Using the dashboard

1. **Investigate quickly:** press **Investigate** in the top bar, enter a domain. DNS Sentinel looks up common record types, runs the security analysis and opens the stored result.
2. **Domain Intelligence:** pick record types and a resolver, press *Run lookup*. Tick *Save as investigation* to keep the result. Use *Propagation check* to compare resolvers.
3. **Security Findings:** enter a domain (and a DKIM selector if you know it, e.g. `google`). Each finding shows severity, evidence and remediation. *UNKNOWN* means the check could not be completed (for example the resolver failed) — it is never reported as "missing".
4. **Monitoring:** add a domain, record type, interval and resolver. The scheduler (on by default in `serve`) re-checks due profiles; differences between consecutive checks create changes and alerts.
5. **PCAP Analyzer:** drop a `.pcap`; filter the event table and export CSV/JSON.
6. **Reports:** choose an investigation and download HTML/JSON/CSV.

Severity colours: **CRITICAL** red, **WARNING** orange, **INFO** blue, **UNKNOWN** grey.

### Security score methodology

```
score    = 100 − 20 × (#CRITICAL findings) − 7 × (#WARNING findings), minimum 0
coverage = categories with at least one non-UNKNOWN finding / 5   (SPF, DMARC, DKIM, CAA, DNSSEC)
risk     = (100 − score) / 10        (0 = best, 10 = worst)
grade    = A ≥ 90, B ≥ 80, C ≥ 70, D ≥ 60, otherwise F
```

* INFO and UNKNOWN never change the score; UNKNOWN is never rewarded — it lowers *coverage* and the report says the score is partial.
* No score is reported when no category could be evaluated, and none for a non-existent (NXDOMAIN) domain.
* The score is a heuristic of DNS-visible email/DNS hygiene. It is **not** a vulnerability assessment, and a record being present does not prove a domain is secure (for example, DKIM key presence does not prove mail is signed; DNSSEC record presence does not prove the chain validates).
* The *average risk* on the Overview uses each domain's latest scored investigation.

### What the security checks look at

* **SPF** — missing, multiple records, `+all` / bare `all`, `?all`, no terminating mechanism, > 10 lookup mechanisms, `ptr`.
* **DMARC** — missing, multiple records, `p=none`, invalid `p=`, `sp=none` weakening an enforced policy, `pct<100`, no `rua`. Tags are parsed properly (`sp=none` is not mistaken for `p=none`).
* **DKIM** (needs a selector) — missing record, revoked key (`p=` empty), RSA key size (< 1024 bit warning, < 2048 info), testing flag `t=y`.
* **CAA** — present or missing.
* **DNSSEC** — DNSKEY/DS presence, deprecated algorithms (RSAMD5, DSA, RSASHA1 …), SHA-1 DS digest.

## CLI usage (unchanged commands)

```bash
./bin/dns-sentinel lookup example.com --type MX --server 8.8.8.8
./bin/dns-sentinel analyze example.com --dkim-selector google     # also stored for the dashboard
./bin/dns-sentinel monitor add example.com --type A --interval 300
./bin/dns-sentinel monitor list
./bin/dns-sentinel monitor pause 1 | resume 1 | remove 1          # new
./bin/dns-sentinel monitor start                                  # headless scheduler (2 workers)
./bin/dns-sentinel pcap analyze capture.pcap --verbose
./bin/dns-sentinel serve --port 8080 [--host 127.0.0.1] [--no-monitor] [--monitor-workers 2]
./bin/dns-sentinel version
```

Global flags: `--log-level debug|info|warn|error`. Run `./bin/dns-sentinel help` for all options.

## Configuration

| Setting | How |
|---|---|
| Listen address / port | `serve --host 127.0.0.1 --port 8080` (default **loopback only**) |
| Monitoring scheduler | on by default in `serve`; `--no-monitor` disables; `--monitor-workers 1-8` (default 2) |
| Default resolver, timeout, retries, propagation resolvers, webhook | Settings page (stored in SQLite) |
| Database location | `./data/dns_sentinel.db` relative to the working directory (override the folder with `DNS_SENTINEL_DATA_DIR`) |
| Web assets / PCAP worker | `./web` and `./bin/dns-pcap-worker` (`.exe` on Windows); the program also finds them next to its own `bin` folder. Override with `DNS_SENTINEL_WEB_DIR`, `DNS_SENTINEL_PCAP_WORKER` |

The scripts start the program from the project directory; it also locates `web/` and `data/` when started from elsewhere.

## API

All endpoints live under `/api/v1/` and return JSON (`{"error": "..."}` on failure). Unknown routes return 404, wrong methods 405, invalid input 400, conflicts 409, oversize uploads 413.

| Method | Path | Purpose |
|---|---|---|
| GET | `/health` | status, version, schema version, scheduler and PCAP-worker availability |
| GET | `/stats` | dashboard statistics (legacy keys preserved) |
| GET | `/config`, `/scoring` | record types, intervals, presets, limits; scoring methodology |
| GET/PUT | `/settings` | defaults, propagation resolvers, webhook |
| POST | `/settings/webhook-test` | deliver a test notification |
| GET | `/analytics/{activity,risk-trend,record-distribution,findings-severity,monitoring,high-risk}` | chart/table data (`?days=`) |
| POST | `/lookup` | `{domain, types[], resolver?, save?}` |
| POST | `/propagation` | `{domain, type, resolvers[]}` concurrent resolver comparison |
| POST | `/security/analyze` | `{domain, dkim_selector?, resolver?}` → stored investigation with findings and score |
| GET/POST | `/investigations` | list (filters: `q, severity, source(kind), tag, from, to, sort, order, limit, offset`) / create |
| GET/PATCH/DELETE | `/investigations/{id}` | detail / `{tags, notes}` / delete |
| GET | `/investigations/{id}/export?format=json\|csv\|html[&inline=1]` | reports |
| GET | `/investigations/compare?a=&b=` | historical comparison |
| GET | `/findings`, `/findings/export?format=csv\|json` | stored findings |
| GET | `/history`, `/history/export` | query history (array + `X-Total-Count`); filters `q, domain, type, rcode, server, source, from, to` |
| GET | `/changes`, `/timeline?domain=` | detected changes; merged change/investigation timeline |
| GET/POST | `/monitors` | list / create `{domain, type, server, interval_seconds}` |
| GET/PATCH/DELETE | `/monitors/{id}` | `{is_active, interval_seconds}` |
| POST | `/monitors/{id}/check` | run now |
| GET | `/alerts[?open=1]` | alerts (array + `X-Total-Count`) |
| POST | `/alerts/ack`, `/alerts/{id}/ack` | acknowledge all / one |
| POST | `/pcap` | multipart upload (`file`); keeps the 0.5 summary keys and adds `analysis` |
| GET | `/pcap/analyses`, `/pcap/analyses/{id}`, `/pcap/analyses/{id}/events`, `/pcap/analyses/{id}/export` | PCAP results (filters `q, event, qtype, rcode, transport, offset, limit`) |
| DELETE | `/pcap/analyses/{id}` | delete a result |

Example:

```bash
curl -s localhost:8080/api/v1/security/analyze -H 'Content-Type: application/json' \
     -d '{"domain":"example.com","dkim_selector":"google"}' | jq '.score, .findings[0]'
```

## Database

SQLite in WAL mode. Schema changes are **versioned migrations** (`internal/database/migrations.go`, table `schema_migrations`). Version 1 is the 0.5 schema; version 2 adds `investigations`, `investigation_tags`, `security_findings`, `settings`, monitoring-state columns, `alerts.acknowledged`, `scan_history.source` and indexes. Existing rows are preserved (old history rows get `source = 'legacy'`). Before upgrading an existing database, a consistent copy is written to `data/dns_sentinel.db.pre-v2.bak`; each migration runs in a transaction and rolls back on failure.

## Security considerations

* The server binds to **127.0.0.1** by default and refuses requests whose `Host` header is not a loopback name (DNS-rebinding protection). Cross-origin state-changing requests are rejected and no CORS headers are sent.
* There is **no authentication**. Do not expose it to untrusted networks; if you bind to another address (`--host 0.0.0.0`), put a firewall or authenticating reverse proxy in front. A warning is logged.
* Strict CSP (`script-src 'self'; style-src 'self'`), `nosniff`, frame restrictions. All dynamic UI text is inserted with `textContent`; DNS data can never become markup. HTML reports escape everything and are served with a locked-down CSP.
* PCAP uploads: size-limited at 50 MB, validated by magic number (classic PCAP only), streamed to a randomly named private temp file (the client filename is never used as a path), analyzed with a 120 s timeout and removed afterwards. Server paths are never returned to the browser.
* CSV exports neutralize spreadsheet formula injection. Request bodies are size-limited; DNS-heavy requests are concurrency-limited.
* Webhook URLs must be `http(s)` without embedded credentials; delivery is asynchronous, time-limited and bounded.

## Troubleshooting

* **"PCAP worker is not installed"** — Linux: run `./scripts/build.sh`; Windows: run `scripts\windows\build.ps1`.
* **Dashboard loads but styles/JS/charts are missing** — start the server from the project directory (or set `DNS_SENTINEL_WEB_DIR`).
* **`Forbidden host`** — you opened the dashboard through a non-loopback host name; use `http://127.0.0.1:8080` or `http://localhost:8080`.
* **All security findings are UNKNOWN** — the resolver was unreachable; check connectivity or choose another resolver.
* **Cargo/Go too old** — the Linux installer fetches current toolchains automatically; on Windows run `install-windows.bat`.
* **`make test` offline** — tests that need public resolvers skip themselves when no outbound DNS is available.

## Testing

```bash
make test-all        # Linux: Go tests, Rust tests (Windows: go test ./... and cargo test)
```

Go tests use a local authoritative DNS server (`internal/testutil`) speaking the real DNS protocol, so they run offline. The PCAP integration tests need `bin/dns-pcap-worker` and skip without it. GitHub Actions runs the full suite on Ubuntu (Go 1.21 and current) and Windows for every push.

## Limitations

* Classic PCAP only (no pcapng); DNS over TLS/HTTPS inside captures is not decoded. A single analysis stores at most 200,000 events.
* The posture score covers only DNS-visible checks; SPF lookup counting does not recurse into `include:` targets; DNSSEC validation is not performed (presence checks only).
* Monitoring intervals are ≥ 30 s; the scheduler ticks every 10 s.
* PCAP results are kept for 24 h (last 10 analyses).
* No authentication or multi-user support (by design: local tool).
* Platforms: Linux and Windows 10/11 are supported. macOS is untested and has no prebuilt download.

## License

DNS Sentinel is open source under the **[MIT License](LICENSE)**: Copyright (c) 2026 Sanwal Bhatti.

* Third-party components (Go modules, Rust crates, SQLite, Chart.js) keep their own licenses: see [`THIRD_PARTY_LICENSES.md`](THIRD_PARTY_LICENSES.md).
* Please read the [responsible-use notes and disclaimer](docs/RESPONSIBLE-USE.md); the tool is meant for domains and networks you are authorised to assess.
* Report security problems privately as described in [`SECURITY.md`](SECURITY.md).
