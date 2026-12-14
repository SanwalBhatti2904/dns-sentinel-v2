# DNS Sentinel v2

[![CI](https://github.com/SanwalBhatti2904/dns-sentinel-v2/actions/workflows/ci.yml/badge.svg)](https://github.com/SanwalBhatti2904/dns-sentinel-v2/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/SanwalBhatti2904/dns-sentinel-v2)](https://github.com/SanwalBhatti2904/dns-sentinel-v2/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**A lightweight DNS intelligence and defensive-security platform with a full web dashboard.**

DNS Sentinel resolves and inspects DNS records, checks a domain's email and DNS security configuration, monitors domains for changes, analyzes offline packet captures, and presents all of it in a dashboard — no terminal required. The original command-line interface is unchanged and still available.

> **Authorized use only.** DNS Sentinel is a defensive tool. Only analyze domains, networks and capture files that you own or are explicitly permitted to assess.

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

**Build:** Go ≥ 1.21, Rust/Cargo (≥ 1.78 for the committed `Cargo.lock`; older Cargo works if you delete `rust/dns-pcap-worker/Cargo.lock`), GCC (the SQLite driver uses CGO), Make.
**Run:** Linux. Tested target: Intel Core i3-2100 / 4 GB RAM / Kali Linux. Typical resident memory is a few tens of MB; the PCAP analyzer streams data instead of loading files into memory.

Go dependencies (unchanged from 0.5): `github.com/mattn/go-sqlite3`, `github.com/miekg/dns`. Rust: `serde`, `serde_json`. No new dependencies were added in v2.

## Quick start

> **No build?** Grab the ready-made archive from the
[latest release](https://github.com/SanwalBhatti2904/dns-sentinel-v2/releases/latest) and run `./scripts/install-kali.sh`.

**New to the dashboard?** Follow the walkthrough in [usage.md](usage.md) — every page, the CLI and the API with concrete examples.

### From source (Kali Linux)

```bash
git clone https://github.com/SanwalBhatti2904/dns-sentinel-v2
cd dns-sentinel-v2
./scripts/install-kali.sh        # installs golang, gcc, cargo, sqlite3 via apt, then builds
./scripts/run.sh                 # starts the dashboard
# open http://127.0.0.1:8080
```

### Manual build (any Linux distribution)

```bash
git clone https://github.com/SanwalBhatti2904/dns-sentinel-v2
cd dns-sentinel-v2
sudo apt-get install -y golang-go gcc cargo sqlite3   # or your distro's equivalents
make build          # builds the Rust worker and the Go binary into bin/
./bin/dns-sentinel serve --port 8080
# open http://127.0.0.1:8080
```

Optional system-wide install: `sudo ./scripts/install.sh` (copies to `/opt/dns-sentinel`, adds a launcher). Release archive: `./build-release.sh`.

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
| Database location | `./data/dns_sentinel.db` relative to the working directory |
| Web assets / PCAP worker | `./web` and `./bin/dns-pcap-worker`; override with `DNS_SENTINEL_WEB_DIR`, `DNS_SENTINEL_PCAP_WORKER` |

Run the program from the project directory (`./scripts/run.sh` does this for you).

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

* **"PCAP worker is not installed"** — run `make build-rust`.
* **Dashboard loads but styles/JS are missing** — start the server from the project directory (or set `DNS_SENTINEL_WEB_DIR`).
* **`Forbidden host`** — you opened the dashboard through a non-loopback host name; use `http://127.0.0.1:8080` or `http://localhost:8080`.
* **All security findings are UNKNOWN** — the resolver was unreachable; check connectivity or choose another resolver.
* **Cargo says "lock file version 4 requires -Znext-lockfile-bump"** — your Cargo is older than 1.78: delete `rust/dns-pcap-worker/Cargo.lock` and rebuild.
* **`make test` offline** — tests that need public resolvers skip themselves when no outbound DNS is available.

## Testing

```bash
make test            # builds the Rust worker first, then runs the full Go suite
make test-all        # the above plus the Rust worker's own tests
go test -race ./...  # race detector (worker binary must exist)
```

Go tests use a local authoritative DNS server (`internal/testutil`) speaking the real DNS protocol, so they run offline. `make test` builds `bin/dns-pcap-worker` first because the PCAP integration tests and the health-endpoint test need it. The same suite runs in CI on every push (see the badge at the top). All tests pass as of v2.0.1.

## Limitations

* Classic PCAP only (no pcapng); DNS over TLS/HTTPS inside captures is not decoded. A single analysis stores at most 200,000 events.
* The posture score covers only DNS-visible checks; SPF lookup counting does not recurse into `include:` targets; DNSSEC validation is not performed (presence checks only).
* Monitoring intervals are ≥ 30 s; the scheduler ticks every 10 s.
* PCAP results are kept for 24 h (last 10 analyses).
* No authentication or multi-user support (by design: local tool).

## Documentation

- [usage.md](usage.md) — how to use DNS Sentinel: every dashboard page, monitoring and webhooks, PCAP analysis, CLI commands, API examples, tips and troubleshooting
- [docs/CHANGES-v2.md](docs/CHANGES-v2.md) — everything that changed since version 0.5, bug by bug

## Changelog

- **v2.0.1** — fixed the stale `TestAnalyzeSecurityMissingRecords` (it now matches the documented v2 NXDOMAIN policy), committed the previously missing vendored Chart.js, repaired `.gitignore`, made `make test` build the PCAP worker first, removed a Rust dead-code warning. See [docs/CHANGES-v2.md](docs/CHANGES-v2.md) for the full list, including every bug fixed since 0.5.
- **v2.0.0** — the dashboard, investigations, monitoring, PCAP analyzer and scoring rewrite described in [docs/CHANGES-v2.md](docs/CHANGES-v2.md).

## License

DNS Sentinel is released under the [MIT License](LICENSE).

You are free to use, modify, distribute, and build upon this software, subject to the terms of the license.

See the [LICENSE](LICENSE) file for the complete license text.

**Copyright © 2026 Sanwal Bhatti.**
