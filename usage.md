# DNS Sentinel v2 — Usage Guide

A practical, step-by-step guide to using DNS Sentinel after installation. For
build/install instructions see the [README](README.md); for what changed
between versions see [docs/CHANGES-v2.md](docs/CHANGES-v2.md).

> **Authorized use only.** DNS Sentinel is a defensive tool. Only analyze
> domains, networks and capture files that you own or are explicitly permitted
> to assess.

---

## 1. Starting the application

```bash
cd dns-sentinel-v2
./scripts/run.sh          # starts the dashboard on http://127.0.0.1:8080
```

Or run the binary directly (always from the project directory, so `web/` and
`bin/` are found):

```bash
./bin/dns-sentinel serve --port 8080 [--host 127.0.0.1] [--no-monitor] [--monitor-workers 2]
```

Open **http://127.0.0.1:8080** and check the status bar at the bottom of the
sidebar before doing anything else:

| Indicator | Should show | Meaning |
|---|---|---|
| Engine | `online v2.0.1` | API and database are up |
| Scheduler | `running · N workers` | DNS monitoring is active |
| PCAP worker | `available` | the Rust worker was found; PCAP upload will work |

If PCAP worker shows *unavailable*, run `make build-rust` (see Troubleshooting).

---

## 2. Overview (dashboard home)

The landing page is a live summary built from your local database: monitored
domains, investigations, average risk, monthly lookups, active alerts, plus
five charts (risk trend, findings by severity, investigation activity, record
distribution, monitoring activity). Everything starts empty — numbers fill in
as you investigate and monitor domains. Click any stat card or chart legend to
jump to the relevant page.

---

## 3. Domain Intelligence — look up records

1. Press **Investigate** in the top bar or open **Domain Intelligence**.
2. Enter a domain (e.g. `example.com`), tick the record types you want —
   A, AAAA, MX, NS, TXT, CAA, SOA, SRV, CNAME, DNSSEC types (DNSKEY, DS,
   RRSIG, NSEC, NSEC3) and **PTR** (this one accepts an IP address, e.g.
   `8.8.8.8` → `dns.google.`).
3. Pick a resolver: the configured default, a preset (`1.1.1.1`, `8.8.8.8`,
   `9.9.9.9`) or a custom one.
4. Press **Run lookup**. Each answer shows the rcode, latency and TTL.
5. Tick **Save this lookup as an investigation** to keep the result for later
   comparison, tagging and reports.

**Propagation check** (right panel): enter the domain + one record type and
2–8 resolvers. All of them are queried concurrently and identical answers are
grouped, so you can see whether the world agrees — useful right after you
change a DNS record. Note: large providers like `google.com` intentionally
return different answers per region; multiple groups there is normal.

**Full investigation (records + security)** runs the lookup *and* the security
analysis and stores the combined result.

---

## 4. Security Findings — email/DNS posture check

Open **Security Findings**, enter a domain and press **Analyze**. DNS Sentinel
checks:

| Check | What it looks for |
|---|---|
| **SPF** | missing/multiple records, `+all` / bare `all`, `?all`, > 10 lookups, `ptr` mechanism |
| **DMARC** | missing/multiple records, `p=none`, invalid policy, `sp=none` weakening enforcement, `pct<100`, no `rua` |
| **DKIM** | missing record, revoked key, short RSA key, testing flag `t=y` (you must supply a selector, e.g. `google` for Google Workspace) |
| **CAA** | presence / absence of a certificate-authority policy |
| **DNSSEC** | DNSKEY/DS presence, deprecated algorithms (RSAMD5, RSASHA1 …), SHA-1 DS digests |

Each finding shows a **severity** (CRITICAL red, WARNING orange, INFO blue),
the **evidence** (the actual record that triggered it) and a suggested
**remediation**. Findings marked **UNKNOWN** (grey) mean the check could not
be completed — usually an unreachable resolver. UNKNOWN is never counted as a
problem and never reported as "missing".

If a domain does not exist at all (NXDOMAIN), the analysis stops with a single
UNKNOWN finding instead of pretending SPF/DMARC are broken.

The **posture score** (0–100, grade A–F, risk 0–10) is computed as
`100 − 20×CRITICAL − 7×WARNING`. It is a heuristic of DNS hygiene, not a
vulnerability assessment; a low *coverage* percentage means few categories
could be checked, and the score is partial.

---

## 5. Investigations — history, tags, comparison

Every stored run (quick lookups saved as investigations and full analyses)
lives under **Investigations**:

- **Search & filter** by domain text, severity, source, tag or date range; sort
  by any column.
- **Tags and notes** — edit an investigation to label it, e.g. `client-x`,
  `pre-migration`, and write findings in the notes field.
- **Compare** — pick two runs of the same domain and get a side-by-side diff:
  record changes, findings that appeared/were resolved, and the score delta.
  This is the quickest way to see the effect of a DNS/email change.
- **Delete** investigations you no longer need.

---

## 6. DNS Monitoring — watch a domain for changes

1. Open **DNS Monitoring → Add profile**. Choose domain, record type
   (e.g. `example.com` / `A`), interval (minimum 30 s, default 300 s) and
   resolver. Duplicate domain+type+resolver combinations are rejected.
2. Press **Check now** to take an immediate reading instead of waiting for the
   interval. The profile shows last-check status, latency and timestamp.
3. The **first** check only creates a baseline — no alert is correct behavior.
   From the next check on, any *content* difference creates a **DNS change**
   entry and an **alert**. TTL-only differences are ignored on purpose (caching
   resolvers would otherwise fire alerts constantly).
4. **Pause / Resume / Remove** profiles with the buttons in the row; paused
   profiles are skipped by the scheduler.
5. **Alerts**: acknowledge individually or all at once; toggle *Open only* to
   see just unacknowledged ones.
6. **Webhook notifications** (Settings page): paste an `http(s)` URL, choose the
   minimum severity, and every new alert is POSTed as JSON. To verify the
   plumbing, get a throwaway endpoint at [webhook.site](https://webhook.site),
   paste its URL and press **Send test** — you should see the request arrive
   within seconds.

Tip: to test change detection quickly and deterministically, point a monitor at
a resolver you control (e.g. a local `dnsmasq` on `127.0.0.1`) and change the
zone between two **Check now** presses.

---

## 7. PCAP Analyzer — DNS inside packet captures

1. Open **PCAP Analyzer** and drop a **classic `.pcap`** file (≤ 50 MB; not
   pcapng). A progress bar shows the upload; analysis runs in the background
   with a 120 s timeout.
2. The Rust worker extracts every DNS query/response: domain, query type,
   rcode, transport (UDP/TCP), client and server IPs, and the answer records.
3. Browse results with search + filters (event type, qtype, rcode, transport)
   and paging; export the current analysis as **CSV** or **JSON**.
4. Results are retained for 24 h (the last 10 analyses) and can be deleted.
   The uploaded file itself is removed right after analysis.

---

## 8. Reports — shareable output

Under **Reports**, pick any stored investigation:

- **Preview** renders the full report in the dashboard first.
- **Download HTML** — a standalone file that opens in any browser offline
  (Chart.js is bundled; nothing loads from a CDN).
- **Download JSON** — machine-readable, e.g. for CI scripts:
  `python3 -m json.tool report.json`.
- **Download CSV** — opens in Excel/LibreOffice, one row per section.

---

## 9. Settings

| Setting | Notes |
|---|---|
| **Theme** | Light / Dark / Follow system; stored in `localStorage`, applied before first paint |
| **DNS defaults** | Default resolver, timeout (≥ 200 ms), retries (≤ 5); used by every page unless overridden |
| **Propagation resolvers** | The resolver list the Propagation check uses by default |
| **Webhook** | URL + minimum severity + **Send test** button |
| **System** | Version, schema version, scheduler and PCAP-worker status — mirrors `/api/v1/health` |

Settings are stored in SQLite and take effect immediately for new requests.

---

## 10. Command-line usage

The CLI from version 0.5 is unchanged and works without the dashboard:

```bash
./bin/dns-sentinel lookup example.com --type MX --server 8.8.8.8
./bin/dns-sentinel analyze example.com --dkim-selector google   # stored for the dashboard
./bin/dns-sentinel monitor add example.com --type A --interval 300
./bin/dns-sentinel monitor list
./bin/dns-sentinel monitor pause 1 | resume 1 | remove 1
./bin/dns-sentinel monitor start                                # headless scheduler
./bin/dns-sentinel pcap analyze capture.pcap --verbose
./bin/dns-sentinel serve --port 8080
./bin/dns-sentinel version
```

Global flag: `--log-level debug|info|warn|error`. `./bin/dns-sentinel help`
lists every subcommand.

---

## 11. API quick reference

All endpoints live under `/api/v1/` and return JSON. A few useful calls:

```bash
# health check (mirrors the sidebar indicators)
curl -s localhost:8080/api/v1/health | jq

# quick lookup, saved as an investigation
curl -s localhost:8080/api/v1/lookup -H 'Content-Type: application/json' \
     -d '{"domain":"example.com","types":["A","MX"],"save":true}' | jq

# full security analysis
curl -s localhost:8080/api/v1/security/analyze -H 'Content-Type: application/json' \
     -d '{"domain":"example.com","dkim_selector":"google"}' | jq '.score, .findings[0]'

# export a report
curl -s "localhost:8080/api/v1/investigations/1/export?format=csv" -o report.csv
```

Unknown routes return 404, wrong methods 405, invalid input 400, conflicts 409,
oversize uploads 413. The full endpoint table is in the
[README](README.md#api).

---

## 12. Tips, gotchas and troubleshooting

- **Run it from the project directory.** The web assets and PCAP worker are
  located relative to the working directory (`./web`, `./bin`); override with
  `DNS_SENTINEL_WEB_DIR` and `DNS_SENTINEL_PCAP_WORKER` if needed.
- **Loopback only by default.** The dashboard is meant for local use and has no
  authentication. `--host 0.0.0.0` requires a firewall or authenticating
  reverse proxy in front — a warning is logged if you do it anyway.
- **`Forbidden host`** in the browser means you used a non-loopback hostname;
  use `http://127.0.0.1:8080` or `http://localhost:8080`.
- **Everything UNKNOWN** means the resolver was unreachable — check
  connectivity or switch resolver in Settings.
- **Monitor fired no alert on the first check** — that's the baseline; changes
  are detected from the second check onward.
- **Dashboard loads but styles/charts are broken** — the server can't find
  `web/` (wrong working directory or `DNS_SENTINEL_WEB_DIR`).
- **"PCAP worker is not installed"** — run `make build-rust`.
- **Cargo error about lock file version 4** — your Cargo is older than 1.78;
  delete `rust/dns-pcap-worker/Cargo.lock` and rebuild.
- **Run the tests anytime** with `make test` (builds the worker, then the full
  Go suite) or `make test-all` (adds the Rust tests).

---

## 13. Data and privacy

Everything stays on your machine: one SQLite file at `data/dns_sentinel.db`
(WAL mode), PCAP results under `data/pcap_results/`, and a pre-v2 backup at
`data/dns_sentinel.db.pre-v2.bak` if you upgraded an old database. DNS queries
go to the resolvers you configure — nothing is sent anywhere else. Delete the
`data/` directory (or individual investigations/analyses from the UI) to start
clean.
