# DNS Sentinel v2 — change notes

## Fixes applied after the v2 test review (v2.0.1)

| Area | Problem | Fix |
|---|---|---|
| Tests | `tests/security_test.go: TestAnalyzeSecurityMissingRecords` queried a nonexistent (NXDOMAIN) domain but expected CRITICAL "missing SPF/DMARC" findings, contradicting the v2 NXDOMAIN policy ("NXDOMAIN stops the analysis"); the test failed on every run | Rewritten against the local DNS fixture: a registered domain without SPF/DMARC now yields the two CRITICAL findings deterministically (no internet needed), plus a new `TestAnalyzeSecurityNXDOMAINStopsAnalysis` that pins the v2 NXDOMAIN behavior |
| Rust | `dns-pcap-worker` emitted a `dead_code` warning (unused `Endian::u16` helper) | Helper removed; the build is now warning-free |
| Makefile | `make test` did not build the Rust worker first, so the health-endpoint e2e test failed with `pcap_worker:false` on a clean checkout | `test` now depends on `build-rust` |

## Bugs found in the 0.5 code and fixed

| Area | Problem | Fix |
|---|---|---|
| Security | A failed DNS query (network error, SERVFAIL) was reported as "No SPF/DMARC/CAA record" (CRITICAL/WARNING) | Reported as **UNKNOWN** with the error as evidence; NXDOMAIN stops the analysis |
| Security | `strings.Contains(rec, "p=none")` also matched `sp=none` | DMARC/DKIM tags are parsed |
| Monitoring | TTL countdown from caching resolvers looked like a record change on every check | Records compared without TTL |
| Monitoring | SERVFAIL/REFUSED (empty answer) produced a "REMOVED" alert | Such answers are never diffed |
| Monitoring | Records appearing after an empty previous scan were ignored | Detected as ADDED |
| Monitoring | `Stop()` closed the job channel while the scheduler could still send (panic) | Scheduler is awaited before closing |
| Monitoring/API | `is_active` (BOOLEAN) was scanned into an `int`: monitor list was always empty / "PAUSED" | Scanned as bool |
| Resolver | Truncated (TC) UDP answers were used as-is | Retried over TCP |
| Resolver | IPv6 resolver literals were not given a port | `NormalizeServer` |
| API | Wildcard CORS plus unauthenticated mutating endpoints, bound to all interfaces | Loopback default, Host/Origin guards, CORS removed |
| API | Upload used the client filename for a path and exposed temp paths | Random temp name, magic-number validation, sanitized display name |
| PCAP | Worker was not reaped on error paths; unbounded events in memory | Context timeout, `Wait()`, streamed to a JSONL file |
| Rust | A file that ended inside a record header was silently accepted | Reported as a parse error |
| Packaging | `install.sh` at the archive root `cd`-ed to the wrong directory; the shareable zip contained a backup zip and SQLite WAL files | Moved to `scripts/`; excluded from the archive |
| Frontend | Chart.js loaded from a CDN (dashboard broke offline) | Vendored |

## Not implemented / out of scope

* pcapng, DoH/DoT decoding, authentication, scheduled reports, IDN input (use punycode).
