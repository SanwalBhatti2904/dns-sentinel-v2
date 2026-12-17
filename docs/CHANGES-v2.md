# DNS Sentinel v2 — change notes

## Bugs found in the 0.5 code and fixed

| Area | Problem | Fix |
|---|---|---|
| Security | A failed DNS query (network error, SERVFAIL) was reported as "No SPF/DMARC/CAA record" (CRITICAL/WARNING) | Reported as **UNKNOWN** with the error as evidence; NXDOMAIN stops the analysis |
| Security | `strings.Contains(rec, "p=none")` also matched `sp=none` | DMARC/DKIM tags are parsed |
| Monitoring | TTL countdown from caching resolvers looked like a record change on every check | Records compared without TTL |
| Monitoring | SERVFAIL/REFUSED (empty answer) produced a "REMOVED" alert | Such answers are never diffed |
| Monitoring | Records appearing after an empty previous scan were ignored | Detected as ADDED |
| Monitoring / propagation / compare | RRSIG/NSEC/NSEC3 records that accompany an answer on DNSSEC-signed zones change on every query (some providers sign on the fly), causing a "MODIFIED" alert on every check and false resolver disagreement | Such records are ignored unless that type was itself queried (reported by an independent tester) |
| Installer | Used a hard-coded `~/.cargo/bin` and could print "Installed" with an empty version | Honours `CARGO_HOME`, fails with a clear message when the tool is not found (reported by an independent tester) |
| Windows installer | A broken MinGW install (antivirus removed `collect2.exe`) was only discovered at the end of the Rust build as a cryptic linker error | The compiler is test-linked right after installation; missing files are shown, Defender exclusions are offered (opt-in), the compiler files are reinstalled; Rust builds in a local folder; the database moves out of OneDrive-synced folders (reported by a Windows tester) |
| Tests | `tests/security_test.go` still expected CRITICAL SPF/DMARC for an NXDOMAIN domain, so `go test ./...` failed with live internet | Updated to the intended behaviour (UNKNOWN DOMAIN finding, no score) (reported by an independent tester) |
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
