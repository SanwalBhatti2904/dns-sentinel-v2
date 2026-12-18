# Security policy

## Supported versions

| Version | Supported |
|---|---|
| 2.x (current) | yes: security fixes are made on the latest 2.x release |
| earlier than 2.0 | no |

## Reporting a vulnerability

Please **do not** open a public issue with exploit details.

1. Use GitHub's private reporting: on <https://github.com/SanwalBhatti2904/dns-sentinel-v2> open **Security > Report a vulnerability** (the repository owner must have "Private vulnerability reporting" enabled under *Settings > Code security*).
2. If that is unavailable, open a normal issue titled "Security contact request" **without technical details** and the maintainer will arrange a private channel.

Please include the version (`dns-sentinel version`), your operating system, steps to reproduce and the impact you expect. You can expect an acknowledgement, a fix or mitigation for confirmed issues, and credit in the release notes if you wish.

## Scope and design assumptions

DNS Sentinel is a **local, single-user tool**:

* The dashboard and API have **no authentication** by design and listen on `127.0.0.1` by default. Exposing them to an untrusted network (`--host 0.0.0.0`) without a firewall or authenticating reverse proxy is outside the supported configuration.
* Reports about the defences that exist are welcome: Host/Origin checks, upload validation, CSP, output escaping, CSV-injection handling, resource limits, installer integrity checks.
* Findings that only apply when an attacker already controls the machine or the project folder are out of scope.

## Handling of scanned data

The database (`data/dns_sentinel.db`) and PCAP results contain the domains you investigate and the DNS traffic you upload. Protect them like any other sensitive file, and never commit them to a public repository (`.gitignore` excludes them).
