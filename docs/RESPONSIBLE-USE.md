# Responsible use and disclaimer

This page is guidance. It is **not** an additional license condition: DNS Sentinel is licensed under the plain MIT License (see [`LICENSE`](../LICENSE)), which places no restrictions on use.

## Intended use

DNS Sentinel is a defensive tool for inspecting and monitoring **DNS configuration** and for analysing packet captures. Use it on:

* domains you own or administer, or are explicitly authorised in writing to assess;
* networks and capture files you are permitted to analyse. Captures can contain personal data (client addresses, names that people looked up); handle them according to the law and your organisation's policy.

What it does on the network: ordinary DNS queries to the resolvers you choose (and, if you enable it, HTTP POSTs to your webhook). It does not scan ports, exploit anything or attempt to bypass access controls.

## Limits of the results

* Findings and the posture score describe **DNS-visible** email and DNS hygiene only. They are heuristics, not a vulnerability assessment, penetration test, audit or compliance certificate.
* A record being present does not prove a domain is secure; a missing record (or an UNKNOWN result when a lookup failed) does not prove it is insecure. Verify important findings with your DNS provider and mail provider.
* Results depend on the resolver used and on caching; a change that is not visible yet may still be propagating.

## No warranty, no legal advice

The software is provided "as is" (see the MIT License). The authors are not liable for decisions taken on the basis of its output or for how it is used. Laws on scanning and traffic capture differ between countries; this document is not legal advice.
