---
name: Brute Ratel C4 Detection Research
description: Public RE-derived BRc4 fingerprints, the 2022 leak aftermath, and why Shodan-side discovery is fundamentally hard in 2026
type: reference
---

## Brute Ratel C4 Overview

Commercial C2 framework by Chetan Nayak (`@NinjaParanoid`). v1.2.5 source
leaked Sep 2022. Marketing site is `bruteratel.com` (hosted at
`13.235.64.225`, AWS Mumbai) — that IS Nayak's product page, not a
deployment. Operators run customized listeners on rented VPS.

## Why Shodan-side Discovery Is Hard

Validated 2026-06-02 with `shodan count` queries against the public dataset:

| Query | Count | Notes |
|---|---|---|
| `ssl.jarm:"2ad2ad...faabb..."` (BRc4 JARM) | 14,091 | Clusters Go-TLS stacks (routers, IMAPS, EZproxy). Useless for BRc4 ID. |
| `http.html:"Brute Ratel"` | 2 | Both hits are `bruteratel.com` (vendor site). Doesn't catch deployments. |
| `ssl.cert.subject.cn:"localhost" ssl.cert.subject.o:"Microsoft" ssl.cert.subject.ou:"Security"` | 0 | Unit42's 2022 default cert template — operators have moved past it. |
| `ssl.cert.fingerprint:"d597d657..."` (specific Unit42 cert SHA256) | 0 | Specific cert no longer on public internet. |

**Implication**: We cannot enumerate BRc4 by cert template or HTML signature
in 2026. The realistic strategy is:
- **Feed-based ingestion** (C2-Tracker.com, etc.) — high false positive rate
- **Validation via verres-side probe** (`_fingerprint_bruteratel` in c2_probe.py)
- **JARM/JA4S/JA4X pivoting** from any confirmed deployment we manage to ID

## Known C2-Tracker Feed False Positives

Marked 2026-06-02:

- `175.41.255.54:443` (Tokyo, JP) — NEXON Korea Corp infrastructure on AWS ELB.
  Cert `*.adm.tpocdm.com` issued by Amazon RSA 2048 M04. Express/Node app
  with `WWW-Authenticate: Basic realm="Application"`. Brand-consistent,
  not BRc4.
- `213.199.35.149:443` (Lauterbourg, FR) — `www.prox-ima.it`, Let's Encrypt
  R13. nginx/1.18.0 Ubuntu, `/login` 302-redirects to `event.prox-ima.it`.
  Looks like an Italian event/web app, not BRc4.

Both marked with `feed_verdict: likely_false_positive` in host metadata.

## Unit42 BRc4 Default Cert Template (2022)

Documented at https://unit42.paloaltonetworks.com/brute-ratel-c4-tool/ — used
by some BRc4 operators in 2022. Still encoded in `_fingerprint_bruteratel`
as a definitive local match even though Shodan no longer surfaces hits.

- Subject: `O=Microsoft, OU=Security, CN=localhost, C=US, ST=California`
- Serial: `476862511373535319627199034793753459614889484917`
- SHA256: `d597d6572c5616573170275d0b5d5e3ab0c06d4a9104bbdbe952c4bcb52118c9`
- Linked to 41 BRc4 IPs in Unit42's 2022 dataset across AWS, DigitalOcean, Linode

## Implant Configuration Details (Splunk RE)

- Config is **base64-encoded then RC4-encrypted** with passphrase
  `bYXJm/3#M?:XyMBF` (per Splunk "Deliver a Strike by Reversing a Badger")
- Encrypted blob contains C2 protocol (HTTPS), user-agent, cookie values,
  server addresses
- Communication: HTTPS POST to listener on TCP 443

## Operator Tradecraft

- Hosting: AWS (most common), DigitalOcean, Linode, Hetzner
- Listener uptime windows are short (observed weeks not months in Unit42 data)
- Splunk's RE explicitly notes "BRC4 servers are limited on the internet
  compared to other offensive security tools" and that operators customize
  heavily — signature-based discovery has low yield

## Detection Architecture in verres

- `bruteratel` module Shodan query reduced to `http.html:"Brute Ratel"` only;
  bare-JARM query removed for being too broad (purged 2026-06-02)
- `_fingerprint_bruteratel()` in c2_probe.py runs on bruteratel-module hosts
  and combines Unit42 default cert template + Go-style listener defaults +
  brand-impersonation cert pattern. Auto-marks brand-consistent Amazon-issued
  certs as `feed_verdict: suspected_false_positive`
- Confirmed BRc4 instances should have their (JARM, JA3S, JA4S, JA4X) tuple
  captured as a pivot seed for future enumeration

## Sources (verified via web search)

- Palo Alto Unit42, "Brute Ratel C4 Red Teaming Tool Being Abused by
  Malicious Actors" (Jul 2022) — https://unit42.paloaltonetworks.com/brute-ratel-c4-tool/
- Splunk, "Deliver a Strike by Reversing a Badger: Brute Ratel Detection
  and Analysis" — https://www.splunk.com/en_us/blog/security/deliver-a-strike-by-reversing-a-badger-brute-ratel-detection-and-analysis.html
- SANS, "Cracked Brute Ratel C4 framework proliferates across the
  cybercriminal underground" — https://www.sans.org/blog/cracked-brute-ratel-c4-framework-proliferates-across-the-cybercriminal-underground
- Vectra, "How attackers use Brute Ratel (BRC4)" — https://www.vectra.ai/blog/how-attackers-use-brute-ratel-brc4
- CyberGeeks, "A Deep Dive into Brute Ratel C4 payloads" Part 1 — https://cybergeeks.tech/a-deep-dive-into-brute-ratel-c4-payloads/ and Part 2 — https://cybergeeks.tech/a-deep-dive-into-brute-ratel-c4-payloads-part-2/
- ANY.RUN, "Brute Ratel C4 Badger Used to Load Latrodectus" — https://any.run/cybersecurity-blog/brute-ratel-c4-analysis/
- Malpedia, "Brute Ratel C4" — https://malpedia.caad.fkie.fraunhofer.de/details/win.brute_ratel_c4
- C2-Tracker community feed (drb-ra/C2IntelFeeds and forks)
- BRc4 v1.2.5 source leak (Sep 2022) — proprietary, not in scope

**Mandiant DID NOT publish a "Defending Against Brute Ratel" article**.
A `"Brute Ratel" site:mandiant.com OR site:cloud.google.com` search returns
zero relevant results. Earlier note in this file claiming such an article
existed at `mandiant.com/resources/blog/defending-brute-ratel-c4-framework`
was incorrect — the URL was fabricated, not verified.
