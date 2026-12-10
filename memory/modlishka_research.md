---
name: Modlishka Detection Research
description: Technical fingerprints for detecting Modlishka AitM phishing infrastructure, drk1wi/Modlishka tradecraft, and Wood 2026 request-side artifacts usable in a defensive deployment
type: reference
---

## Modlishka Overview

Modlishka is a Go-based reverse-proxy AitM phishing framework authored by Piotr
Duszynski (`drk1wi`). Unlike Evilginx, Modlishka does not inject distinctive
headers or JS payloads — it relies on transparent URL/cookie rewriting and
the Go `net/http` stack. Marketed for "Universal 2FA" bypass.

## Response-Side Indicators (active probing)

### HTTP behavior shared with Evilginx
- **HEAD `/` → 405**: Go `net/http` default for routes that only accept GET/POST
- **No `Server` header** by default
- **Default 404 body**: empty or `404 page not found\n` (Go default)

### Modlishka-specific response artifacts
- **URL rewriting in response body**: all anchor `href`, form `action`, and
  asset URLs in proxied HTML rewritten to the lure domain
- **Set-Cookie `Domain=` rewriting**: cookies harvested from the target are
  re-emitted with `Domain=<lure>` so they bind to the phishing host
- **Lure tracking via `?id=` parameter**: probing `/?id=anything` often elicits
  a tracking cookie ("track", "sess", "visit", "id", "lure")
- **No `X-Evilginx` header, no `/s/[64hex].js` injection, no `XXXX-XXXX=hex`
  cookie pattern** — these distinguish Modlishka from Evilginx

### TLS / Cert indicators
- Let's Encrypt certs on domains mimicking Microsoft / Google / Okta auth
- Same-day domain registration → cert issuance
- TLS stack: Go `crypto/tls` (shared with Evilginx, Traefik) — JARM/JA4S cluster
  together; **JA4X is the strongest cert-pattern signal** for tracking operator
  infrastructure across IP rotations

### Common phishlet targets
Microsoft 365, Google Workspace, Okta, ProtonMail, AWS Console, GitHub,
LinkedIn — same target set as Evilginx since the feeds and tradecraft overlap.

## Request-Side Indicators (Wood 2026, defensive deployment only)

Wood (BYU MS thesis, 2026, "Hypertext Transfer Protocol Fingerprinting:
Techniques for Attacker-in-the-Middle Proxy Detection, Evasion, and
Counter-Evasion") catalogs HTTP REQUEST-HEADER artifacts observable at the
*destination* web server when traffic passes through Modlishka v1.1.0.
These are **not** observable from active probing — they require either a
defensive deployment at a real auth target, or a verres honeypot vantage.

### Modlishka request-header signatures
| Feature | Browsers affected | Note |
|---|---|---|
| Adds `X-Forwarded-For` header | Chrome, Safari | Shared with HAProxy/Traefik/TinyProxy — not unique alone |
| Removes `Pragma: no-cache` header | Chrome | **Unique to Modlishka** in Wood's 7-proxy dataset |
| Changes `DNT` header to `Dnt` (casing) | Chrome | Shared with TinyProxy |
| Removes `Connection: keep-alive` header | Chrome, Firefox | Shared with Evilginx |
| Changes all `sec-ch-*` headers to `Sec-Ch-*` (casing) | Chrome | Shared with Evilginx, Traefik |
| Reorders all headers: `Host` first, `User-Agent` second, rest alphabetized | Chrome, Safari, Firefox | Shared with Evilginx, Traefik (Chrome) |

### Distinguishing axes vs. Evilginx
- **Evilginx pins** `Accept-Encoding: gzip` (browsers normally send
  `gzip, deflate, br, zstd`) and `Cache-Control: no-cache`. Modlishka does not.
- **Modlishka adds** `X-Forwarded-For` and strips `Pragma: no-cache`. Evilginx
  does not.
- Both reorder headers identically (Host, User-Agent, alphabetized rest).

### Detection performance (Wood 2026, Table 5.3)
Individual proxy classification on the 2025 Pearl CTF dataset (3,534 requests
from 707 IPs across 55 countries):
- Modlishka: 100% precision, 98.6% recall, F1 0.993, 98.6% accuracy
- Evilginx: 97.5% precision, 100% recall, F1 0.987, 97.5% accuracy
- 5 Modlishka false negatives were picked up by the Evilginx identifier
  (cross-attribution), all originating from Firefox-based requests

## drk1wi Modlishka Operator Tradecraft

- Lure URLs typically include `?id=<token>` for visitor tracking
- Config-driven `phishingHostnames` array specifies the target brand domains
- Termination plugin can redirect to legitimate URL after credential capture
- Universal 2FA capability is the marquee feature — works against any auth
  flow that doesn't pin to a hardware token

## Sources
- Wood, J.G. (2026). *Hypertext Transfer Protocol Fingerprinting: Techniques
  for Attacker-in-the-Middle Proxy Detection, Evasion, and Counter-Evasion.*
  MS thesis, Brigham Young University. Ch. 5, Table 5.1 (HTTP Features
  Introduced by Proxies Across User-Agents), Table 5.3 (Statistics of
  Individual Proxy Detection).
- GitHub: drk1wi/Modlishka (canonical source)
- See also [[evilginx_research]] for shared AitM tradecraft (Star Blizzard,
  Callisto / COLDRIVER), Go `net/http` defaults, and Let's Encrypt typosquat
  patterns common to both kits.
