---
name: Evilginx Detection Research
description: Technical fingerprints for detecting evilginx/AitM phishing infrastructure, plus Star Blizzard/Callisto APT tradecraft patterns
type: reference
---

## Evilginx Detection Fingerprints

### HTTP Indicators
- **X-Evilginx header**: Default response header (removed by sophisticated operators)
- **Cookie pattern**: Names in `XXXX-XXXX` format (hex pairs), values are 64-char hex
- **JS injection path**: `/s/[64_hex_chars].js` with content-length=0
- **Lure URLs**: 8-character random alphanumeric paths (e.g., `/kgwAVHGL`)
- **HEAD / returns 405**: Go's net/http default for routes accepting only GET/POST

### TLS/Cert Indicators
- Let's Encrypt certs on domains mimicking Microsoft/Google/Okta auth
- Same-day domain registration to cert issuance
- Self-signed certs with brand names in CN/Org fields

### DNS Indicators
- Subdomain prepending: `login.`, `adfs.`, `accounts.` on attacker domains
- Microsoft phishlets use `login.` subdomain
- ADFS phishlets use `adfs.` subdomain

### Network Behavior
- Proxied auth requests: Credentials POSTed to AitM, not directly to Microsoft
- Auth source IP = AitM server IP (unless operator configured egress proxy)
- HTTP Referrer leakage: Microsoft resources loaded with phishing domain as referrer

## Star Blizzard / Callisto / COLDRIVER Tradecraft

**Also known as**: SEABORGIUM, TA446, TAG-53, BlueCharlie

### Infrastructure Patterns
- **Architecture**: Paired VPS — one redirector + one evilginx server
- **Registrars**: Namecheap, Porkbun (privacy protection enabled)
- **Hosting**: DigitalOcean, Hostinger, Hetzner, OVH
- **Certs**: Let's Encrypt (R3, R10-R13, E5-E8 issuers)
- **Redirect chain**: Email → HubSpot/MailerLite → hCaptcha/JS filter → Evilginx

### Domain Naming Conventions
- `{brand}-{action}.{tld}` pattern
- Examples: outlook-verify.com, azure-protect.de, account-login.org
- Short-lived domains (rotate every few weeks)

### Evolution (2023-2025)
- Pre-2023: hCaptcha as sole bot filter before evilginx
- 2023+: JavaScript "Collect and Send User Data" script before redirect
- 2024: DOJ seized 41 domains; shifted to new registrars
- 2025: Targeted WhatsApp accounts with new phishing approach

### Primary Targets
- Government officials, diplomatic corps
- Defense/military organizations
- Think tanks and NGOs
- Academic institutions
- Journalists covering Russia/Ukraine

Sources:
- CISA AA23-341A
- Microsoft MSTIC Star Blizzard reporting
- Deepwatch "Catching the Phish" (evilginx detection)
- GitHub An0nUD4Y/Evilginx-Phishing-Infra-Setup (IOC removal guide)
