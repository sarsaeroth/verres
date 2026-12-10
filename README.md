# Verres

Threat-intelligence collector and web UI: finds open directories, C2 frameworks,
phishing kits, OAST and webhook infrastructure via Shodan/Censys and Certificate
Transparency, probes them over Tor, extracts beacon configs, enriches indicators
and serves the results as a browsable site.

Everything deployment-specific comes from environment variables, so you can run
your own instance with your own scraper accounts. No data ships with the repo:
the database, downloaded files and GeoIP database are created or supplied locally.

## Run your own

```sh
git clone https://github.com/sarsaeroth/verres.git && cd verres
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt

cp .env.example .env        # add your API keys; see comments in the file
set -a; . ./.env; set +a

python run.py initdb
python run.py daemon        # web UI + weekly scans; or `serve` for the UI only
```

Optional pieces:

- **Tor** (for `probe`): a local tor service with `SocksPort 9050` and
  `ControlPort 9051`; set `TOR_CONTROL_PASSWORD` to match `HashedControlPassword`.
- **GeoIP**: download GeoLite2-City.mmdb with a free MaxMind account and point
  `GEOIP_DB_PATH` at it.
- **Public hosting**: keep `FLASK_HOST=127.0.0.1` and put a reverse proxy (Caddy,
  nginx) with TLS in front.

## Commands

| Command | What it does |
|---|---|
| `python run.py modules` | list available modules |
| `python run.py scan [-m slug...]` | run scans (all modules by default) |
| `python run.py probe [-m slug...]` | probe C2 servers via Tor for metadata and files |
| `python run.py enrich` | threat-intel enrichment of unenriched indicators |
| `python run.py extract` | extract beacon configs from captured stagers |
| `python run.py ct-monitor` | watch CT logs for phishing certificates |
| `python run.py dns-monitor` | look for DNS C2 tunnelling infrastructure |
| `python run.py serve` / `daemon` | web UI only / web UI + scheduled scans |

**Handle downloaded files as live malware.** Run probes from an isolated host or VM.
