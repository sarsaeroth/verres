"""Flask web interface for the Verres threat intelligence platform."""

import logging
import os
import re
from flask import Flask, render_template_string, request, jsonify, send_file, abort
from models import (
    search_by_ip, search_by_hash, get_stats, get_recent_hosts, get_recent_files,
    get_file_by_hash, get_host_by_ip, get_files_for_host_id, get_hosts_for_file_hash,
    init_db, get_threat_intel_for_indicator, get_flagged_ips, get_flagged_hashes,
    get_threat_stats, get_module_counts, get_host_metadata,
)
from modules import MODULES, get_all_modules, get_module, get_modules_by_category
from config import FLASK_HOST, FLASK_PORT, DOWNLOAD_DIR, SITE_NAME, SITE_URL
from html import escape as _esc

log = logging.getLogger(__name__)
app = Flask(__name__, static_folder="static")

# --- Input validation helpers ---
_RE_IPV4 = re.compile(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$')
_RE_ANY_HASH = re.compile(r'^[a-fA-F0-9]{32,64}$')


def _is_valid_query(q):
    return bool(_RE_IPV4.match(q) or _RE_ANY_HASH.match(q))


def _ip_sort_key(host):
    """Sort host rows numerically by IPv4 octets, then port.

    Lets operators spot subnet clusters (same /24 or /16) at a glance instead
    of by recency. Malformed or non-IPv4 addresses sort last.
    """
    try:
        octets = tuple(int(x) for x in host["ip"].split("."))
        if len(octets) != 4 or any(o < 0 or o > 255 for o in octets):
            raise ValueError
        return (0,) + octets + (host.get("port", 0),)
    except (ValueError, AttributeError, KeyError):
        return (1, 0, 0, 0, 0, 0)


_FP_VERDICTS = {"likely_false_positive", "suspected_false_positive", "false_positive"}


def _gather_host_metadata(hosts):
    """Build {ip:port -> metadata-dict} for the given hosts.

    Also computes a few display-friendly derived fields (beacon_spawnto_short,
    beacon_sleep formatting) that the template references.
    """
    from models import get_host_by_ip
    out = {}
    for h in hosts:
        rows = get_host_by_ip(h["ip"])
        for row in rows:
            if row["port"] == h["port"]:
                meta = get_host_metadata(row["id"])
                if meta:
                    spawnto = meta.get("beacon_spawnto_x64", "")
                    if spawnto:
                        meta["beacon_spawnto_short"] = spawnto.split("\\")[-1]
                    sleep_ms = meta.get("beacon_sleep", "")
                    if sleep_ms:
                        try:
                            meta["beacon_sleep"] = f"{int(sleep_ms) // 1000}s"
                        except ValueError:
                            pass
                    out[f"{h['ip']}:{h['port']}"] = meta
                break
    return out


def _has_positive_match(meta, slug):
    """True if any framework-specific positive observation was recorded for this host."""
    if meta.get(f"{slug}_indicators"):
        return True
    if slug == "cobaltstrike" and meta.get("beacon_watermark"):
        return True
    return False


def _drop_false_positives(hosts, host_meta, slug):
    """Hide a host only when it's feed-flagged FP AND no framework match fired.

    A positive indicator overrides the FP verdict — the matched evidence
    stands on its own, regardless of what the feed thought.
    """
    out = []
    for h in hosts:
        meta = host_meta.get(f"{h['ip']}:{h['port']}", {})
        is_fp = meta.get("feed_verdict") in _FP_VERDICTS
        if is_fp and not _has_positive_match(meta, slug):
            continue
        out.append(h)
    return out


# ---------------------------------------------------------------------------
# Shared CSS + nav (injected into all templates)
# ---------------------------------------------------------------------------

BASE_CSS = """
* { margin: 0; padding: 0; box-sizing: border-box; }
body { font-family: 'Courier New', monospace; background: #0a0a0a; color: #c0c0c0; padding: 0; }
a { color: #00aaff; text-decoration: none; }
a:hover { text-decoration: underline; }

/* Navigation — sticky */
nav { background: #111; border-bottom: 1px solid #333; padding: 10px 20px; display: flex; align-items: center; gap: 8px; flex-wrap: wrap; position: sticky; top: 0; z-index: 100; }
nav .brand { color: #00ff41; font-weight: bold; font-size: 1.2em; margin-right: 15px; text-decoration: none; }
nav a.nav-link { color: #ccc; padding: 4px 10px; border-radius: 3px; font-size: 0.85em; text-decoration: none; }
nav a.nav-link:hover { color: #fff; background: #222; }
nav a.nav-link.active { color: #fff; background: #333; }
nav .sep { color: #333; margin: 0 4px; }
.cat-label { color: #999; font-size: 0.75em; text-transform: uppercase; margin-left: 10px; margin-right: 2px; }
.nav-count { background: #444; color: #ddd; font-size: 0.7em; padding: 1px 5px; border-radius: 8px; margin-left: 3px; }

/* Main content */
.content { padding: 20px; }
h1 { color: #00ff41; margin-bottom: 5px; }
.subtitle { color: #666; margin-bottom: 20px; font-size: 0.9em; }

/* Stats */
.stats { display: flex; gap: 15px; margin-bottom: 20px; flex-wrap: wrap; }
.stat-box { background: #111; border: 1px solid #333; padding: 12px; border-radius: 4px; min-width: 120px; }
.stat-box .num { font-size: 1.6em; color: #00ff41; }
.stat-box .label { color: #666; font-size: 0.8em; }
.stat-box.threat .num { color: #ff4444; }

/* Module cards */
.module-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(250px, 1fr)); gap: 15px; margin-bottom: 25px; }
.module-card { background: #111; border: 1px solid #333; border-left: 4px solid #333; padding: 15px; border-radius: 4px; text-decoration: none; color: inherit; transition: background 0.15s; }
.module-card:hover { background: #1a1a1a; text-decoration: none; }
.module-card .mc-name { font-weight: bold; font-size: 1.05em; }
.module-card .mc-count { font-size: 1.4em; font-weight: bold; margin: 5px 0; }
.module-card .mc-desc { color: #666; font-size: 0.8em; }

/* Search */
.search-box { margin-bottom: 20px; }
.search-box input[type=text] {
    background: #111; border: 1px solid #333; color: #fff; padding: 10px 15px;
    width: 500px; max-width: 100%; font-family: inherit; font-size: 1em; border-radius: 4px;
}
.search-box button {
    background: #00ff41; color: #000; border: none; padding: 10px 20px;
    font-family: inherit; cursor: pointer; border-radius: 4px; font-weight: bold;
}
.search-box button:hover { background: #00cc33; }

/* Tables */
table { width: 100%; border-collapse: collapse; margin-top: 10px; }
th { text-align: left; color: #00ff41; border-bottom: 1px solid #333; padding: 8px; font-size: 0.9em; }
td { padding: 8px; border-bottom: 1px solid #1a1a1a; word-break: break-all; font-size: 0.9em; }
tr:hover { background: #111; }
.hash { font-size: 0.85em; color: #888; }
.section { margin-top: 25px; }
.section h2 { color: #00ff41; margin-bottom: 8px; font-size: 1.05em; }
.tag { background: #1a1a1a; border: 1px solid #333; padding: 2px 6px; border-radius: 3px; font-size: 0.75em; }
.threat-flag { color: #ff4444; font-size: 0.75em; font-weight: bold; }
.meta-tag { background: #0a1a0a; border: 1px solid #1a3a1a; color: #4a8; padding: 2px 6px; border-radius: 3px; font-size: 0.75em; margin-right: 4px; }

/* Threat panel */
.threat-panel { background: #1a0000; border: 1px solid #ff4444; padding: 15px; border-radius: 4px; margin-bottom: 15px; }
.threat-panel h2 { color: #ff4444; }
.threat-badge { background: #111; border-left: 3px solid #ff4444; padding: 10px; margin-bottom: 8px; }
.threat-badge.severity-critical { border-left-color: #ff0000; }
.threat-badge.severity-high { border-left-color: #ff4444; }
.threat-badge.severity-medium { border-left-color: #ffaa00; }
.threat-badge.severity-low { border-left-color: #00ff41; }
.threat-badge .actor { color: #ff4444; font-size: 1.1em; font-weight: bold; }
.threat-badge .malware { color: #ffaa00; }
.threat-badge .source-tag { color: #666; font-size: 0.8em; text-transform: uppercase; }
.threat-badge .desc { color: #999; font-size: 0.85em; margin-top: 4px; }
footer { border-top: 1px solid #222; padding: 15px 20px; margin-top: 40px; color: #444; font-size: 0.8em; text-align: center; }
footer a { color: #555; }
"""

_SITE_LABEL = SITE_NAME or SITE_URL.split("://")[-1].strip("/")
FOOTER_HTML = (f'<footer><a href="{_esc(SITE_URL)}">{_esc(_SITE_LABEL)}</a></footer>'
               if SITE_URL else '<footer></footer>')


def _nav_html(active_slug=None):
    """Generate the navigation bar HTML."""
    cats = get_modules_by_category()
    counts = get_module_counts()
    cat_labels = {"opendir": "Intel", "c2": "C2 Frameworks", "phishing": "Phishing", "oast": "OAST", "webhook": "Webhooks"}
    parts = ['<nav>']
    parts.append('<a href="/" class="brand">VERRES</a>')
    for cat_key in ["opendir", "c2", "phishing", "oast", "webhook"]:
        mods = cats.get(cat_key, [])
        if not mods:
            continue
        # Only show modules that have data (or are currently active)
        visible = [m for m in mods if counts.get(m["slug"], 0) > 0 or active_slug == m["slug"]]
        if not visible:
            continue
        parts.append(f'<span class="cat-label">{cat_labels.get(cat_key, cat_key)}</span>')
        for m in visible:
            c = counts.get(m["slug"], 0)
            active = "active" if active_slug == m["slug"] else ""
            badge = f' <span class="nav-count">{c}</span>' if c else ""
            parts.append(f'<a href="/{m["slug"]}" class="nav-link {active}" style="border-left: 3px solid {m["color"]}; padding-left: 7px;">{m["short"]}{badge}</a>')
    parts.append('<span class="cat-label">Links</span>')
    parts.append('<a href="/blog" class="nav-link">Blog</a>')
    if SITE_URL:
        parts.append(f'<a href="{_esc(SITE_URL)}" class="nav-link">{_esc(_SITE_LABEL)}</a>')
    parts.append('</nav>')
    return "\n".join(parts)


# ---------------------------------------------------------------------------
# Dashboard (/)
# ---------------------------------------------------------------------------

DASHBOARD_TEMPLATE = """
<!DOCTYPE html><html><head><title>Verres — Threat Intelligence</title>
<link rel="icon" href="/static/favicon.ico" type="image/x-icon">
<style>{{ css }}</style></head><body>
{{ nav|safe }}
<div class="content">
    <h1>Verres</h1>
    <p class="subtitle">Threat Intelligence Platform</p>

    <div class="stats">
        <div class="stat-box"><div class="num">{{ stats.hosts }}</div><div class="label">Total Hosts</div></div>
        <div class="stat-box"><div class="num">{{ stats.unique_files }}</div><div class="label">Unique Files</div></div>
        {% if threat_stats.flagged_iocs %}
        <div class="stat-box threat"><div class="num">{{ threat_stats.flagged_iocs }}</div><div class="label">Flagged IOCs</div></div>
        {% endif %}
    </div>

    <div class="search-box">
        <form method="GET" action="/search">
            <input type="text" name="q" placeholder="Search any IP or hash across all modules" value="">
            <button type="submit">Search</button>
        </form>
    </div>

    <div class="section">
        <h2>Recent Hosts (All Modules)</h2>
        <table>
            <tr><th>Module</th><th>IP</th><th>Port</th><th>Country</th><th>Last Seen</th></tr>
            {% for h in recent_hosts %}
            {% set geo = host_geo.get(h.ip, {}) %}
            <tr>
                <td><span class="tag">{{ h.module }}</span></td>
                <td><a href="/search?q={{ h.ip }}">{{ h.ip }}</a>{% if h.ip in flagged_ips %} <span class="threat-flag">THREAT</span>{% endif %}</td>
                <td>{{ h.port }}</td>
                <td>{{ geo.get('country', '') }}</td>
                <td>{{ h.last_seen }}</td>
            </tr>
            {% endfor %}
        </table>
    </div>
</div>
{{ footer|safe }}
</body></html>
"""


@app.route("/")
def dashboard():
    stats = get_stats()
    threat_stats = get_threat_stats()
    module_counts = get_module_counts()
    recent = sorted(get_recent_hosts(30), key=_ip_sort_key)
    flagged_ips = get_flagged_ips([h["ip"] for h in recent])
    # GeoIP for dashboard hosts
    from geoip_lookup import lookup_ip
    host_geo = {h["ip"]: lookup_ip(h["ip"]) for h in recent}
    return render_template_string(
        DASHBOARD_TEMPLATE,
        css=BASE_CSS, footer=FOOTER_HTML,
        nav=_nav_html(None),
        stats=stats,
        threat_stats=threat_stats,
        modules=get_all_modules(),
        module_counts=module_counts,
        recent_hosts=recent,
        flagged_ips=flagged_ips,
        host_geo=host_geo,
    )


# ---------------------------------------------------------------------------
# Module page (/<slug>)
# ---------------------------------------------------------------------------

MODULE_TEMPLATE = """
<!DOCTYPE html><html><head><title>{{ mod.name }} — Verres</title>
<link rel="icon" href="/static/favicon.ico" type="image/x-icon">
<style>{{ css }}</style></head><body>
{{ nav|safe }}
<div class="content">
    <h1 style="color: {{ mod.color }};">{{ mod.name }}</h1>
    <p class="subtitle">{{ mod.description }}</p>

    <div class="stats">
        <div class="stat-box"><div class="num" style="color: {{ mod.color }};">{{ stats.hosts }}</div><div class="label">Hosts</div></div>
        {% if stats.unique_files %}
        <div class="stat-box"><div class="num" style="color: {{ mod.color }};">{{ stats.unique_files }}</div><div class="label">Files</div></div>
        {% endif %}
    </div>

    <div class="search-box">
        <form method="GET" action="/{{ mod.slug }}/search">
            <input type="text" name="q" placeholder="Search {{ mod.name }} by IP or hash" value="{{ query or '' }}">
            <button type="submit">Search</button>
        </form>
    </div>

    {% if threat_intel %}
    <div class="section threat-panel">
        <h2>Threat Attribution</h2>
        {% for ti in threat_intel %}
        <div class="threat-badge severity-{{ ti.severity or 'unknown' }}">
            <div class="source-tag">{{ ti.source }}</div>
            {% if ti.threat_actor %}<div class="actor">{{ ti.threat_actor }}</div>{% endif %}
            {% if ti.malware_family %}<div class="malware">{{ ti.malware_family }}</div>{% endif %}
            {% if ti.description %}<div class="desc">{{ ti.description }}</div>{% endif %}
        </div>
        {% endfor %}
    </div>
    {% endif %}

    {% if results is not none %}
    <div class="section">
        <h2>Results for "{{ query }}" ({{ results|length }})</h2>
        {% if results %}
        <table>
            <tr><th>IP</th><th>Port</th><th>Filename</th><th>Remote Path</th><th>SHA256</th><th>Size</th><th>Last Seen</th></tr>
            {% for r in results %}
            <tr>
                <td><a href="/{{ mod.slug }}/search?q={{ r.ip }}">{{ r.ip }}</a></td>
                <td>{{ r.port }}</td>
                <td>{{ r.filename }}</td>
                <td>{{ r.remote_path }}</td>
                <td class="hash"><a href="/search?q={{ r.sha256 }}">{{ r.sha256[:16] }}...</a></td>
                <td>{{ (r.filesize / 1024)|round(1) }} KB</td>
                <td>{{ r.last_seen }}</td>
            </tr>
            {% endfor %}
        </table>
        {% else %}<p>No results found.</p>{% endif %}
    </div>
    {% endif %}

    <div class="section">
        <h2>Recent Hosts</h2>
        <table>
            <tr><th>IP</th><th>Port</th><th>Country</th>
                {% if mod.crawl_files %}<th>Files</th>{% endif %}
                {% if not mod.crawl_files %}
                <th>Cert SHA256</th><th>Cert Serial</th><th>Subject CN</th><th>Issuer CN</th><th>Server</th>
                {% if mod.slug == 'cobaltstrike' %}<th>Watermark</th><th>C2 Domain</th><th>Sleep</th><th>SpawnTo</th>{% endif %}
                {% if mod.slug == 'sliver' %}<th>gRPC</th>{% endif %}
                {% if mod.slug == 'evilginx' %}<th>Target</th>{% endif %}
                {% if mod.slug == 'modlishka' %}<th>Target</th>{% endif %}
                {% if mod.slug == 'dnsc2' %}<th>Tunnel Domain</th><th>Tool</th><th>Evidence</th>{% endif %}
                <th>Indicators</th>
                {% endif %}
                <th>Last Seen</th></tr>
            {% for h in recent_hosts %}
            {% set meta = host_meta.get(h.ip ~ ':' ~ h.port, {}) %}
            <tr>
                <td><a href="/{{ mod.slug }}/search?q={{ h.ip }}">{{ h.ip }}</a>{% if h.ip in flagged_ips %} <span class="threat-flag">THREAT</span>{% endif %}{% if meta.get('beacon_killdate') %} <span class="tag" style="color:#f80;">expires {{ meta.beacon_killdate }}</span>{% endif %}</td>
                <td>{{ h.port }}</td>
                <td>{% if meta.get('geo_country') %}<span title="{{ meta.get('geo_city', '') }}, {{ meta.get('geo_region', '') }}">{{ meta.get('geo_country') }}</span>{% endif %}</td>
                {% if mod.crawl_files %}
                <td>{{ h.file_count }}</td>
                {% endif %}
                {% if not mod.crawl_files %}
                <td class="hash">{{ meta.get('cert_sha256', '')[:12] }}</td>
                <td>{{ meta.get('cert_serial', '') }}</td>
                <td>{{ meta.get('cert_subject', '') }}</td>
                <td>{{ meta.get('cert_issuer', '') }}</td>
                <td>{{ meta.get('http_server', '') }}</td>
                {% if mod.slug == 'cobaltstrike' %}
                <td>{{ meta.get('beacon_watermark', '') }}</td>
                <td>{{ meta.get('beacon_domains', '').split(',')[0][:40] }}</td>
                <td>{{ meta.get('beacon_sleep', '') }}</td>
                <td>{{ meta.get('beacon_spawnto_short', '') }}</td>
                {% endif %}
                {% if mod.slug == 'sliver' %}
                <td>{% if meta.get('grpc_31337') == 'open' %}<span class="threat-flag">EXPOSED</span>{% endif %}</td>
                {% endif %}
                {% if mod.slug == 'evilginx' %}
                <td>{{ meta.get('phishlet_target', '') }}</td>
                {% endif %}
                {% if mod.slug == 'modlishka' %}
                <td>{{ meta.get('phishlet_target', '') }}</td>
                {% endif %}
                {% if mod.slug == 'dnsc2' %}
                <td>{{ meta.get('tunnel_domain', '') }}</td>
                <td>{{ meta.get('dns_tool', '') }}</td>
                <td>{{ meta.get('dns_evidence', '')[:60] }}</td>
                {% endif %}
                <td class="hash" style="font-size:0.8em;">{{ meta.get(mod.slug ~ '_indicators', '') }}</td>
                {% endif %}
                <td>{{ h.last_seen }}</td>
            </tr>
            {% endfor %}
        </table>
    </div>

    {% if recent_files %}
    <div class="section">
        <h2>Recent Files</h2>
        <table>
            <tr><th>Filename</th><th>SHA256</th><th>Size</th><th>Hosts</th><th>First Seen</th></tr>
            {% for f in recent_files %}
            <tr>
                <td>{{ f.filename }}</td>
                <td class="hash"><a href="/search?q={{ f.sha256 }}">{{ f.sha256[:16] }}...</a></td>
                <td>{{ (f.filesize / 1024)|round(1) }} KB</td>
                <td>{{ f.host_count }}</td>
                <td>{{ f.first_seen }}</td>
            </tr>
            {% endfor %}
        </table>
    </div>
    {% endif %}
</div>
{{ footer|safe }}
</body></html>
"""


@app.route("/<slug>")
def module_page(slug):
    mod = get_module(slug)
    if not mod:
        abort(404)
    stats = get_stats(module=slug)
    all_hosts = sorted(get_recent_hosts(50, module=slug), key=_ip_sort_key)
    recent_files = get_recent_files(25, module=slug) if mod.get("crawl_files") else []
    flagged_ips = get_flagged_ips([h["ip"] for h in all_hosts])

    host_meta = _gather_host_metadata(all_hosts)
    recent_hosts = _drop_false_positives(all_hosts, host_meta, slug)

    return render_template_string(
        MODULE_TEMPLATE,
        css=BASE_CSS, footer=FOOTER_HTML,
        nav=_nav_html(slug),
        mod=mod,
        stats=stats,
        recent_hosts=recent_hosts,
        recent_files=recent_files,
        flagged_ips=flagged_ips,
        host_meta=host_meta,
        threat_intel=None,
        results=None,
        query=None,
    )


@app.route("/<slug>/search")
def module_search(slug):
    mod = get_module(slug)
    if not mod:
        abort(404)

    query = request.args.get("q", "").strip()
    stats = get_stats(module=slug)
    all_hosts = sorted(get_recent_hosts(50, module=slug), key=_ip_sort_key)
    recent_files = get_recent_files(25, module=slug) if mod.get("crawl_files") else []
    flagged_ips = set()
    threat_intel = None
    results = None

    host_meta = _gather_host_metadata(all_hosts)
    recent_hosts = _drop_false_positives(all_hosts, host_meta, slug)

    if query:
        if not _is_valid_query(query):
            results = []
        else:
            query = query.lower()
            results = search_by_ip(query)
            if not results:
                results = search_by_hash(query)
            threat_intel = get_threat_intel_for_indicator(query)
            if results:
                flagged_ips = get_flagged_ips({r["ip"] for r in results})
    else:
        flagged_ips = get_flagged_ips([h["ip"] for h in recent_hosts])

    return render_template_string(
        MODULE_TEMPLATE,
        css=BASE_CSS, footer=FOOTER_HTML,
        nav=_nav_html(slug),
        mod=mod,
        stats=stats,
        recent_hosts=recent_hosts,
        recent_files=recent_files,
        flagged_ips=flagged_ips,
        host_meta=host_meta,
        threat_intel=threat_intel,
        results=results,
        query=query,
    )


# ---------------------------------------------------------------------------
# Global search (/search) — searches across all modules
# ---------------------------------------------------------------------------

SEARCH_TEMPLATE = """
<!DOCTYPE html><html><head><title>Search — Verres</title>
<link rel="icon" href="/static/favicon.ico" type="image/x-icon">
<style>{{ css }}</style></head><body>
{{ nav|safe }}
<div class="content">
    <h1>Search</h1>
    <div class="search-box">
        <form method="GET" action="/search">
            <input type="text" name="q" placeholder="Search any IP or hash across all modules" value="{{ query or '' }}">
            <button type="submit">Search</button>
        </form>
    </div>

    {% if threat_intel %}
    <div class="section threat-panel">
        <h2>Threat Attribution</h2>
        {% for ti in threat_intel %}
        <div class="threat-badge severity-{{ ti.severity or 'unknown' }}">
            <div class="source-tag">{{ ti.source }}</div>
            {% if ti.threat_actor %}<div class="actor">{{ ti.threat_actor }}</div>{% endif %}
            {% if ti.malware_family %}<div class="malware">{{ ti.malware_family }}</div>{% endif %}
            {% if ti.description %}<div class="desc">{{ ti.description }}</div>{% endif %}
        </div>
        {% endfor %}
    </div>
    {% endif %}

    {% if results is not none %}
    <div class="section">
        <h2>Results for "{{ query }}" ({{ results|length }})</h2>
        {% if results %}
        <table>
            <tr><th>IP</th><th>Port</th><th>Filename</th><th>Remote Path</th><th>SHA256</th><th>Size</th><th>Last Seen</th></tr>
            {% for r in results %}
            <tr>
                <td><a href="/search?q={{ r.ip }}">{{ r.ip }}</a>{% if r.ip in flagged_ips %} <span class="threat-flag">THREAT</span>{% endif %}</td>
                <td>{{ r.port }}</td>
                <td>{{ r.filename }}</td>
                <td>{{ r.remote_path }}</td>
                <td class="hash"><a href="/search?q={{ r.sha256 }}">{{ r.sha256[:16] }}...</a></td>
                <td>{{ (r.filesize / 1024)|round(1) }} KB</td>
                <td>{{ r.last_seen }}</td>
            </tr>
            {% endfor %}
        </table>
        {% else %}<p>No results found.</p>{% endif %}
    </div>
    {% endif %}
</div>
{{ footer|safe }}
</body></html>
"""


@app.route("/search")
def global_search():
    query = request.args.get("q", "").strip()
    threat_intel = None
    results = None
    flagged_ips = set()

    if query:
        if not _is_valid_query(query):
            results = []
        else:
            query = query.lower()
            results = search_by_ip(query)
            if not results:
                results = search_by_hash(query)
            threat_intel = get_threat_intel_for_indicator(query)
            if results:
                flagged_ips = get_flagged_ips({r["ip"] for r in results})

    return render_template_string(
        SEARCH_TEMPLATE,
        css=BASE_CSS, footer=FOOTER_HTML,
        nav=_nav_html(None),
        threat_intel=threat_intel,
        results=results,
        query=query,
        flagged_ips=flagged_ips,
    )


# ---------------------------------------------------------------------------
# JSON APIs (unchanged functionality, now module-aware)
# ---------------------------------------------------------------------------

@app.route("/api/stats")
def api_stats():
    module = request.args.get("module")
    return jsonify(get_stats(module=module))


@app.route("/api/search")
def api_search():
    query = request.args.get("q", "").strip()
    if not query:
        return jsonify({"error": "Missing query parameter 'q'"}), 400
    if not _is_valid_query(query):
        return jsonify({"error": "Query must be a valid IPv4 address or file hash (MD5/SHA1/SHA256)"}), 400
    query = query.lower()
    results = search_by_ip(query)
    if not results:
        results = search_by_hash(query)
    return jsonify({"query": query, "count": len(results), "results": [dict(r) for r in results]})


@app.route("/api/modules")
def api_modules():
    counts = get_module_counts()
    return jsonify([{
        "slug": m["slug"],
        "name": m["name"],
        "category": m["category"],
        "host_count": counts.get(m["slug"], 0),
    } for m in get_all_modules()])


@app.route("/api/file/<hash_value>")
def api_file_metadata(hash_value):
    hash_value = hash_value.strip().lower()
    if not _RE_ANY_HASH.match(hash_value):
        return jsonify({"error": "Invalid hash format"}), 400
    file_row = get_file_by_hash(hash_value)
    if not file_row:
        return jsonify({"error": "File not found"}), 404
    hosts = get_hosts_for_file_hash(hash_value)
    return jsonify({
        "file": {
            "sha256": file_row["sha256"], "md5": file_row["md5"], "sha1": file_row["sha1"],
            "filename": file_row["filename"], "filesize": file_row["filesize"],
            "content_type": file_row["content_type"], "first_seen": file_row["first_seen"],
        },
        "hosts": [dict(h) for h in hosts],
    })


@app.route("/api/file/<hash_value>/download")
def api_file_download(hash_value):
    hash_value = hash_value.strip().lower()
    if not _RE_ANY_HASH.match(hash_value):
        return jsonify({"error": "Invalid hash format"}), 400
    file_row = get_file_by_hash(hash_value)
    if not file_row:
        return jsonify({"error": "File not found"}), 404
    local_path = _find_file_on_disk(file_row["sha256"], file_row["filename"])
    if not local_path:
        return jsonify({"error": "File indexed but not found on disk"}), 404
    return send_file(local_path, as_attachment=True, download_name=file_row["filename"])


def _find_file_on_disk(sha256, filename):
    import hashlib
    if not os.path.isdir(DOWNLOAD_DIR):
        return None
    candidates = []
    for host_dir in os.listdir(DOWNLOAD_DIR):
        host_path = os.path.join(DOWNLOAD_DIR, host_dir)
        if not os.path.isdir(host_path):
            continue
        for root, _dirs, files in os.walk(host_path):
            for f in files:
                if f == filename or f.startswith(os.path.splitext(filename)[0]):
                    candidates.append(os.path.join(root, f))
    for path in candidates:
        h = hashlib.sha256()
        try:
            with open(path, "rb") as fh:
                while True:
                    chunk = fh.read(8192)
                    if not chunk:
                        break
                    h.update(chunk)
            if h.hexdigest() == sha256:
                return path
        except OSError:
            continue
    return None


@app.route("/api/host/<ip>")
def api_host_metadata(ip):
    ip = ip.strip()
    if not _RE_IPV4.match(ip):
        return jsonify({"error": "Invalid IP format"}), 400
    host_rows = get_host_by_ip(ip)
    if not host_rows:
        return jsonify({"error": "Host not found"}), 404
    hosts = []
    for h in host_rows:
        files = get_files_for_host_id(h["id"])
        meta = get_host_metadata(h["id"])
        hosts.append({
            "ip": h["ip"], "port": h["port"],
            "first_seen": h["first_seen"], "last_seen": h["last_seen"],
            "banner": h["banner"], "metadata": meta,
            "files": [dict(f) for f in files],
        })
    return jsonify({"ip": ip, "hosts": hosts, "total_files": sum(len(h["files"]) for h in hosts)})


@app.route("/api/recent/hosts")
def api_recent_hosts():
    try:
        limit = min(int(request.args.get("limit", 50)), 500)
    except (ValueError, TypeError):
        return jsonify({"error": "limit must be an integer"}), 400
    module = request.args.get("module")
    return jsonify({"hosts": [dict(h) for h in get_recent_hosts(limit, module=module)]})


@app.route("/api/recent/files")
def api_recent_files():
    try:
        limit = min(int(request.args.get("limit", 50)), 500)
    except (ValueError, TypeError):
        return jsonify({"error": "limit must be an integer"}), 400
    module = request.args.get("module")
    return jsonify({"files": [dict(f) for f in get_recent_files(limit, module=module)]})


@app.route("/api/threat/<indicator>")
def api_threat_intel(indicator):
    indicator = indicator.strip().lower()
    if not _is_valid_query(indicator):
        return jsonify({"error": "Invalid indicator format"}), 400
    results = get_threat_intel_for_indicator(indicator)
    return jsonify({"indicator": indicator, "count": len(results), "results": [dict(r) for r in results]})


@app.route("/api/threats/stats")
def api_threat_stats_endpoint():
    return jsonify(get_threat_stats())


# ---------------------------------------------------------------------------
# Blog
# ---------------------------------------------------------------------------

BLOG_INDEX_TEMPLATE = """
<!DOCTYPE html><html><head><title>Blog — Verres</title>
<link rel="icon" href="/static/favicon.ico" type="image/x-icon">
<style>{{ css }}</style></head><body>
{{ nav|safe }}
<div class="content">
    <h1>Blog</h1>
    <p class="subtitle">Threat intelligence analysis and research</p>
    {% for post in posts %}
    <div class="section" style="margin-bottom: 30px;">
        <h2><a href="/blog/{{ post.slug }}">{{ post.title }}</a></h2>
        <p class="subtitle">{{ post.date }}</p>
        <p>{{ post.summary }}</p>
    </div>
    {% endfor %}
    {% if not posts %}
    <p>No posts yet.</p>
    {% endif %}
</div>
{{ footer|safe }}
</body></html>
"""

BLOG_POST_TEMPLATE = """
<!DOCTYPE html><html><head><title>{{ title }} — Verres</title>
<link rel="icon" href="/static/favicon.ico" type="image/x-icon">
<style>{{ css }}
.post-content { max-width: 800px; line-height: 1.7; }
.post-content h2 { color: #00ff41; margin-top: 25px; }
.post-content h3 { color: #00cc33; margin-top: 20px; }
.post-content code { background: #1a1a1a; padding: 2px 6px; border-radius: 3px; font-size: 0.9em; }
.post-content pre { background: #111; border: 1px solid #333; padding: 15px; border-radius: 4px; overflow-x: auto; }
.post-content pre code { background: none; padding: 0; }
.post-content table { border-collapse: collapse; margin: 15px 0; }
.post-content th, .post-content td { border: 1px solid #333; padding: 8px; }
.post-content blockquote { border-left: 3px solid #00ff41; padding-left: 15px; color: #888; }
</style></head><body>
{{ nav|safe }}
<div class="content">
    <h1>{{ title }}</h1>
    <p class="subtitle">{{ date }} &middot; <a href="/blog">Back to blog</a></p>
    <div class="post-content">{{ content|safe }}</div>
</div>
{{ footer|safe }}
</body></html>
"""


def _load_blog_posts():
    """Load blog posts from markdown files in the blog/ directory."""
    import markdown
    blog_dir = os.path.join(os.path.dirname(__file__), "blog")
    posts = []
    if not os.path.isdir(blog_dir):
        return posts
    for fn in sorted(os.listdir(blog_dir), reverse=True):
        if not fn.endswith(".md"):
            continue
        filepath = os.path.join(blog_dir, fn)
        with open(filepath, "r") as f:
            text = f.read()
        # Parse frontmatter (simple --- delimited)
        meta = {}
        body = text
        if text.startswith("---"):
            parts = text.split("---", 2)
            if len(parts) >= 3:
                for line in parts[1].strip().splitlines():
                    if ":" in line:
                        k, v = line.split(":", 1)
                        meta[k.strip()] = v.strip()
                body = parts[2]
        slug = fn[:-3]
        posts.append({
            "slug": slug,
            "title": meta.get("title", slug),
            "date": meta.get("date", ""),
            "summary": meta.get("summary", ""),
            "content": markdown.markdown(body, extensions=["tables", "fenced_code"]),
        })
    return posts


@app.route("/blog")
def blog_index():
    posts = _load_blog_posts()
    return render_template_string(
        BLOG_INDEX_TEMPLATE,
        css=BASE_CSS, footer=FOOTER_HTML,
        nav=_nav_html(None),
        posts=posts,
    )


@app.route("/blog/<slug>")
def blog_post(slug):
    posts = _load_blog_posts()
    post = next((p for p in posts if p["slug"] == slug), None)
    if not post:
        abort(404)
    return render_template_string(
        BLOG_POST_TEMPLATE,
        css=BASE_CSS, footer=FOOTER_HTML,
        nav=_nav_html(None),
        title=post["title"],
        date=post["date"],
        content=post["content"],
    )


def run_webapp():
    init_db()
    app.run(host=FLASK_HOST, port=FLASK_PORT, debug=False)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    run_webapp()
