"""Module registry — defines all intelligence collection modules.

Each module represents a category of infrastructure to track (C2 frameworks,
open directories, OAST, etc). Adding a new module is just adding an entry here.
"""

# Each module dict has:
#   slug        — URL path and DB identifier
#   name        — Display name
#   short       — Short label for nav/badges
#   description — What this module tracks
#   color       — Hex color for UI theming
#   shodan_queries — List of Shodan query strings to enumerate hosts
#   censys_queries — List of Censys Search 2.0 query strings
#   metadata_fields — List of extra fields to extract from banners
#   crawl_files — Whether to recursively crawl & download files (only opendir)
#   category    — Grouping: "opendir", "c2", "oast", "webhook"

MODULES = {

    # -----------------------------------------------------------------------
    # Open Directories
    # -----------------------------------------------------------------------
    "opendir": {
        "slug": "opendir",
        "name": "Open Directories",
        "short": "OpenDir",
        "description": "Exposed directory listings with downloadable files",
        "color": "#00ff41",
        "category": "opendir",
        "crawl_files": True,
        "shodan_queries": [
            'http.title:"Index of /"',
        ],
        "censys_queries": [
            'services.http.response.html_title: "Index of /"',
        ],
        "metadata_fields": ["jarm", "ja3s", "ja4s", "ja4x", "cert_serial", "cert_issuer", "cert_subject"],
    },

    # -----------------------------------------------------------------------
    # C2 Frameworks — Kali defaults
    # -----------------------------------------------------------------------
    "cobaltstrike": {
        "slug": "cobaltstrike",
        "name": "Cobalt Strike",
        "short": "CS",
        "description": "Cobalt Strike team servers and beacon listeners",
        "color": "#e74c3c",
        "category": "c2",
        "crawl_files": False,
        "shodan_queries": [
            'ssl.cert.serial:146473198',
            'product:"Cobalt Strike Beacon"',
            'ssl:"Major Cobalt Strike"',
        ],
        "censys_queries": [
            'services.tls.certificates.leaf_data.subject.common_name: "Major Cobalt Strike"',
        ],
        "metadata_fields": ["jarm", "ja3s", "ja4s", "ja4x", "cert_serial", "cert_issuer", "cert_subject", "beacon_config"],
    },

    "sliver": {
        "slug": "sliver",
        "name": "Sliver",
        "short": "Sliver",
        "description": "Sliver C2 framework HTTPS/mTLS listeners",
        "color": "#9b59b6",
        "category": "c2",
        "crawl_files": False,
        "shodan_queries": [
            'ssl.cert.issuer.cn:"operators" ssl.cert.subject.cn:"multiplayer"',
            'ssl.cert.issuer.cn:"multiplayer" ssl.cert.subject.cn:"operators"',
        ],
        "censys_queries": [
            'services.tls.certificates.leaf_data.issuer.common_name: "operators" and services.tls.certificates.leaf_data.subject.common_name: "multiplayer"',
        ],
        "metadata_fields": ["jarm", "ja3s", "ja4s", "ja4x", "cert_serial", "cert_issuer", "cert_subject"],
    },

    "covenant": {
        "slug": "covenant",
        "name": "Covenant",
        "short": "Covenant",
        "description": "Covenant .NET C2 framework web interface",
        "color": "#2ecc71",
        "category": "c2",
        "crawl_files": False,
        "shodan_queries": [
            'http.title:"Covenant" http.component:"Blazor"',
            'http.html:"_content/Covenant"',
            'ssl.cert.subject.cn:"Covenant" http.status:200',
        ],
        "metadata_fields": ["jarm", "ja3s", "ja4s", "ja4x", "cert_serial", "cert_issuer", "cert_subject", "http_title"],
    },

    "empire": {
        "slug": "empire",
        "name": "PowerShell Empire",
        "short": "Empire",
        "description": "PowerShell Empire / Starkiller C2 framework",
        "color": "#f39c12",
        "category": "c2",
        "crawl_files": False,
        "shodan_queries": [
            'http.title:"Starkiller"',
            'http.html:"starkiller" http.html:"empire"',
        ],
        "metadata_fields": ["jarm", "ja3s", "ja4s", "ja4x", "cert_serial", "cert_issuer", "cert_subject", "http_title"],
    },

    "mythic": {
        "slug": "mythic",
        "name": "Mythic",
        "short": "Mythic",
        "description": "Mythic C2 framework web interface and agents",
        "color": "#e67e22",
        "category": "c2",
        "crawl_files": False,
        "shodan_queries": [
            'http.title:"Mythic"',
            'http.html:"mythic-react" http.status:200',
            'http.html:"/new/login" http.html:"Mythic"',
        ],
        "metadata_fields": ["jarm", "ja3s", "ja4s", "ja4x", "cert_serial", "cert_issuer", "cert_subject", "http_title"],
    },

    "havoc": {
        "slug": "havoc",
        "name": "Havoc",
        "short": "Havoc",
        "description": "Havoc C2 framework demon listeners",
        "color": "#c0392b",
        "category": "c2",
        "crawl_files": False,
        "shodan_queries": [
            'http.html:"Havoc" http.title:"Havoc"',
            'ssl.cert.issuer.cn:"Havoc"',
        ],
        "metadata_fields": ["jarm", "ja3s", "ja4s", "ja4x", "cert_serial", "cert_issuer", "cert_subject"],
    },

    "bruteratel": {
        "slug": "bruteratel",
        "name": "Brute Ratel C4",
        "short": "BRc4",
        "description": "Brute Ratel C4 adversary simulation framework",
        "color": "#8e44ad",
        "category": "c2",
        "crawl_files": False,
        "shodan_queries": [
            'http.html:"Brute Ratel"',
        ],
        "metadata_fields": ["jarm", "ja3s", "ja4s", "ja4x", "cert_serial", "cert_issuer", "cert_subject"],
    },

    "nighthawk": {
        "slug": "nighthawk",
        "name": "Nighthawk",
        "short": "Nighthawk",
        "description": "MDSec Nighthawk commercial C2 implant infrastructure",
        "color": "#1abc9c",
        "category": "c2",
        "crawl_files": False,
        # TODO: needs a real discovery signature. The previously listed JARM
        # clusters generic Go TLS stacks (mail servers, routers, EZproxy)
        # rather than Nighthawk specifically.
        "shodan_queries": [],
        "metadata_fields": ["jarm", "ja3s", "ja4s", "ja4x", "cert_serial", "cert_issuer", "cert_subject"],
    },

    "poshc2": {
        "slug": "poshc2",
        "name": "PoshC2",
        "short": "PoshC2",
        "description": "PoshC2 proxy-aware C2 framework",
        "color": "#3498db",
        "category": "c2",
        "crawl_files": False,
        "shodan_queries": [
            'ssl.cert.subject.cn:"P18055077"',
            'http.html:"PoshC2"',
            'ssl.jarm:"2ad2ad0002ad2ad00042d42d000000ad9bf51cc3f5a1e29eecb81d0c7b06eb" ssl.cert.subject.cn:"PoshC2"',
        ],
        "metadata_fields": ["jarm", "ja3s", "ja4s", "ja4x", "cert_serial", "cert_issuer", "cert_subject"],
    },

    "merlin": {
        "slug": "merlin",
        "name": "Merlin",
        "short": "Merlin",
        "description": "Merlin cross-platform HTTP/2 C2 server",
        "color": "#16a085",
        "category": "c2",
        "crawl_files": False,
        "shodan_queries": [
            'ssl.cert.issuer.cn:"Merlin"',
            'http.html:"merlin" ssl.cert.subject.o:"Merlin"',
        ],
        "metadata_fields": ["jarm", "ja3s", "ja4s", "ja4x", "cert_serial", "cert_issuer", "cert_subject"],
    },

    "silenttrinity": {
        "slug": "silenttrinity",
        "name": "SilentTrinity",
        "short": "ST",
        "description": "SilentTrinity .NET/IronPython C2 framework",
        "color": "#d35400",
        "category": "c2",
        "crawl_files": False,
        "shodan_queries": [
            'ssl.cert.issuer.cn:"SilentTrinity"',
            'http.html:"SilentTrinity"',
        ],
        "metadata_fields": ["jarm", "ja3s", "ja4s", "ja4x", "cert_serial", "cert_issuer", "cert_subject"],
    },

    "fudgec2": {
        "slug": "fudgec2",
        "name": "FudgeC2",
        "short": "Fudge",
        "description": "FudgeC2 collaborative C2 framework",
        "color": "#27ae60",
        "category": "c2",
        "crawl_files": False,
        "shodan_queries": [
            'http.title:"FudgeC2"',
            'http.html:"FudgeC2"',
        ],
        "metadata_fields": ["jarm", "ja3s", "ja4s", "ja4x", "cert_serial", "cert_issuer", "cert_subject", "http_title"],
    },

    "godoh": {
        "slug": "godoh",
        "name": "godoh",
        "short": "godoh",
        "description": "godoh DNS-over-HTTPS C2 channel",
        "color": "#2980b9",
        "category": "c2",
        "crawl_files": False,
        "shodan_queries": [
            'http.html:"godoh"',
        ],
        "metadata_fields": ["jarm", "ja3s", "ja4s", "ja4x", "cert_serial", "cert_issuer", "cert_subject"],
    },

    "powerhub": {
        "slug": "powerhub",
        "name": "PowerHub",
        "short": "PHub",
        "description": "PowerHub post-exploitation tool with web UI",
        "color": "#7f8c8d",
        "category": "c2",
        "crawl_files": False,
        "shodan_queries": [
            'http.title:"PowerHub"',
            'http.html:"PowerHub"',
        ],
        "metadata_fields": ["jarm", "ja3s", "ja4s", "ja4x", "cert_serial", "cert_issuer", "cert_subject", "http_title"],
    },

    "ninja": {
        "slug": "ninja",
        "name": "Ninja C2",
        "short": "Ninja",
        "description": "Ninja C2 open-source command and control",
        "color": "#34495e",
        "category": "c2",
        "crawl_files": False,
        "shodan_queries": [
            'http.title:"Ninja C2"',
            'http.html:"ninja" http.html:"c2"',
        ],
        "metadata_fields": ["jarm", "ja3s", "ja4s", "ja4x", "cert_serial", "cert_issuer", "cert_subject", "http_title"],
    },

    "scythe": {
        "slug": "scythe",
        "name": "SCYTHE",
        "short": "SCYTHE",
        "description": "SCYTHE adversary emulation platform infrastructure",
        "color": "#95a5a6",
        "category": "c2",
        "crawl_files": False,
        "shodan_queries": [
            'http.html:"SCYTHE"',
            'ssl.cert.issuer.o:"SCYTHE"',
        ],
        "metadata_fields": ["jarm", "ja3s", "ja4s", "ja4x", "cert_serial", "cert_issuer", "cert_subject"],
    },

    # -----------------------------------------------------------------------
    # Additional C2s / RATs (populated from C2-Tracker feeds)
    # -----------------------------------------------------------------------
    "caldera": {
        "slug": "caldera", "name": "MITRE CALDERA", "short": "CALDERA",
        "description": "MITRE CALDERA adversary emulation platform",
        "color": "#e91e63", "category": "c2", "crawl_files": False,
        "shodan_queries": ['http.title:"CALDERA"'],
        "metadata_fields": ["jarm", "ja3s", "ja4s", "ja4x", "cert_issuer", "cert_subject", "http_title"],
    },
    "villain": {
        "slug": "villain", "name": "Villain", "short": "Villain",
        "description": "Villain C2 framework for Windows/Linux",
        "color": "#673ab7", "category": "c2", "crawl_files": False,
        "shodan_queries": ['http.html:"Villain"'],
        "metadata_fields": ["jarm", "ja3s", "ja4s", "ja4x", "cert_issuer", "cert_subject", "http_title"],
    },
    "viper": {
        "slug": "viper", "name": "Viper", "short": "Viper",
        "description": "Viper graphical C2 platform",
        "color": "#4caf50", "category": "c2", "crawl_files": False,
        "shodan_queries": ['http.title:"Viper"'],
        "metadata_fields": ["jarm", "ja3s", "ja4s", "ja4x", "cert_issuer", "cert_subject", "http_title"],
    },
    "supershell": {
        "slug": "supershell", "name": "SuperShell", "short": "SShell",
        "description": "SuperShell web-based C2 framework",
        "color": "#00bcd4", "category": "c2", "crawl_files": False,
        "shodan_queries": ['http.title:"SuperShell"'],
        "metadata_fields": ["jarm", "ja3s", "ja4s", "ja4x", "cert_issuer", "cert_subject", "http_title"],
    },
    "panda": {
        "slug": "panda", "name": "PANDA C2", "short": "PANDA",
        "description": "PANDA command and control framework",
        "color": "#ff5722", "category": "c2", "crawl_files": False,
        "shodan_queries": [],
        "metadata_fields": ["jarm", "ja3s", "ja4s", "ja4x", "cert_issuer", "cert_subject"],
    },
    "quasarrat": {
        "slug": "quasarrat", "name": "Quasar RAT", "short": "Quasar",
        "description": "Quasar open-source remote administration tool",
        "color": "#795548", "category": "c2", "crawl_files": False,
        "shodan_queries": [],
        "metadata_fields": ["jarm", "ja3s", "ja4s", "ja4x", "cert_issuer", "cert_subject"],
    },
    "asyncrat": {
        "slug": "asyncrat", "name": "AsyncRAT", "short": "Async",
        "description": "AsyncRAT open-source remote access trojan",
        "color": "#607d8b", "category": "c2", "crawl_files": False,
        "shodan_queries": [],
        "metadata_fields": ["jarm", "ja3s", "ja4s", "ja4x", "cert_issuer", "cert_subject"],
    },
    "dcrat": {
        "slug": "dcrat", "name": "DcRAT", "short": "DcRAT",
        "description": "DcRAT (Dark Crystal RAT) C2 infrastructure",
        "color": "#9c27b0", "category": "c2", "crawl_files": False,
        "shodan_queries": [],
        "metadata_fields": ["jarm", "ja3s", "ja4s", "ja4x", "cert_issuer", "cert_subject"],
    },
    "remcos": {
        "slug": "remcos", "name": "Remcos RAT", "short": "Remcos",
        "description": "Remcos remote control and surveillance software",
        "color": "#f44336", "category": "c2", "crawl_files": False,
        "shodan_queries": [],
        "metadata_fields": ["jarm", "ja3s", "ja4s", "ja4x", "cert_issuer", "cert_subject"],
    },
    "njrat": {
        "slug": "njrat", "name": "njRAT", "short": "njRAT",
        "description": "njRAT (Bladabindi) remote access trojan",
        "color": "#ff9800", "category": "c2", "crawl_files": False,
        "shodan_queries": [],
        "metadata_fields": ["jarm", "ja3s", "ja4s", "ja4x", "cert_issuer", "cert_subject"],
    },
    "shadowpad": {
        "slug": "shadowpad", "name": "ShadowPad", "short": "ShadowPad",
        "description": "ShadowPad modular backdoor platform",
        "color": "#263238", "category": "c2", "crawl_files": False,
        "shodan_queries": [],
        "metadata_fields": ["jarm", "ja3s", "ja4s", "ja4x", "cert_issuer", "cert_subject"],
    },
    "vshell": {
        "slug": "vshell", "name": "Vshell", "short": "Vshell",
        "description": "Vshell C2 framework",
        "color": "#009688", "category": "c2", "crawl_files": False,
        "shodan_queries": [],
        "metadata_fields": ["jarm", "ja3s", "ja4s", "ja4x", "cert_issuer", "cert_subject"],
    },
    "redguard": {
        "slug": "redguard", "name": "RedGuard", "short": "RedGuard",
        "description": "RedGuard C2 front flow control / traffic redirector",
        "color": "#b71c1c", "category": "c2", "crawl_files": False,
        "shodan_queries": [],
        "metadata_fields": ["jarm", "ja3s", "ja4s", "ja4x", "cert_issuer", "cert_subject"],
    },

    # -----------------------------------------------------------------------
    # AitM / Phishing Proxy
    # -----------------------------------------------------------------------
    "evilginx": {
        "slug": "evilginx",
        "name": "Evilginx",
        "short": "Evilginx",
        "description": "Evilginx Go-based AitM phishing proxy — credential and session-cookie harvester",
        "color": "#ff1744",
        "category": "phishing",
        "crawl_files": False,
        "shodan_queries": [
            # Evilginx default nginx config patterns
            'http.title:"Microsoft" ssl.cert.issuer.cn:"Let\'s Encrypt" -org:"Microsoft"',
            'http.title:"Sign in" ssl.cert.subject.cn:"login" -org:"Microsoft" -org:"Google"',
            # Typosquat patterns for Microsoft auth
            'ssl.cert.subject.cn:"microsoftonline" -org:"Microsoft"',
            'ssl.cert.subject.cn:"outlook" ssl.cert.issuer.cn:"R3" -org:"Microsoft"',
            # Star Blizzard / Callisto patterns
            'ssl.cert.subject.cn:"azure" -org:"Microsoft" ssl.cert.issuer.cn:"R3"',
            'ssl.cert.subject.cn:"entra" -org:"Microsoft"',
        ],
        "censys_queries": [
            'services.tls.certificates.leaf_data.subject.common_name: /.*microsoftonline.*/ and not autonomous_system.name: "MICROSOFT"',
            'services.tls.certificates.leaf_data.subject.common_name: /.*azure.*protect.*/',
        ],
        "metadata_fields": ["jarm", "ja3s", "ja4s", "ja4x", "cert_serial", "cert_issuer", "cert_subject", "http_title", "phishlet_target"],
    },

    "modlishka": {
        "slug": "modlishka",
        "name": "Modlishka",
        "short": "Modlishka",
        "description": "Modlishka Go-based reverse-proxy AitM phishing framework (drk1wi) — Universal 2FA bypass and credential capture",
        "color": "#ff5252",
        "category": "phishing",
        "crawl_files": False,
        "shodan_queries": [
            # Brand-impersonating Let's Encrypt certs on non-vendor ASNs (same pool as evilginx)
            'ssl.cert.subject.cn:"microsoftonline" -org:"Microsoft"',
            'ssl.cert.subject.cn:"login" ssl.cert.issuer.cn:"R3" -org:"Microsoft" -org:"Google"',
            'ssl.cert.subject.cn:"accounts" -org:"Google" ssl.cert.issuer.cn:"R3"',
            'ssl.cert.subject.cn:"okta" -org:"Okta" ssl.cert.issuer.cn:"R3"',
        ],
        "censys_queries": [
            'services.tls.certificates.leaf_data.subject.common_name: /.*login.*/ and services.tls.certificates.leaf_data.issuer.common_name: "R3" and not autonomous_system.name: "MICROSOFT"',
            'services.tls.certificates.leaf_data.subject.common_name: /.*accounts.*/ and not autonomous_system.name: "GOOGLE"',
        ],
        "metadata_fields": ["jarm", "ja3s", "ja4s", "ja4x", "cert_serial", "cert_issuer", "cert_subject", "http_title", "phishlet_target"],
    },

    # -----------------------------------------------------------------------
    # DNS C2
    # -----------------------------------------------------------------------
    "dnsc2": {
        "slug": "dnsc2",
        "name": "DNS C2 / Tunneling",
        "short": "DNS C2",
        "description": "DNS-based command and control and data exfiltration (Solorigate/SUNBURST-style, DNScat2, Iodine, DNSTT)",
        "color": "#00e5ff",
        "category": "c2",
        "crawl_files": False,
        "shodan_queries": [],
        "metadata_fields": ["dns_tool", "tunnel_domain", "record_types", "entropy_score"],
    },

    # -----------------------------------------------------------------------
    # OAST
    # -----------------------------------------------------------------------
    "oast": {
        "slug": "oast",
        "name": "OAST / Interactsh",
        "short": "OAST",
        "description": "Out-of-band testing infrastructure (Nuclei/Interactsh, Burp Collaborator)",
        "color": "#ff6600",
        "category": "oast",
        "crawl_files": False,
        "shodan_queries": [
            'http.html:"interactsh-server"',
            'http.title:"Interactsh Server"',
            'ssl.cert.subject.cn:"interact.sh"',
        ],
        "metadata_fields": ["jarm", "ja3s", "ja4s", "ja4x", "cert_serial", "cert_issuer", "cert_subject", "http_title"],
    },

    # -----------------------------------------------------------------------
    # Webhooks
    # -----------------------------------------------------------------------
    "webhooks": {
        "slug": "webhooks",
        "name": "Webhook Abuse",
        "short": "Webhooks",
        "description": "Abuse of webhook relay services for C2 or exfiltration",
        "color": "#ff33cc",
        "category": "webhook",
        "crawl_files": False,
        "shodan_queries": [
            'http.title:"Webhook.site"',
            'http.html:"requestbin"',
            'http.html:"pipedream"',
        ],
        "metadata_fields": ["jarm", "ja3s", "ja4s", "ja4x", "cert_serial", "cert_issuer", "cert_subject", "http_title"],
    },
}


# ---------------------------------------------------------------------------
# Censys query mappings (Censys Search 2.0 syntax)
# ---------------------------------------------------------------------------
_CENSYS_QUERIES = {
    "covenant": [
        'services.http.response.html_title: "Covenant"',
        'services.http.response.body: "_content/Covenant"',
    ],
    "empire": [
        'services.http.response.html_title: "Starkiller"',
    ],
    "mythic": [
        'services.http.response.html_title: "Mythic"',
        'services.http.response.body: "mythic-react"',
    ],
    "havoc": [
        'services.tls.certificates.leaf_data.issuer.common_name: "Havoc"',
    ],
    # bruteratel and nighthawk: previous JARM-only queries removed (too broad).
    # Need real signatures — see modules.py TODOs.
    "poshc2": [
        'services.tls.certificates.leaf_data.subject.common_name: "P18055077"',
        'services.http.response.body: "PoshC2"',
    ],
    "merlin": [
        'services.tls.certificates.leaf_data.issuer.common_name: "Merlin"',
    ],
    "silenttrinity": [
        'services.tls.certificates.leaf_data.issuer.common_name: "SilentTrinity"',
    ],
    "fudgec2": [
        'services.http.response.html_title: "FudgeC2"',
    ],
    "godoh": [
        'services.http.response.body: "godoh"',
    ],
    "powerhub": [
        'services.http.response.html_title: "PowerHub"',
    ],
    "ninja": [
        'services.http.response.html_title: "Ninja C2"',
    ],
    "scythe": [
        'services.tls.certificates.leaf_data.issuer.organization: "SCYTHE"',
    ],
    "oast": [
        'services.http.response.body: "interactsh-server"',
        'services.tls.certificates.leaf_data.subject.common_name: "interact.sh"',
    ],
    "webhooks": [
        'services.http.response.html_title: "Webhook.site"',
    ],
}

# Patch censys_queries into modules that don't have them yet
for _slug, _queries in _CENSYS_QUERIES.items():
    if _slug in MODULES and "censys_queries" not in MODULES[_slug]:
        MODULES[_slug]["censys_queries"] = _queries

# Ensure every module has the key (empty list as fallback)
for _m in MODULES.values():
    _m.setdefault("censys_queries", [])


def get_module(slug):
    """Look up a module by slug, or None."""
    return MODULES.get(slug)


def get_all_modules():
    """Return all modules as a list sorted by category then name."""
    return sorted(MODULES.values(), key=lambda m: (m["category"], m["name"]))


def get_modules_by_category():
    """Return modules grouped by category."""
    groups = {}
    for m in get_all_modules():
        groups.setdefault(m["category"], []).append(m)
    return groups
