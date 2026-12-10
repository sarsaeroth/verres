import os

# Shodan
SHODAN_API_KEY = os.environ.get("SHODAN_API_KEY", "")

# Shodan search query for open directories
# Common patterns: "Index of /", Apache/nginx directory listings
SHODAN_QUERY = 'http.title:"Index of /"'

# Maximum number of results per scan (per query)
SHODAN_MAX_RESULTS = 1000

# Censys
CENSYS_API_ID = os.environ.get("CENSYS_API_ID", "")
CENSYS_API_SECRET = os.environ.get("CENSYS_API_SECRET", "")
CENSYS_MAX_RESULTS = int(os.environ.get("CENSYS_MAX_RESULTS", "100"))

# Tor SOCKS5 proxy (default Tor Browser / tor service)
TOR_SOCKS_PROXY = os.environ.get("TOR_SOCKS_PROXY", "socks5h://127.0.0.1:9050")
# Tor control port, used to request a fresh circuit per probe (empty password =
# no auth; set it to match HashedControlPassword in your torrc)
TOR_CONTROL_PORT = int(os.environ.get("TOR_CONTROL_PORT", "9051"))
TOR_CONTROL_PASSWORD = os.environ.get("TOR_CONTROL_PASSWORD", "")

# Optional link back to your own site in the nav bar and footer
SITE_NAME = os.environ.get("SITE_NAME", "")
SITE_URL = os.environ.get("SITE_URL", "")

# Download settings
DOWNLOAD_DIR = os.environ.get("DOWNLOAD_DIR", os.path.join(os.path.dirname(__file__), "downloads"))
MAX_FILE_SIZE_MB = int(os.environ.get("MAX_FILE_SIZE_MB", "100"))
DOWNLOAD_TIMEOUT = int(os.environ.get("DOWNLOAD_TIMEOUT", "60"))

# Database
DATABASE_PATH = os.environ.get("DATABASE_PATH", os.path.join(os.path.dirname(__file__), "opendir_intel.db"))

# GeoIP
GEOIP_DB_PATH = os.environ.get("GEOIP_DB_PATH", os.path.join(os.path.dirname(__file__), "geoip", "GeoLite2-City.mmdb"))

# Flask
FLASK_HOST = os.environ.get("FLASK_HOST", "127.0.0.1")
FLASK_PORT = int(os.environ.get("FLASK_PORT", "5000"))

# Minimum free disk space — stop downloading when this threshold is reached (GB)
MIN_FREE_DISK_GB = float(os.environ.get("MIN_FREE_DISK_GB", "5"))

# Scheduler - run weekly by default (cron day_of_week)
SCAN_DAY_OF_WEEK = os.environ.get("SCAN_DAY_OF_WEEK", "sun")
SCAN_HOUR = int(os.environ.get("SCAN_HOUR", "2"))

# Threat Intel Enrichment
VIRUSTOTAL_API_KEY = os.environ.get("VIRUSTOTAL_API_KEY", "")
ABUSEIPDB_API_KEY = os.environ.get("ABUSEIPDB_API_KEY", "")
OTX_API_KEY = os.environ.get("OTX_API_KEY", "")
THREATFOX_API_KEY = os.environ.get("THREATFOX_API_KEY", "")
MALBAZAAR_API_KEY = os.environ.get("MALBAZAAR_API_KEY", "")
ENRICHMENT_ENABLED = os.environ.get("ENRICHMENT_ENABLED", "true").lower() == "true"
ENRICHMENT_CACHE_HOURS = int(os.environ.get("ENRICHMENT_CACHE_HOURS", "24"))
ENRICHMENT_ON_SCAN = os.environ.get("ENRICHMENT_ON_SCAN", "true").lower() == "true"
