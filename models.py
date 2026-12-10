import sqlite3
import os
from contextlib import contextmanager
from config import DATABASE_PATH

SCHEMA = """
CREATE TABLE IF NOT EXISTS hosts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip TEXT NOT NULL,
    port INTEGER NOT NULL,
    module TEXT NOT NULL DEFAULT 'opendir',
    first_seen TEXT NOT NULL DEFAULT (datetime('now')),
    last_seen TEXT NOT NULL DEFAULT (datetime('now')),
    banner TEXT,
    UNIQUE(ip, port, module)
);

CREATE TABLE IF NOT EXISTS host_metadata (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    key TEXT NOT NULL,
    value TEXT,
    UNIQUE(host_id, key)
);

CREATE TABLE IF NOT EXISTS files (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sha256 TEXT NOT NULL,
    md5 TEXT NOT NULL,
    sha1 TEXT NOT NULL,
    filename TEXT NOT NULL,
    filesize INTEGER NOT NULL,
    content_type TEXT,
    first_seen TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE(sha256)
);

CREATE TABLE IF NOT EXISTS host_files (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id INTEGER NOT NULL REFERENCES hosts(id),
    file_id INTEGER NOT NULL REFERENCES files(id),
    remote_path TEXT NOT NULL,
    first_seen TEXT NOT NULL DEFAULT (datetime('now')),
    last_seen TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE(host_id, file_id, remote_path)
);

CREATE INDEX IF NOT EXISTS idx_files_sha256 ON files(sha256);
CREATE INDEX IF NOT EXISTS idx_files_md5 ON files(md5);
CREATE INDEX IF NOT EXISTS idx_hosts_ip ON hosts(ip);
CREATE INDEX IF NOT EXISTS idx_hosts_module ON hosts(module);
CREATE INDEX IF NOT EXISTS idx_host_metadata_host ON host_metadata(host_id);
CREATE INDEX IF NOT EXISTS idx_host_files_host ON host_files(host_id);
CREATE INDEX IF NOT EXISTS idx_host_files_file ON host_files(file_id);

CREATE TABLE IF NOT EXISTS threat_intel (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    indicator_type TEXT NOT NULL,
    indicator_value TEXT NOT NULL,
    source TEXT NOT NULL,
    threat_actor TEXT,
    malware_family TEXT,
    confidence INTEGER,
    severity TEXT,
    description TEXT,
    tags TEXT,
    raw_response TEXT,
    first_seen TEXT NOT NULL DEFAULT (datetime('now')),
    last_checked TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE(indicator_value, source)
);

CREATE TABLE IF NOT EXISTS enrichment_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    indicator_type TEXT NOT NULL,
    indicator_value TEXT NOT NULL,
    source TEXT NOT NULL,
    status TEXT NOT NULL,
    error_message TEXT,
    checked_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_threat_intel_indicator ON threat_intel(indicator_value);
CREATE INDEX IF NOT EXISTS idx_threat_intel_actor ON threat_intel(threat_actor);
CREATE INDEX IF NOT EXISTS idx_enrichment_log_indicator ON enrichment_log(indicator_value);
"""


def init_db():
    """Initialize the database and create tables, migrating if needed."""
    os.makedirs(os.path.dirname(DATABASE_PATH) or ".", exist_ok=True)
    with get_db() as db:
        # Check if migration is needed (old schema has no module column)
        cols = [r[1] for r in db.execute("PRAGMA table_info(hosts)").fetchall()]
        if "module" not in cols and "ip" in cols:
            _migrate_add_module(db)
        db.executescript(SCHEMA)


def _migrate_add_module(db):
    """Migrate hosts table to add module column and new unique constraint.

    SQLite can't alter unique constraints, so we recreate the table.
    """
    db.executescript("""
        ALTER TABLE hosts RENAME TO _hosts_old;

        CREATE TABLE hosts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip TEXT NOT NULL,
            port INTEGER NOT NULL,
            module TEXT NOT NULL DEFAULT 'opendir',
            first_seen TEXT NOT NULL DEFAULT (datetime('now')),
            last_seen TEXT NOT NULL DEFAULT (datetime('now')),
            banner TEXT,
            UNIQUE(ip, port, module)
        );

        INSERT INTO hosts (id, ip, port, module, first_seen, last_seen, banner)
            SELECT id, ip, port, 'opendir', first_seen, last_seen, banner FROM _hosts_old;

        DROP TABLE _hosts_old;
    """)


@contextmanager
def get_db():
    """Get a database connection as a context manager."""
    conn = sqlite3.connect(DATABASE_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def upsert_host(ip, port, banner=None, module="opendir"):
    """Insert or update a host, returning its id."""
    with get_db() as db:
        db.execute(
            """INSERT INTO hosts (ip, port, banner, module)
               VALUES (?, ?, ?, ?)
               ON CONFLICT(ip, port, module) DO UPDATE SET
                 last_seen = datetime('now'),
                 banner = COALESCE(excluded.banner, banner)""",
            (ip, port, banner, module),
        )
        row = db.execute(
            "SELECT id FROM hosts WHERE ip = ? AND port = ? AND module = ?", (ip, port, module)
        ).fetchone()
        return row["id"]


def set_host_metadata(host_id, key, value):
    """Set a metadata key-value pair on a host."""
    with get_db() as db:
        db.execute(
            """INSERT INTO host_metadata (host_id, key, value)
               VALUES (?, ?, ?)
               ON CONFLICT(host_id, key) DO UPDATE SET value = excluded.value""",
            (host_id, key, value),
        )


def get_host_metadata(host_id):
    """Get all metadata for a host as a dict."""
    with get_db() as db:
        rows = db.execute(
            "SELECT key, value FROM host_metadata WHERE host_id = ?", (host_id,)
        ).fetchall()
        return {r["key"]: r["value"] for r in rows}


def upsert_file(sha256, md5, sha1, filename, filesize, content_type=None):
    """Insert a file record if it doesn't exist, returning its id."""
    with get_db() as db:
        db.execute(
            """INSERT INTO files (sha256, md5, sha1, filename, filesize, content_type)
               VALUES (?, ?, ?, ?, ?, ?)
               ON CONFLICT(sha256) DO NOTHING""",
            (sha256, md5, sha1, filename, filesize, content_type),
        )
        row = db.execute("SELECT id FROM files WHERE sha256 = ?", (sha256,)).fetchone()
        return row["id"]


def link_host_file(host_id, file_id, remote_path):
    """Link a file to a host with its remote path."""
    with get_db() as db:
        db.execute(
            """INSERT INTO host_files (host_id, file_id, remote_path)
               VALUES (?, ?, ?)
               ON CONFLICT(host_id, file_id, remote_path) DO UPDATE SET
                 last_seen = datetime('now')""",
            (host_id, file_id, remote_path),
        )


def search_by_ip(ip):
    """Find all files associated with an IP address."""
    with get_db() as db:
        return db.execute(
            """SELECT h.ip, h.port, f.sha256, f.md5, f.sha1,
                      f.filename, f.filesize, f.content_type,
                      hf.remote_path, hf.first_seen, hf.last_seen
               FROM host_files hf
               JOIN hosts h ON hf.host_id = h.id
               JOIN files f ON hf.file_id = f.id
               WHERE h.ip = ?
               ORDER BY hf.last_seen DESC""",
            (ip,),
        ).fetchall()


def search_by_hash(hash_value):
    """Find all hosts serving a file with the given hash (sha256, md5, or sha1)."""
    with get_db() as db:
        return db.execute(
            """SELECT h.ip, h.port, f.sha256, f.md5, f.sha1,
                      f.filename, f.filesize, f.content_type,
                      hf.remote_path, hf.first_seen, hf.last_seen
               FROM host_files hf
               JOIN hosts h ON hf.host_id = h.id
               JOIN files f ON hf.file_id = f.id
               WHERE f.sha256 = ? OR f.md5 = ? OR f.sha1 = ?
               ORDER BY hf.last_seen DESC""",
            (hash_value, hash_value, hash_value),
        ).fetchall()


_FP_VERDICTS_SQL = "('likely_false_positive','suspected_false_positive','false_positive')"

# A host counts as FP-and-hidden only when it has an FP verdict AND no
# framework-specific positive match. Indicators / beacon_watermark survive
# the filter so any real evidence is kept regardless of feed-side judgment.
_FP_HIDDEN_SUBQUERY = f"""
  SELECT host_id FROM host_metadata
  WHERE key='feed_verdict' AND value IN {_FP_VERDICTS_SQL}
  AND host_id NOT IN (
    SELECT host_id FROM host_metadata
    WHERE key LIKE '%_indicators' OR key='beacon_watermark'
  )
"""


def get_stats(module=None):
    """Get summary statistics, optionally filtered by module.

    Excludes hosts that are feed-flagged FP AND have no framework match.
    A positive indicator overrides the FP verdict.
    """
    with get_db() as db:
        if module:
            hosts = db.execute(
                f"""SELECT COUNT(*) as c FROM hosts
                   WHERE module = ? AND id IN (
                       SELECT host_id FROM host_metadata
                       WHERE key IN ('cert_sha256', 'live_paths', 'http_server', 'tls_cipher', 'phish_domain', 'tunnel_domain')
                       UNION SELECT host_id FROM host_files
                   )
                   AND id NOT IN ({_FP_HIDDEN_SUBQUERY})""", (module,)
            ).fetchone()["c"]
            # Files linked to hosts in this module
            files = db.execute(
                """SELECT COUNT(DISTINCT f.id) as c FROM files f
                   JOIN host_files hf ON f.id = hf.file_id
                   JOIN hosts h ON hf.host_id = h.id
                   WHERE h.module = ?""", (module,)
            ).fetchone()["c"]
            links = db.execute(
                """SELECT COUNT(*) as c FROM host_files hf
                   JOIN hosts h ON hf.host_id = h.id
                   WHERE h.module = ?""", (module,)
            ).fetchone()["c"]
        else:
            hosts = db.execute("SELECT COUNT(*) as c FROM hosts").fetchone()["c"]
            files = db.execute("SELECT COUNT(*) as c FROM files").fetchone()["c"]
            links = db.execute("SELECT COUNT(*) as c FROM host_files").fetchone()["c"]
        return {"hosts": hosts, "unique_files": files, "host_file_links": links}


def get_module_counts():
    """Get host count per module, only counting hosts with meaningful data.

    Excludes hosts that are feed-flagged FP AND have no framework match.
    """
    with get_db() as db:
        rows = db.execute(
            f"""SELECT module, COUNT(*) as count FROM hosts
               WHERE id IN (
                   SELECT host_id FROM host_metadata
                   WHERE key IN ('cert_sha256', 'live_paths', 'http_server', 'tls_cipher', 'phish_domain', 'tunnel_domain')
                   UNION
                   SELECT host_id FROM host_files
               )
               AND id NOT IN ({_FP_HIDDEN_SUBQUERY})
               GROUP BY module ORDER BY count DESC"""
        ).fetchall()
        return {r["module"]: r["count"] for r in rows}


def get_file_by_hash(hash_value):
    """Look up a single file record by sha256, md5, or sha1."""
    with get_db() as db:
        return db.execute(
            """SELECT id, sha256, md5, sha1, filename, filesize, content_type, first_seen
               FROM files
               WHERE sha256 = ? OR md5 = ? OR sha1 = ?""",
            (hash_value, hash_value, hash_value),
        ).fetchone()


def get_host_by_ip(ip):
    """Look up host records for an IP."""
    with get_db() as db:
        return db.execute(
            "SELECT id, ip, port, first_seen, last_seen, banner FROM hosts WHERE ip = ?",
            (ip,),
        ).fetchall()


def get_files_for_host_id(host_id):
    """Get all files linked to a host id."""
    with get_db() as db:
        return db.execute(
            """SELECT f.sha256, f.md5, f.sha1, f.filename, f.filesize, f.content_type,
                      hf.remote_path, hf.first_seen, hf.last_seen
               FROM host_files hf
               JOIN files f ON hf.file_id = f.id
               WHERE hf.host_id = ?
               ORDER BY hf.last_seen DESC""",
            (host_id,),
        ).fetchall()


def get_hosts_for_file_hash(hash_value):
    """Get all hosts that served a file with the given hash."""
    with get_db() as db:
        return db.execute(
            """SELECT h.ip, h.port, h.first_seen as host_first_seen, h.last_seen as host_last_seen,
                      hf.remote_path, hf.first_seen, hf.last_seen
               FROM host_files hf
               JOIN hosts h ON hf.host_id = h.id
               JOIN files f ON hf.file_id = f.id
               WHERE f.sha256 = ? OR f.md5 = ? OR f.sha1 = ?
               ORDER BY hf.last_seen DESC""",
            (hash_value, hash_value, hash_value),
        ).fetchall()


def get_recent_hosts(limit=50, module=None):
    """Get recently seen hosts, optionally filtered by module.

    For module views, only returns hosts with meaningful probe data
    (TLS cert, files, live paths, or server header) — not just geo/last_probed.
    """
    with get_db() as db:
        if module:
            return db.execute(
                """SELECT ip, port, module, last_seen, banner,
                          (SELECT COUNT(*) FROM host_files WHERE host_id = hosts.id) as file_count
                   FROM hosts
                   WHERE module = ?
                     AND id IN (
                         SELECT host_id FROM host_metadata
                         WHERE key IN ('cert_sha256', 'live_paths', 'http_server', 'tls_cipher', 'phish_domain', 'tunnel_domain')
                         UNION
                         SELECT host_id FROM host_files
                     )
                   ORDER BY last_seen DESC LIMIT ?""",
                (module, limit),
            ).fetchall()
        else:
            return db.execute(
                """SELECT ip, port, module, last_seen, banner,
                          (SELECT COUNT(*) FROM host_files WHERE host_id = hosts.id) as file_count
                   FROM hosts ORDER BY last_seen DESC LIMIT ?""",
                (limit,),
            ).fetchall()


def get_recent_files(limit=50, module=None):
    """Get recently indexed files, optionally filtered by module."""
    with get_db() as db:
        if module:
            return db.execute(
                """SELECT f.sha256, f.md5, f.filename, f.filesize, f.first_seen,
                          (SELECT COUNT(DISTINCT host_id) FROM host_files WHERE file_id = f.id) as host_count
                   FROM files f
                   WHERE f.id IN (
                       SELECT hf.file_id FROM host_files hf
                       JOIN hosts h ON hf.host_id = h.id WHERE h.module = ?
                   )
                   ORDER BY f.first_seen DESC LIMIT ?""",
                (module, limit),
            ).fetchall()
        else:
            return db.execute(
                """SELECT f.sha256, f.md5, f.filename, f.filesize, f.first_seen,
                          (SELECT COUNT(DISTINCT host_id) FROM host_files WHERE file_id = f.id) as host_count
                   FROM files f ORDER BY f.first_seen DESC LIMIT ?""",
                (limit,),
            ).fetchall()


# ---------------------------------------------------------------------------
# Threat intelligence enrichment
# ---------------------------------------------------------------------------

def upsert_threat_intel(indicator_type, indicator_value, source, **kwargs):
    """Insert or update a threat_intel record."""
    with get_db() as db:
        db.execute(
            """INSERT INTO threat_intel
                   (indicator_type, indicator_value, source,
                    threat_actor, malware_family, confidence, severity,
                    description, tags, raw_response)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(indicator_value, source) DO UPDATE SET
                    threat_actor = COALESCE(excluded.threat_actor, threat_actor),
                    malware_family = COALESCE(excluded.malware_family, malware_family),
                    confidence = COALESCE(excluded.confidence, confidence),
                    severity = COALESCE(excluded.severity, severity),
                    description = COALESCE(excluded.description, description),
                    tags = COALESCE(excluded.tags, tags),
                    raw_response = excluded.raw_response,
                    last_checked = datetime('now')""",
            (
                indicator_type,
                indicator_value,
                source,
                kwargs.get("threat_actor"),
                kwargs.get("malware_family"),
                kwargs.get("confidence"),
                kwargs.get("severity"),
                kwargs.get("description"),
                kwargs.get("tags"),
                kwargs.get("raw_response"),
            ),
        )


def log_enrichment(indicator_type, indicator_value, source, status, error_message=None):
    """Record an enrichment attempt."""
    with get_db() as db:
        db.execute(
            """INSERT INTO enrichment_log
                   (indicator_type, indicator_value, source, status, error_message)
               VALUES (?, ?, ?, ?, ?)""",
            (indicator_type, indicator_value, source, status, error_message),
        )


def get_threat_intel_for_indicator(indicator_value):
    """Return all threat_intel rows for an indicator."""
    with get_db() as db:
        return db.execute(
            """SELECT * FROM threat_intel
               WHERE indicator_value = ?
               ORDER BY confidence DESC""",
            (indicator_value,),
        ).fetchall()


def get_last_enrichment_time(indicator_value, source):
    """Return the most recent check time for an indicator+source, or None."""
    with get_db() as db:
        row = db.execute(
            """SELECT checked_at FROM enrichment_log
               WHERE indicator_value = ? AND source = ?
               ORDER BY checked_at DESC LIMIT 1""",
            (indicator_value, source),
        ).fetchone()
        return row["checked_at"] if row else None


def get_unenriched_ips(limit=100):
    """Return IPs that have never been enriched."""
    with get_db() as db:
        return db.execute(
            """SELECT DISTINCT ip FROM hosts
               WHERE ip NOT IN (SELECT DISTINCT indicator_value FROM enrichment_log WHERE indicator_type = 'ip')
               LIMIT ?""",
            (limit,),
        ).fetchall()


def get_unenriched_hashes(limit=100):
    """Return SHA256 hashes that have never been enriched."""
    with get_db() as db:
        return db.execute(
            """SELECT DISTINCT sha256 FROM files
               WHERE sha256 NOT IN (SELECT DISTINCT indicator_value FROM enrichment_log WHERE indicator_type = 'hash')
               LIMIT ?""",
            (limit,),
        ).fetchall()


def get_flagged_ips(ip_list):
    """Return set of IPs from ip_list that have threat_intel records."""
    if not ip_list:
        return set()
    with get_db() as db:
        placeholders = ",".join("?" for _ in ip_list)
        rows = db.execute(
            f"SELECT DISTINCT indicator_value FROM threat_intel WHERE indicator_value IN ({placeholders})",
            list(ip_list),
        ).fetchall()
        return {r["indicator_value"] for r in rows}


def get_flagged_hashes(hash_list):
    """Return set of hashes from hash_list that have threat_intel records."""
    if not hash_list:
        return set()
    with get_db() as db:
        placeholders = ",".join("?" for _ in hash_list)
        rows = db.execute(
            f"SELECT DISTINCT indicator_value FROM threat_intel WHERE indicator_value IN ({placeholders})",
            list(hash_list),
        ).fetchall()
        return {r["indicator_value"] for r in rows}


def get_threat_stats():
    """Threat intel summary statistics."""
    with get_db() as db:
        hits = db.execute("SELECT COUNT(DISTINCT indicator_value) as c FROM threat_intel").fetchone()["c"]
        actors = db.execute(
            "SELECT COUNT(DISTINCT threat_actor) as c FROM threat_intel WHERE threat_actor IS NOT NULL"
        ).fetchone()["c"]
        families = db.execute(
            "SELECT COUNT(DISTINCT malware_family) as c FROM threat_intel WHERE malware_family IS NOT NULL"
        ).fetchone()["c"]
        return {"flagged_iocs": hits, "threat_actors": actors, "malware_families": families}
