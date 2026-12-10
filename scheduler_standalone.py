"""Standalone scheduler — runs weekly scans and enrichment without the web UI."""

import logging
import signal
import sys
import time

from apscheduler.schedulers.background import BackgroundScheduler

from config import SCAN_DAY_OF_WEEK, SCAN_HOUR
from scanner import run_full_scan
from enrichment import enrich_all_unenriched
from ingest_c2tracker import ingest as ingest_c2tracker
from c2_probe import probe_all_c2_modules
from beacon_extract import extract_all_cs_configs
from ct_monitor import monitor_ct_logs
from dns_c2_monitor import monitor as dns_c2_monitor
from ingest_evilginx import ingest as ingest_evilginx
from geoip_lookup import refresh_geoip_db
from models import init_db

log = logging.getLogger(__name__)


def main():
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )

    init_db()

    scheduler = BackgroundScheduler()
    scheduler.add_job(
        run_full_scan,
        "cron",
        day_of_week=SCAN_DAY_OF_WEEK,
        hour=SCAN_HOUR,
        id="weekly_scan",
        name="Weekly scan (all modules)",
        misfire_grace_time=3600,
    )
    # C2-Tracker feed ingest — every 6 hours
    scheduler.add_job(
        ingest_c2tracker,
        "interval",
        hours=6,
        id="c2tracker_ingest",
        name="Ingest C2-Tracker feeds",
        misfire_grace_time=3600,
    )
    # C2 probing via Tor — every 12 hours
    scheduler.add_job(
        probe_all_c2_modules,
        "interval",
        hours=12,
        id="c2_probe",
        name="Probe C2 servers via Tor for metadata and files",
        misfire_grace_time=3600,
    )
    # Beacon config extraction — after each probe cycle
    scheduler.add_job(
        extract_all_cs_configs,
        "interval",
        hours=13,  # slightly offset from probe (12h)
        id="beacon_extract",
        name="Extract beacon configs from CS stagers",
        misfire_grace_time=3600,
    )
    # Evilginx/phishing feed ingest — every 6 hours
    scheduler.add_job(
        ingest_evilginx,
        "interval",
        hours=6,
        id="evilginx_ingest",
        name="Ingest phishing feeds for evilginx module",
        misfire_grace_time=3600,
    )
    # CT log monitoring — every 6 hours
    scheduler.add_job(
        lambda: monitor_ct_logs(hours_back=6),
        "interval",
        hours=6,
        id="ct_monitor",
        name="Monitor CT logs for phishing certs",
        misfire_grace_time=3600,
    )
    # DNS C2 monitoring — every 12 hours
    scheduler.add_job(
        dns_c2_monitor,
        "interval",
        hours=12,
        id="dns_c2_monitor",
        name="Monitor for DNS C2 tunneling infrastructure",
        misfire_grace_time=3600,
    )
    # GeoIP database refresh — weekly
    scheduler.add_job(
        refresh_geoip_db,
        "cron",
        day_of_week="mon",
        hour=0,
        id="geoip_refresh",
        name="Refresh GeoLite2 database",
        misfire_grace_time=86400,
    )
    # Enrichment backfill — after weekly scan
    scheduler.add_job(
        enrich_all_unenriched,
        "cron",
        day_of_week=SCAN_DAY_OF_WEEK,
        hour=SCAN_HOUR + 2,
        id="enrichment_backfill",
        name="Backfill threat intel for unenriched indicators",
        misfire_grace_time=3600,
    )
    scheduler.start()
    log.info("Scheduler started — Shodan scans every %s at %02d:00, C2-Tracker ingest every 6h, enrichment at %02d:00",
             SCAN_DAY_OF_WEEK, SCAN_HOUR, SCAN_HOUR + 2)

    def shutdown(signum, frame):
        log.info("Shutting down scheduler...")
        scheduler.shutdown()
        sys.exit(0)

    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)

    while True:
        time.sleep(60)


if __name__ == "__main__":
    main()
