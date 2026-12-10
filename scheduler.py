"""Scheduler — runs weekly scans and the web UI together."""

import logging
import threading
from apscheduler.schedulers.background import BackgroundScheduler

from config import SCAN_DAY_OF_WEEK, SCAN_HOUR
from scanner import run_full_scan
from webapp import run_webapp
from models import init_db

log = logging.getLogger(__name__)


def main():
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )

    init_db()

    # Set up weekly scan
    scheduler = BackgroundScheduler()
    scheduler.add_job(
        run_full_scan,
        "cron",
        day_of_week=SCAN_DAY_OF_WEEK,
        hour=SCAN_HOUR,
        id="weekly_scan",
        name="Weekly open directory scan",
        misfire_grace_time=3600,
    )
    scheduler.start()
    log.info("Scheduler started — scans every %s at %02d:00", SCAN_DAY_OF_WEEK, SCAN_HOUR)

    # Run web UI on main thread
    run_webapp()


if __name__ == "__main__":
    main()
