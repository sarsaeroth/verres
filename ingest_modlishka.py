#!/usr/bin/env python3
"""Ingest Modlishka AitM phishing candidates from public feeds.

Same brand-targeted phishing feeds as ingest_evilginx (OpenPhish, PhishTank,
CT logs) — the feeds don't pre-classify which kit a host runs, so we ingest
under the 'modlishka' module slug. The c2_probe fingerprint loop runs both
Evilginx and Modlishka detectors against each candidate and records
kit-specific confidence levels in host metadata.
"""

import logging
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))

from ingest_evilginx import ingest as _ingest_aitm

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s: %(message)s")


def ingest():
    return _ingest_aitm(module="modlishka")


if __name__ == "__main__":
    ingest()
