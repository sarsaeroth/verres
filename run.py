#!/usr/bin/env python3
"""Entry point with CLI commands."""

import argparse
import logging
import sys

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)


def main():
    parser = argparse.ArgumentParser(description="Verres — Threat Intelligence Platform")
    sub = parser.add_subparsers(dest="command")

    scan_p = sub.add_parser("scan", help="Run scans (all modules or specific ones)")
    scan_p.add_argument("--module", "-m", nargs="*",
                        help="Module slug(s) to scan (default: all)")
    scan_p.add_argument("--max-results", type=int, default=None,
                        help="Max Shodan results per query")

    probe_p = sub.add_parser("probe", help="Probe C2 servers via Tor for metadata and files")
    probe_p.add_argument("--module", "-m", nargs="*",
                         help="Module slug(s) to probe (default: all C2 modules)")
    probe_p.add_argument("--limit", type=int, default=25,
                         help="Max hosts per module to probe")

    sub.add_parser("serve", help="Start the web UI only")
    sub.add_parser("daemon", help="Start web UI + weekly scheduled scans")
    sub.add_parser("initdb", help="Initialize the database")
    sub.add_parser("enrich", help="Run threat intel enrichment on all unenriched indicators")
    sub.add_parser("extract", help="Extract beacon configs from captured CS stagers")
    ct_p = sub.add_parser("ct-monitor", help="Monitor CT logs for phishing certs")
    ct_p.add_argument("--hours", type=int, default=168, help="Hours to look back (default 168 = 7 days)")
    sub.add_parser("dns-monitor", help="Monitor for DNS C2 tunneling infrastructure")

    list_p = sub.add_parser("modules", help="List all available modules")

    args = parser.parse_args()

    if args.command == "scan":
        from scanner import run_full_scan
        run_full_scan(module_slugs=args.module, max_results_per_query=args.max_results)

    elif args.command == "probe":
        import warnings
        warnings.filterwarnings("ignore", message="Unverified HTTPS request")
        from models import init_db
        init_db()
        if args.module:
            from c2_probe import probe_module_hosts
            for m in args.module:
                probe_module_hosts(m, limit=args.limit)
        else:
            from c2_probe import probe_all_c2_modules
            probe_all_c2_modules(limit_per_module=args.limit)

    elif args.command == "serve":
        from webapp import run_webapp
        run_webapp()

    elif args.command == "daemon":
        from scheduler import main as daemon_main
        daemon_main()

    elif args.command == "initdb":
        from models import init_db
        init_db()
        print("Database initialized.")

    elif args.command == "enrich":
        from models import init_db
        init_db()
        from enrichment import enrich_all_unenriched
        count = enrich_all_unenriched()
        print(f"Enriched {count} indicators.")

    elif args.command == "extract":
        from beacon_extract import extract_all_cs_configs
        count = extract_all_cs_configs()
        print(f"Extracted {count} beacon configs.")

    elif args.command == "ct-monitor":
        from ct_monitor import monitor_ct_logs
        count = monitor_ct_logs(hours_back=args.hours)
        print(f"CT monitor: {count} phishing hosts found.")

    elif args.command == "dns-monitor":
        from dns_c2_monitor import monitor
        count = monitor()
        print(f"DNS C2 monitor: {count} hosts found.")

    elif args.command == "modules":
        from modules import get_all_modules
        for m in get_all_modules():
            queries = len(m.get("shodan_queries", []))
            print(f"  {m['slug']:20s} {m['name']:25s} [{m['category']}] ({queries} queries)")

    else:
        parser.print_help()
        sys.exit(1)


if __name__ == "__main__":
    main()
