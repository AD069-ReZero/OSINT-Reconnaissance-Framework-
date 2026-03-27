#!/usr/bin/env python3
"""
OSINT Reconnaissance Tool
Author: Security Portfolio Project
Description: Automated domain/infrastructure reconnaissance using public sources.
Usage: python osint_recon.py -t example.com [options]
"""

import argparse
import json
import sys
import os
from datetime import datetime

from modules.whois_recon import WhoisRecon
from modules.dns_recon import DNSRecon
from modules.subdomain_enum import SubdomainEnum
from modules.shodan_recon import ShodanRecon
from modules.reporter import Reporter
from modules.html_reporter import HTMLReporter
from utils.banner import print_banner
from utils.logger import get_logger

logger = get_logger(__name__)


def clean_target(target: str) -> str:
    """Strip http/https and trailing slashes so users can paste full URLs."""
    from urllib.parse import urlparse
    target = target.strip()
    if target.startswith("http://") or target.startswith("https://"):
        parsed = urlparse(target)
        target = parsed.netloc
    return target.rstrip("/")


def parse_args():
    parser = argparse.ArgumentParser(
        description="OSINT Reconnaissance Framework - For authorized testing only",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python osint_recon.py -t example.com
  python osint_recon.py -t https://example.com   (URL auto-stripped to domain)
  python osint_recon.py -t example.com --shodan-key YOUR_KEY --full
  python osint_recon.py -t example.com --modules whois dns subdomain
  python osint_recon.py -t example.com --output results/report.json
        """
    )
    parser.add_argument("-t", "--target", required=True, help="Target domain or full URL (e.g. example.com or https://example.com)")
    parser.add_argument("--modules", nargs="+",
                        choices=["whois", "dns", "subdomain", "shodan"],
                        default=["whois", "dns", "subdomain"],
                        help="Modules to run (default: whois dns subdomain)")
    parser.add_argument("--full", action="store_true",
                        help="Run all modules including Shodan")
    parser.add_argument("--shodan-key", default=os.getenv("SHODAN_API_KEY"),
                        help="Shodan API key (or set SHODAN_API_KEY env var)")
    parser.add_argument("--wordlist", default=None,
                        help="Custom wordlist for subdomain enumeration")
    parser.add_argument("--output", default=None,
                        help="Output file path (JSON). Default: auto-generated in ./results/")
    parser.add_argument("--format", choices=["json", "text", "both"], default="both",
                        help="Output format (default: both)")
    parser.add_argument("--no-html", action="store_true",
                        help="Skip HTML report generation")
    parser.add_argument("--threads", type=int, default=20,
                        help="Threads for subdomain enumeration (default: 20)")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="Verbose output")
    return parser.parse_args()


def confirm_authorization(target: str) -> bool:
    """Ethical safeguard: confirm user has authorization to test this target."""
    print(f"\n{'='*60}")
    print("  ⚠️  AUTHORIZATION CHECK")
    print(f"{'='*60}")
    print(f"  Target: {target}")
    print("\n  This tool performs reconnaissance on the specified target.")
    print("  Only run against domains/systems you own or have explicit")
    print("  written permission to test.\n")
    response = input("  Do you have authorization to test this target? [y/N]: ")
    return response.strip().lower() == "y"


def run_modules(args, results: dict) -> dict:
    modules_to_run = args.modules if not args.full else ["whois", "dns", "subdomain", "shodan"]

    # --- WHOIS ---
    if "whois" in modules_to_run:
        print("\n[*] Running WHOIS reconnaissance...")
        try:
            whois_recon = WhoisRecon(args.target, verbose=args.verbose)
            results["whois"] = whois_recon.run()
            print(f"    ✓ WHOIS data collected")
        except Exception as e:
            logger.error(f"WHOIS module error: {e}")
            results["whois"] = {"error": str(e)}

    # --- DNS ---
    if "dns" in modules_to_run:
        print("\n[*] Running DNS reconnaissance...")
        try:
            dns_recon = DNSRecon(args.target, verbose=args.verbose)
            results["dns"] = dns_recon.run()
            record_count = sum(len(v) for v in results["dns"].get("records", {}).values())
            print(f"    ✓ {record_count} DNS records found")
        except Exception as e:
            logger.error(f"DNS module error: {e}")
            results["dns"] = {"error": str(e)}

    # --- SUBDOMAIN ENUMERATION ---
    if "subdomain" in modules_to_run:
        print("\n[*] Running subdomain enumeration...")
        try:
            sub_enum = SubdomainEnum(
                args.target,
                wordlist=args.wordlist,
                threads=args.threads,
                verbose=args.verbose
            )
            results["subdomains"] = sub_enum.run()
            count = len(results["subdomains"].get("found", []))
            print(f"    ✓ {count} subdomains discovered")
        except Exception as e:
            logger.error(f"Subdomain module error: {e}")
            results["subdomains"] = {"error": str(e)}

    # --- SHODAN ---
    if "shodan" in modules_to_run:
        print("\n[*] Running Shodan infrastructure discovery...")
        if not args.shodan_key:
            print("    ⚠  No Shodan API key provided. Skipping. Use --shodan-key or SHODAN_API_KEY env var.")
            results["shodan"] = {"error": "No API key provided"}
        else:
            try:
                shodan_recon = ShodanRecon(args.target, args.shodan_key, verbose=args.verbose)
                results["shodan"] = shodan_recon.run()
                host_count = len(results["shodan"].get("hosts", []))
                print(f"    ✓ {host_count} hosts found on Shodan")
            except Exception as e:
                logger.error(f"Shodan module error: {e}")
                results["shodan"] = {"error": str(e)}

    return results


def main():
    print_banner()
    args = parse_args()

    # Strip http/https if user passed a full URL
    args.target = clean_target(args.target)
    if args.target:
        print(f"  [i] Target resolved to: {args.target}")

    # Ethical authorization check
    if not confirm_authorization(args.target):
        print("\n  Aborted. Only test systems you are authorized to test.\n")
        sys.exit(0)

    print(f"\n{'='*60}")
    print(f"  Target  : {args.target}")
    print(f"  Started : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"  Modules : {', '.join(args.modules if not args.full else ['whois','dns','subdomain','shodan'])}")
    print(f"{'='*60}")

    results = {
        "meta": {
            "target": args.target,
            "scan_time": datetime.now().isoformat(),
            "modules_run": args.modules if not args.full else ["whois", "dns", "subdomain", "shodan"]
        }
    }

    # Run selected modules
    results = run_modules(args, results)

    # Generate report
    print("\n[*] Generating report...")
    reporter = Reporter(args.target, results, output_path=args.output)

    if args.format in ("json", "both"):
        json_path = reporter.save_json()
        print(f"    ✓ JSON report: {json_path}")

    if args.format in ("text", "both"):
        reporter.print_summary()

    if not args.no_html:
        html_reporter = HTMLReporter(args.target, results)
        html_path = html_reporter.generate()
        print(f"    ✓ HTML report: {html_path}")

    print(f"\n{'='*60}")
    print("  ✅  Reconnaissance complete.")
    print(f"{'='*60}\n")


if __name__ == "__main__":
    main()
