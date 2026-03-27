"""
Reporter Module
Aggregates results and generates JSON reports and terminal summaries.
"""

import json
import os
from datetime import datetime
from utils.logger import get_logger

logger = get_logger(__name__)


class Reporter:
    def __init__(self, target: str, results: dict, output_path: str = None):
        self.target = target
        self.results = results
        self.output_path = output_path or self._default_path()
        os.makedirs(os.path.dirname(self.output_path), exist_ok=True)

    def _default_path(self) -> str:
        import re
        # Remove any characters unsafe for filenames on Windows and Linux
        safe = re.sub(r'[\/:*?"<>|]', '_', self.target)
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        return os.path.join("results", f"{safe}_{ts}.json")

    def save_json(self) -> str:
        with open(self.output_path, "w") as f:
            json.dump(self.results, f, indent=2, default=str)
        return self.output_path

    def print_summary(self):
        r = self.results
        sep = "=" * 60

        print(f"\n{sep}")
        print(f"  OSINT RECONNAISSANCE REPORT")
        print(f"  Target : {self.target}")
        print(f"  Time   : {r['meta']['scan_time']}")
        print(sep)

        # WHOIS Summary
        if "whois" in r and "error" not in r["whois"]:
            w = r["whois"].get("domain_whois", {})
            ip = r["whois"].get("ip_info", {})
            print("\n  [WHOIS]")
            print(f"    Registrar   : {w.get('registrar', 'N/A')}")
            print(f"    Created     : {w.get('creation_date', 'N/A')}")
            print(f"    Expires     : {w.get('expiration_date', 'N/A')}")
            print(f"    Name Servers: {', '.join(w.get('name_servers') or ['N/A'])}")
            print(f"    IP          : {ip.get('ip', 'N/A')}")
            print(f"    ISP         : {ip.get('isp', 'N/A')}")
            print(f"    Hosting     : {ip.get('hosting', 'N/A')}")
            print(f"    Location    : {ip.get('city', '')}, {ip.get('country', 'N/A')}")

        # DNS Summary
        if "dns" in r and "error" not in r["dns"]:
            dns = r["dns"]
            records = dns.get("records", {})
            mail_sec = dns.get("mail_security", {})
            print("\n  [DNS RECORDS]")
            for rtype, values in records.items():
                if values:
                    print(f"    {rtype:<8}: {', '.join(values[:3])}" + (" ..." if len(values) > 3 else ""))

            print("\n  [MAIL SECURITY]")
            print(f"    SPF    : {'✓ ' + mail_sec.get('spf_policy','') if mail_sec.get('spf') else '✗ Not configured'}")
            print(f"    DMARC  : {'✓ ' + mail_sec.get('dmarc_policy','') if mail_sec.get('dmarc') else '✗ Not configured'}")
            print(f"    DKIM   : {'✓ Selector: ' + mail_sec.get('dkim_selector','') if mail_sec.get('dkim_selector_found') else '✗ Not detected'}")

            zt = dns.get("zone_transfer", {})
            if zt.get("vulnerable"):
                print(f"\n  ⚠  ZONE TRANSFER VULNERABLE on {zt.get('nameserver')}!")

            analysis = dns.get("analysis", [])
            if analysis:
                print("\n  [DNS FINDINGS]")
                for finding in analysis:
                    print(f"    [{finding['severity']}] {finding['finding']}")

        # Subdomain Summary
        if "subdomains" in r and "error" not in r["subdomains"]:
            sub = r["subdomains"]
            found = sub.get("found", [])
            print(f"\n  [SUBDOMAINS] ({sub.get('total', 0)} found)")
            sources = sub.get("sources", {})
            print(f"    Bruteforce              : {sources.get('bruteforce', 0)}")
            print(f"    Certificate Transparency: {sources.get('certificate_transparency', 0)}")
            if found:
                print(f"\n    Top subdomains:")
                for s in found[:15]:
                    ips = ', '.join(s.get('ips', [])) if s.get('ips') else ''
                    print(f"      {s['subdomain']:<45} {ips}")
                if len(found) > 15:
                    print(f"      ... and {len(found)-15} more (see JSON report)")

        # Shodan Summary
        if "shodan" in r and "error" not in r["shodan"]:
            sh = r["shodan"]
            summary = sh.get("summary", {})
            print(f"\n  [SHODAN INFRASTRUCTURE]")
            print(f"    Hosts Found   : {summary.get('total_hosts', 0)}")
            print(f"    Open Ports    : {summary.get('open_ports', [])}")
            print(f"    Risk Level    : {summary.get('risk_level', 'UNKNOWN')}")
            if summary.get("detected_products"):
                print(f"    Technologies  : {', '.join(summary['detected_products'][:8])}")
            if summary.get("unique_vulnerabilities"):
                print(f"\n    ⚠  CVEs Detected: {', '.join(summary['unique_vulnerabilities'][:5])}")

        print(f"\n{sep}\n")
