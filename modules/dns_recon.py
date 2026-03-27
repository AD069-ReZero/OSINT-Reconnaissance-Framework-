"""
DNS Reconnaissance Module
Queries multiple DNS record types to map target infrastructure.
"""

import dns.resolver
import dns.zone
import dns.query
import dns.exception
import socket
from utils.logger import get_logger

logger = get_logger(__name__)

RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA", "CAA"]


class DNSRecon:
    def __init__(self, target: str, verbose: bool = False):
        self.target = target
        self.verbose = verbose
        self.resolver = dns.resolver.Resolver()
        self.resolver.timeout = 5
        self.resolver.lifetime = 10

    def run(self) -> dict:
        result = {
            "records": self._query_all_records(),
            "zone_transfer": self._attempt_zone_transfer(),
            "mail_security": self._analyze_mail_security(),
            "analysis": {}
        }
        result["analysis"] = self._analyze(result["records"])
        return result

    def _query_all_records(self) -> dict:
        """Query all common DNS record types."""
        records = {}
        for rtype in RECORD_TYPES:
            try:
                answers = self.resolver.resolve(self.target, rtype)
                records[rtype] = [str(r) for r in answers]
                if self.verbose:
                    logger.info(f"  {rtype}: {records[rtype]}")
            except dns.resolver.NoAnswer:
                records[rtype] = []
            except dns.resolver.NXDOMAIN:
                records[rtype] = []
                logger.warning(f"Domain {self.target} does not exist (NXDOMAIN)")
                break
            except Exception as e:
                records[rtype] = []
                if self.verbose:
                    logger.debug(f"  {rtype} query failed: {e}")
        return records

    def _attempt_zone_transfer(self) -> dict:
        """
        Attempt DNS zone transfer (AXFR). Misconfigured servers may allow this,
        revealing all DNS records. Modern servers should reject this.
        """
        result = {"attempted": False, "vulnerable": False, "records": []}
        try:
            ns_records = self.resolver.resolve(self.target, "NS")
            for ns in ns_records:
                ns_str = str(ns).rstrip(".")
                result["attempted"] = True
                try:
                    ns_ip = socket.gethostbyname(ns_str)
                    zone = dns.zone.from_xfr(dns.query.xfr(ns_ip, self.target, timeout=5))
                    result["vulnerable"] = True
                    result["nameserver"] = ns_str
                    result["records"] = [
                        f"{name} {rdataset}"
                        for name, rdataset in zone.items()
                    ]
                    logger.warning(f"⚠ Zone transfer SUCCESSFUL on {ns_str} - server is misconfigured!")
                    break
                except Exception:
                    pass  # Expected: most servers refuse zone transfers
        except Exception as e:
            logger.debug(f"Zone transfer attempt failed: {e}")
        return result

    def _analyze_mail_security(self) -> dict:
        """Parse SPF, DMARC, and DKIM records from TXT/DNS."""
        security = {"spf": None, "dmarc": None, "dkim_selector_found": False}
        try:
            txt_records = self.resolver.resolve(self.target, "TXT")
            for record in txt_records:
                r = str(record)
                if "v=spf1" in r:
                    security["spf"] = r
                    security["spf_policy"] = self._parse_spf_policy(r)
        except Exception:
            pass

        try:
            dmarc = self.resolver.resolve(f"_dmarc.{self.target}", "TXT")
            for record in dmarc:
                r = str(record)
                if "v=DMARC1" in r:
                    security["dmarc"] = r
                    security["dmarc_policy"] = self._parse_dmarc_policy(r)
        except Exception:
            pass

        # Test common DKIM selectors
        common_selectors = ["default", "google", "mail", "smtp", "k1", "selector1", "selector2"]
        for sel in common_selectors:
            try:
                self.resolver.resolve(f"{sel}._domainkey.{self.target}", "TXT")
                security["dkim_selector_found"] = True
                security["dkim_selector"] = sel
                break
            except Exception:
                pass

        return security

    def _parse_spf_policy(self, spf: str) -> str:
        if "-all" in spf:
            return "STRICT (fail unauthorized senders)"
        elif "~all" in spf:
            return "SOFT FAIL (mark but accept unauthorized)"
        elif "+all" in spf:
            return "PERMISSIVE (accept all - misconfigured!)"
        return "NEUTRAL"

    def _parse_dmarc_policy(self, dmarc: str) -> str:
        if "p=reject" in dmarc:
            return "REJECT (strict enforcement)"
        elif "p=quarantine" in dmarc:
            return "QUARANTINE (spam folder)"
        elif "p=none" in dmarc:
            return "NONE (monitor only - not enforced)"
        return "UNKNOWN"

    def _analyze(self, records: dict) -> dict:
        """Generate findings and insights from DNS records."""
        analysis = []
        if not records.get("A"):
            analysis.append({"severity": "INFO", "finding": "No A records - domain may not host web services"})
        if not records.get("MX"):
            analysis.append({"severity": "INFO", "finding": "No MX records - domain does not accept email"})
        if records.get("TXT"):
            for txt in records["TXT"]:
                if "google-site-verification" in txt:
                    analysis.append({"severity": "INFO", "finding": "Google Workspace / Google Search Console in use"})
                if "MS=" in txt:
                    analysis.append({"severity": "INFO", "finding": "Microsoft 365 tenant detected"})
                if "docusign" in txt.lower():
                    analysis.append({"severity": "INFO", "finding": "DocuSign integration detected"})
        if records.get("NS"):
            for ns in records["NS"]:
                if "cloudflare" in ns.lower():
                    analysis.append({"severity": "INFO", "finding": "Cloudflare DNS in use (possible DDoS protection/CDN)"})
                if "awsdns" in ns.lower():
                    analysis.append({"severity": "INFO", "finding": "AWS Route53 DNS in use"})
        return analysis
