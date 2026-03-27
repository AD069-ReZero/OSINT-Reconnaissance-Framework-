"""
WHOIS Reconnaissance Module
Collects domain registration and IP ownership information.
"""

import whois
import socket
import requests
from utils.logger import get_logger

logger = get_logger(__name__)


class WhoisRecon:
    def __init__(self, target: str, verbose: bool = False):
        self.target = target
        self.verbose = verbose

    def run(self) -> dict:
        result = {}
        result["domain_whois"] = self._domain_whois()
        result["ip_info"] = self._ip_whois()
        return result

    def _domain_whois(self) -> dict:
        """Query domain WHOIS registration data."""
        try:
            w = whois.whois(self.target)
            data = {
                "registrar": w.registrar,
                "creation_date": str(w.creation_date),
                "expiration_date": str(w.expiration_date),
                "updated_date": str(w.updated_date),
                "name_servers": w.name_servers,
                "status": w.status,
                "emails": w.emails,
                "dnssec": w.dnssec,
                "org": w.org,
                "country": w.country,
                "raw": w.text[:2000] if w.text else None  # First 2000 chars of raw WHOIS
            }
            if self.verbose:
                logger.info(f"WHOIS registrar: {data['registrar']}")
            return data
        except Exception as e:
            logger.error(f"Domain WHOIS failed: {e}")
            return {"error": str(e)}

    def _ip_whois(self) -> dict:
        """Resolve target to IP and query IP ownership via ip-api.com."""
        try:
            ip = socket.gethostbyname(self.target)
            resp = requests.get(f"http://ip-api.com/json/{ip}", timeout=10)
            data = resp.json()
            result = {
                "ip": ip,
                "isp": data.get("isp"),
                "org": data.get("org"),
                "as": data.get("as"),
                "country": data.get("country"),
                "region": data.get("regionName"),
                "city": data.get("city"),
                "hosting": self._detect_hosting(data)
            }
            if self.verbose:
                logger.info(f"Resolved {self.target} -> {ip} ({result['isp']})")
            return result
        except Exception as e:
            logger.error(f"IP WHOIS failed: {e}")
            return {"error": str(e)}

    def _detect_hosting(self, ip_data: dict) -> str:
        """Detect common cloud/hosting providers from ISP/org strings."""
        combined = f"{ip_data.get('isp','')} {ip_data.get('org','')}".lower()
        providers = {
            "Amazon": ["amazon", "aws"],
            "Google Cloud": ["google"],
            "Microsoft Azure": ["microsoft", "azure"],
            "Cloudflare": ["cloudflare"],
            "DigitalOcean": ["digitalocean"],
            "Linode/Akamai": ["linode", "akamai"],
            "OVH": ["ovh"],
            "Hetzner": ["hetzner"],
        }
        for name, keywords in providers.items():
            if any(kw in combined for kw in keywords):
                return name
        return "Unknown / Self-hosted"
