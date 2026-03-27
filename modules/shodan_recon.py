"""
Shodan Infrastructure Discovery Module
Uses Shodan API to find internet-exposed services and open ports.
"""

import socket
import requests
from utils.logger import get_logger

logger = get_logger(__name__)


class ShodanRecon:
    BASE_URL = "https://api.shodan.io"

    def __init__(self, target: str, api_key: str, verbose: bool = False):
        self.target = target
        self.api_key = api_key
        self.verbose = verbose

    def run(self) -> dict:
        result = {
            "hosts": [],
            "summary": {},
            "vulnerabilities": []
        }

        # Resolve all IPs for the domain
        ips = self._resolve_ips()
        if not ips:
            return {"error": f"Could not resolve IPs for {self.target}"}

        for ip in ips:
            host_data = self._lookup_host(ip)
            if host_data:
                result["hosts"].append(host_data)

        # Also search Shodan for the domain name
        search_results = self._search_domain()
        if search_results:
            result["search"] = search_results

        result["summary"] = self._summarize(result["hosts"])
        return result

    def _resolve_ips(self) -> list:
        """Resolve domain to all associated IPs."""
        try:
            info = socket.getaddrinfo(self.target, None)
            ips = list(set(item[4][0] for item in info))
            if self.verbose:
                logger.info(f"Resolved {self.target} to: {ips}")
            return ips
        except Exception as e:
            logger.error(f"IP resolution failed: {e}")
            return []

    def _lookup_host(self, ip: str) -> dict:
        """Look up a specific IP on Shodan."""
        try:
            resp = requests.get(
                f"{self.BASE_URL}/shodan/host/{ip}",
                params={"key": self.api_key},
                timeout=15
            )
            if resp.status_code == 404:
                if self.verbose:
                    logger.info(f"  {ip}: Not found in Shodan")
                return None
            resp.raise_for_status()
            data = resp.json()

            host = {
                "ip": ip,
                "os": data.get("os"),
                "org": data.get("org"),
                "isp": data.get("isp"),
                "country": data.get("country_name"),
                "last_update": data.get("last_update"),
                "ports": data.get("ports", []),
                "services": [],
                "vulns": list(data.get("vulns", {}).keys())
            }

            # Parse service banners
            for item in data.get("data", []):
                service = {
                    "port": item.get("port"),
                    "transport": item.get("transport", "tcp"),
                    "product": item.get("product"),
                    "version": item.get("version"),
                    "banner": item.get("data", "")[:200]  # First 200 chars
                }
                host["services"].append(service)

            if host["vulns"] and self.verbose:
                logger.warning(f"  ⚠ {ip} has {len(host['vulns'])} CVEs: {host['vulns']}")

            return host
        except requests.HTTPError as e:
            if e.response.status_code == 401:
                logger.error("Invalid Shodan API key")
            return {"ip": ip, "error": str(e)}
        except Exception as e:
            logger.error(f"Shodan host lookup failed for {ip}: {e}")
            return {"ip": ip, "error": str(e)}

    def _search_domain(self) -> dict:
        """Search Shodan for the domain name."""
        try:
            resp = requests.get(
                f"{self.BASE_URL}/shodan/host/search",
                params={"key": self.api_key, "query": f"hostname:{self.target}"},
                timeout=15
            )
            resp.raise_for_status()
            data = resp.json()
            return {
                "total": data.get("total", 0),
                "results": [
                    {
                        "ip": m.get("ip_str"),
                        "port": m.get("port"),
                        "org": m.get("org"),
                        "product": m.get("product"),
                        "hostnames": m.get("hostnames", [])
                    }
                    for m in data.get("matches", [])[:10]
                ]
            }
        except Exception as e:
            logger.debug(f"Shodan search failed: {e}")
            return {}

    def _summarize(self, hosts: list) -> dict:
        """Generate a summary of discovered infrastructure."""
        all_ports = []
        all_vulns = []
        all_products = []

        for host in hosts:
            if "error" not in host:
                all_ports.extend(host.get("ports", []))
                all_vulns.extend(host.get("vulns", []))
                for svc in host.get("services", []):
                    if svc.get("product"):
                        all_products.append(svc["product"])

        return {
            "total_hosts": len(hosts),
            "open_ports": sorted(set(all_ports)),
            "unique_vulnerabilities": list(set(all_vulns)),
            "detected_products": list(set(all_products)),
            "risk_level": "HIGH" if all_vulns else ("MEDIUM" if any(p in all_ports for p in [21,23,3389]) else "LOW")
        }
