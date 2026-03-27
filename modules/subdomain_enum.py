"""
Subdomain Enumeration Module
Discovers subdomains via brute-force DNS resolution and certificate transparency logs.
"""

import dns.resolver
import requests
import concurrent.futures
import os
from utils.logger import get_logger

logger = get_logger(__name__)

# Built-in wordlist (common subdomains for fast enumeration)
DEFAULT_WORDLIST = [
    "www", "mail", "remote", "blog", "webmail", "server", "ns1", "ns2",
    "smtp", "secure", "vpn", "m", "shop", "ftp", "mail2", "test", "portal",
    "ns", "ww1", "host", "support", "dev", "web", "bbs", "api", "forum",
    "email", "gateway", "admin", "cdn", "static", "media", "img", "images",
    "staging", "beta", "demo", "app", "apps", "cloud", "login", "auth",
    "sso", "internal", "intranet", "wiki", "docs", "help", "status",
    "monitor", "dashboard", "panel", "backend", "db", "database", "mysql",
    "git", "gitlab", "jenkins", "jira", "confluence", "prometheus", "grafana",
    "k8s", "kubernetes", "docker", "registry", "ci", "cd", "deploy",
    "old", "new", "legacy", "v1", "v2", "api2", "uat", "preprod", "prod",
    "ww2", "ww3", "www2", "smtp2", "mx", "mx1", "mx2", "mail3", "imap",
    "pop", "pop3", "exchange", "autodiscover", "cpanel", "whm", "plesk",
    "phpmyadmin", "webdisk", "webftp", "backup", "files", "assets", "dl",
    "downloads", "upload", "uploads", "storage"
]


class SubdomainEnum:
    def __init__(self, target: str, wordlist: str = None, threads: int = 20, verbose: bool = False):
        self.target = target
        self.threads = threads
        self.verbose = verbose
        self.wordlist = self._load_wordlist(wordlist)
        self.resolver = dns.resolver.Resolver()
        self.resolver.timeout = 3
        self.resolver.lifetime = 5

    def _load_wordlist(self, path: str) -> list:
        if path and os.path.exists(path):
            with open(path) as f:
                words = [line.strip() for line in f if line.strip()]
            logger.info(f"Loaded {len(words)} words from {path}")
            return words
        return DEFAULT_WORDLIST

    def run(self) -> dict:
        found_bruteforce = self._bruteforce()
        found_crt = self._crt_sh()

        # Merge and deduplicate
        all_found = {s["subdomain"]: s for s in found_bruteforce}
        for s in found_crt:
            if s["subdomain"] not in all_found:
                all_found[s["subdomain"]] = s

        return {
            "found": list(all_found.values()),
            "total": len(all_found),
            "sources": {
                "bruteforce": len(found_bruteforce),
                "certificate_transparency": len(found_crt)
            },
            "wordlist_size": len(self.wordlist)
        }

    def _bruteforce(self) -> list:
        """DNS brute-force: try resolving each subdomain from wordlist."""
        found = []

        def resolve(word):
            fqdn = f"{word}.{self.target}"
            try:
                answers = self.resolver.resolve(fqdn, "A")
                ips = [str(r) for r in answers]
                if self.verbose:
                    logger.info(f"  FOUND: {fqdn} -> {ips}")
                return {"subdomain": fqdn, "ips": ips, "source": "bruteforce"}
            except Exception:
                return None

        with concurrent.futures.ThreadPoolExecutor(max_workers=self.threads) as executor:
            futures = {executor.submit(resolve, word): word for word in self.wordlist}
            for future in concurrent.futures.as_completed(futures):
                result = future.result()
                if result:
                    found.append(result)

        return found

    def _crt_sh(self) -> list:
        """
        Query crt.sh Certificate Transparency logs.
        SSL certificates are publicly logged - this reveals subdomains
        that have had SSL certs issued, without any direct scanning.
        """
        found = []
        try:
            resp = requests.get(
                f"https://crt.sh/?q=%.{self.target}&output=json",
                timeout=15,
                headers={"User-Agent": "OSINT-Recon-Tool/1.0"}
            )
            if resp.status_code == 200:
                entries = resp.json()
                seen = set()
                for entry in entries:
                    name = entry.get("name_value", "")
                    for subdomain in name.split("\n"):
                        subdomain = subdomain.strip().lstrip("*.")
                        if subdomain.endswith(self.target) and subdomain not in seen:
                            seen.add(subdomain)
                            found.append({
                                "subdomain": subdomain,
                                "issuer": entry.get("issuer_name", ""),
                                "logged_at": entry.get("entry_timestamp", ""),
                                "source": "certificate_transparency"
                            })
        except Exception as e:
            logger.error(f"crt.sh query failed: {e}")

        return found
