# OSINT Reconnaissance Framework

A modular, Python-based OSINT tool for domain and infrastructure reconnaissance — built for authorized penetration testing and threat analysis.

---

## ⚠️ Legal & Ethical Notice

> **Only run this tool against targets you own or have explicit written authorization to test.**
> Unauthorized reconnaissance may be illegal under the Computer Fraud and Abuse Act (CFAA) and similar laws.

---

## Features

| Module | Description |
|---|---|
| **WHOIS** | Domain registration info, registrar, dates, IP ownership, hosting provider detection |
| **DNS Recon** | A/AAAA/MX/NS/TXT/SOA/CAA records, zone transfer attempt, SPF/DMARC/DKIM analysis |
| **Subdomain Enum** | Threaded DNS brute-force + Certificate Transparency (crt.sh) passive enumeration |
| **Shodan** | Internet-exposed services, open ports, CVEs, technology stack detection |

---

## Installation

```bash
git clone https://github.com/yourname/osint-recon.git
cd osint-recon
pip install -r requirements.txt
```

---

## Usage

### Basic scan (WHOIS + DNS + Subdomain enum)
```bash
python osint_recon.py -t example.com
```

### Full scan with Shodan
```bash
python osint_recon.py -t example.com --full --shodan-key YOUR_API_KEY
```

### Specific modules only
```bash
python osint_recon.py -t example.com --modules whois dns
```

### Custom subdomain wordlist
```bash
python osint_recon.py -t example.com --wordlist /path/to/wordlist.txt --threads 50
```

### Save results to specific path
```bash
python osint_recon.py -t example.com --output reports/example_scan.json
```

---

## Example Output

```
  [WHOIS]
    Registrar   : GoDaddy.com, LLC
    Created     : 1997-09-15
    Expires     : 2028-09-14
    IP          : 142.250.80.46
    ISP         : Google LLC
    Hosting     : Google Cloud

  [DNS RECORDS]
    A       : 142.250.80.46
    MX      : aspmx.l.google.com, alt1.aspmx.l.google.com
    NS      : ns1.google.com, ns2.google.com
    TXT     : v=spf1 include:_spf.google.com ~all

  [MAIL SECURITY]
    SPF    : ✓ SOFT FAIL (mark but accept unauthorized)
    DMARC  : ✓ REJECT (strict enforcement)
    DKIM   : ✓ Selector: google

  [SUBDOMAINS] (42 found)
    Bruteforce              : 18
    Certificate Transparency: 31
    ...

  [SHODAN INFRASTRUCTURE]
    Hosts Found   : 3
    Open Ports    : [80, 443, 8080]
    Risk Level    : LOW
    Technologies  : nginx, OpenSSL, Bootstrap
```

---

## Project Structure

```
osint_recon/
├── osint_recon.py          # Main entry point
├── requirements.txt
├── modules/
│   ├── whois_recon.py      # WHOIS + IP info
│   ├── dns_recon.py        # DNS records + zone transfer + mail security
│   ├── subdomain_enum.py   # Brute-force + cert transparency
│   ├── shodan_recon.py     # Shodan API integration
│   └── reporter.py         # Output formatting
└── utils/
    ├── banner.py
    └── logger.py
```

---

## Design Decisions (for interviews)

- **Modular architecture** — each recon technique is isolated, making it easy to add new modules
- **Threading** for subdomain enumeration — concurrent DNS queries via `ThreadPoolExecutor`
- **Passive + active techniques** — crt.sh requires no direct target contact; DNS brute-force is active
- **Authorization gate** — explicit user confirmation before running, enforcing ethical use
- **Structured JSON output** — machine-readable for integration with other tools (Maltego, Splunk, etc.)
- **Zero external dependencies for core recon** — DNS queries use `dnspython` directly, no third-party OSINT APIs required (except optional Shodan)

---

## Comparison to Commercial Tools

| Feature | This Tool | Maltego | SpiderFoot | theHarvester |
|---|---|---|---|---|
| DNS Recon | ✅ | ✅ | ✅ | ✅ |
| Subdomain Enum | ✅ | ✅ | ✅ | ✅ |
| Cert Transparency | ✅ | ✅ | ✅ | ✅ |
| Shodan Integration | ✅ | ✅ | ✅ | ❌ |
| Mail Security Analysis | ✅ | ❌ | ❌ | ❌ |
| Cost | Free | Paid | Free/Paid | Free |
| GUI | ❌ | ✅ | ✅ | ❌ |

---

## API Keys Required

- **Shodan**: https://shodan.io (free tier available) — only needed for `--shodan-key` / `--full`
- All other modules work without any API keys

---

## References

- [OWASP Testing Guide - Information Gathering](https://owasp.org/www-project-web-security-testing-guide/)
- [Shodan API Docs](https://developer.shodan.io/)
- [crt.sh Certificate Transparency](https://crt.sh)
- [dnspython Docs](https://dnspython.readthedocs.io/)
