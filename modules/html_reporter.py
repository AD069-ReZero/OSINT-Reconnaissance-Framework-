"""
HTML Report Generator
Generates a professional, self-contained HTML report from OSINT scan results.
"""

import json
import os
from datetime import datetime
from utils.logger import get_logger

logger = get_logger(__name__)


class HTMLReporter:
    def __init__(self, target: str, results: dict, output_path: str = None):
        self.target = target
        self.results = results
        self.output_path = output_path or self._default_path()
        os.makedirs(os.path.dirname(self.output_path), exist_ok=True)

    def _default_path(self) -> str:
        import re
        safe = re.sub(r'[\\/:*?"<>|]', '_', self.target)
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        return os.path.join("results", f"{safe}_{ts}_report.html")

    def generate(self) -> str:
        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>OSINT Report — {self.target}</title>
<style>
  :root {{
    --bg: #0d1117;
    --surface: #161b22;
    --surface2: #21262d;
    --border: #30363d;
    --accent: #58a6ff;
    --accent2: #3fb950;
    --warn: #d29922;
    --danger: #f85149;
    --text: #c9d1d9;
    --muted: #8b949e;
    --tag-bg: #1f2937;
  }}
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{
    background: var(--bg);
    color: var(--text);
    font-family: 'Segoe UI', system-ui, -apple-system, sans-serif;
    font-size: 14px;
    line-height: 1.6;
  }}

  /* TOP NAV */
  .navbar {{
    background: var(--surface);
    border-bottom: 1px solid var(--border);
    padding: 0 32px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    height: 56px;
    position: sticky;
    top: 0;
    z-index: 100;
  }}
  .navbar-brand {{
    display: flex;
    align-items: center;
    gap: 10px;
    font-weight: 700;
    font-size: 16px;
    color: var(--accent);
  }}
  .navbar-brand .dot {{ width: 10px; height: 10px; background: var(--accent2); border-radius: 50%; }}
  .navbar-meta {{ color: var(--muted); font-size: 12px; }}

  /* SIDEBAR NAV */
  .layout {{ display: flex; min-height: calc(100vh - 56px); }}
  .sidebar {{
    width: 220px;
    background: var(--surface);
    border-right: 1px solid var(--border);
    padding: 24px 0;
    position: sticky;
    top: 56px;
    height: calc(100vh - 56px);
    overflow-y: auto;
    flex-shrink: 0;
  }}
  .sidebar-label {{
    padding: 6px 20px;
    font-size: 11px;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.08em;
    color: var(--muted);
  }}
  .sidebar a {{
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 8px 20px;
    color: var(--muted);
    text-decoration: none;
    transition: all 0.15s;
    font-size: 13px;
    border-left: 2px solid transparent;
  }}
  .sidebar a:hover, .sidebar a.active {{
    color: var(--text);
    background: var(--surface2);
    border-left-color: var(--accent);
  }}
  .sidebar .icon {{ font-size: 15px; width: 18px; text-align: center; }}

  /* MAIN CONTENT */
  .main {{ flex: 1; padding: 32px; max-width: 1100px; }}

  /* HERO */
  .hero {{
    background: linear-gradient(135deg, var(--surface) 0%, #1a2332 100%);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 32px;
    margin-bottom: 32px;
    position: relative;
    overflow: hidden;
  }}
  .hero::before {{
    content: '';
    position: absolute;
    top: -50px; right: -50px;
    width: 200px; height: 200px;
    background: radial-gradient(circle, rgba(88,166,255,0.08) 0%, transparent 70%);
    pointer-events: none;
  }}
  .hero-target {{ font-size: 28px; font-weight: 700; color: #fff; margin-bottom: 8px; }}
  .hero-target span {{ color: var(--accent); }}
  .hero-sub {{ color: var(--muted); margin-bottom: 20px; }}
  .hero-stats {{
    display: flex;
    gap: 20px;
    flex-wrap: wrap;
  }}
  .stat-card {{
    background: var(--surface2);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 14px 20px;
    min-width: 130px;
  }}
  .stat-value {{ font-size: 24px; font-weight: 700; color: var(--accent); }}
  .stat-label {{ font-size: 11px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.05em; margin-top: 2px; }}

  /* RISK BADGE */
  .risk-badge {{
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 6px 14px;
    border-radius: 20px;
    font-size: 12px;
    font-weight: 600;
    margin-top: 16px;
  }}
  .risk-HIGH {{ background: rgba(248,81,73,0.15); color: var(--danger); border: 1px solid rgba(248,81,73,0.3); }}
  .risk-MEDIUM {{ background: rgba(210,153,34,0.15); color: var(--warn); border: 1px solid rgba(210,153,34,0.3); }}
  .risk-LOW {{ background: rgba(63,185,80,0.15); color: var(--accent2); border: 1px solid rgba(63,185,80,0.3); }}
  .risk-UNKNOWN {{ background: var(--surface2); color: var(--muted); border: 1px solid var(--border); }}

  /* SECTIONS */
  .section {{ margin-bottom: 36px; scroll-margin-top: 80px; }}
  .section-header {{
    display: flex;
    align-items: center;
    gap: 10px;
    margin-bottom: 16px;
    padding-bottom: 10px;
    border-bottom: 1px solid var(--border);
  }}
  .section-icon {{ font-size: 18px; }}
  .section-title {{ font-size: 18px; font-weight: 600; color: #fff; }}
  .section-count {{
    background: var(--accent);
    color: #000;
    font-size: 11px;
    font-weight: 700;
    padding: 2px 8px;
    border-radius: 10px;
    margin-left: auto;
  }}

  /* CARDS */
  .card {{
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 10px;
    overflow: hidden;
    margin-bottom: 12px;
  }}
  .card-header {{
    background: var(--surface2);
    padding: 10px 16px;
    font-size: 12px;
    font-weight: 600;
    color: var(--muted);
    text-transform: uppercase;
    letter-spacing: 0.06em;
    border-bottom: 1px solid var(--border);
  }}
  .card-body {{ padding: 16px; }}

  /* KV TABLE */
  .kv-table {{ width: 100%; border-collapse: collapse; }}
  .kv-table tr {{ border-bottom: 1px solid var(--border); }}
  .kv-table tr:last-child {{ border-bottom: none; }}
  .kv-table td {{ padding: 8px 12px; vertical-align: top; }}
  .kv-table td:first-child {{
    color: var(--muted);
    font-size: 12px;
    font-weight: 500;
    width: 180px;
    white-space: nowrap;
  }}
  .kv-table td:last-child {{ color: var(--text); word-break: break-all; }}

  /* DNS RECORDS */
  .dns-grid {{
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(300px, 1fr));
    gap: 12px;
  }}
  .dns-record-card {{
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 8px;
    overflow: hidden;
  }}
  .dns-record-type {{
    background: var(--surface2);
    padding: 6px 12px;
    font-size: 11px;
    font-weight: 700;
    color: var(--accent);
    letter-spacing: 0.1em;
    border-bottom: 1px solid var(--border);
  }}
  .dns-record-values {{ padding: 10px 12px; }}
  .dns-value {{
    font-family: 'Courier New', monospace;
    font-size: 12px;
    color: var(--text);
    padding: 2px 0;
    word-break: break-all;
    border-bottom: 1px solid var(--border);
  }}
  .dns-value:last-child {{ border-bottom: none; }}

  /* SUBDOMAIN TABLE */
  .data-table {{ width: 100%; border-collapse: collapse; }}
  .data-table th {{
    background: var(--surface2);
    padding: 10px 14px;
    text-align: left;
    font-size: 11px;
    font-weight: 600;
    color: var(--muted);
    text-transform: uppercase;
    letter-spacing: 0.06em;
    border-bottom: 1px solid var(--border);
  }}
  .data-table td {{
    padding: 9px 14px;
    border-bottom: 1px solid var(--border);
    font-size: 13px;
    vertical-align: middle;
  }}
  .data-table tr:last-child td {{ border-bottom: none; }}
  .data-table tr:hover td {{ background: var(--surface2); }}
  .mono {{ font-family: 'Courier New', monospace; font-size: 12px; }}

  /* SOURCE BADGE */
  .badge {{
    display: inline-block;
    padding: 2px 8px;
    border-radius: 10px;
    font-size: 11px;
    font-weight: 500;
  }}
  .badge-blue {{ background: rgba(88,166,255,0.15); color: var(--accent); }}
  .badge-green {{ background: rgba(63,185,80,0.15); color: var(--accent2); }}
  .badge-yellow {{ background: rgba(210,153,34,0.15); color: var(--warn); }}
  .badge-red {{ background: rgba(248,81,73,0.15); color: var(--danger); }}
  .badge-gray {{ background: var(--surface2); color: var(--muted); }}

  /* MAIL SECURITY */
  .mail-sec-grid {{
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(220px, 1fr));
    gap: 12px;
  }}
  .mail-sec-item {{
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 16px;
    display: flex;
    align-items: flex-start;
    gap: 12px;
  }}
  .mail-sec-icon {{ font-size: 22px; flex-shrink: 0; margin-top: 2px; }}
  .mail-sec-name {{ font-size: 12px; font-weight: 600; color: var(--muted); text-transform: uppercase; }}
  .mail-sec-status {{ font-size: 13px; margin-top: 4px; }}
  .mail-sec-policy {{ font-size: 11px; color: var(--muted); margin-top: 3px; }}
  .ok {{ color: var(--accent2); }}
  .fail {{ color: var(--danger); }}
  .warn-text {{ color: var(--warn); }}

  /* FINDINGS */
  .finding {{
    display: flex;
    align-items: flex-start;
    gap: 10px;
    padding: 10px 14px;
    border-radius: 8px;
    margin-bottom: 8px;
    border: 1px solid;
  }}
  .finding-INFO {{ background: rgba(88,166,255,0.05); border-color: rgba(88,166,255,0.2); }}
  .finding-WARN {{ background: rgba(210,153,34,0.05); border-color: rgba(210,153,34,0.2); }}
  .finding-HIGH {{ background: rgba(248,81,73,0.05); border-color: rgba(248,81,73,0.2); }}
  .finding-dot {{
    width: 8px; height: 8px;
    border-radius: 50%;
    flex-shrink: 0;
    margin-top: 5px;
  }}
  .finding-INFO .finding-dot {{ background: var(--accent); }}
  .finding-WARN .finding-dot {{ background: var(--warn); }}
  .finding-HIGH .finding-dot {{ background: var(--danger); }}

  /* SHODAN PORTS */
  .port-grid {{ display: flex; flex-wrap: wrap; gap: 8px; }}
  .port-tag {{
    background: var(--tag-bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 4px 12px;
    font-family: 'Courier New', monospace;
    font-size: 12px;
    color: var(--accent);
  }}

  /* ALERT BOX */
  .alert {{
    border-radius: 8px;
    padding: 12px 16px;
    margin-bottom: 12px;
    display: flex;
    align-items: flex-start;
    gap: 10px;
  }}
  .alert-danger {{ background: rgba(248,81,73,0.1); border: 1px solid rgba(248,81,73,0.3); color: var(--danger); }}
  .alert-warn {{ background: rgba(210,153,34,0.1); border: 1px solid rgba(210,153,34,0.3); color: var(--warn); }}

  /* FOOTER */
  .footer {{
    text-align: center;
    padding: 24px;
    color: var(--muted);
    font-size: 12px;
    border-top: 1px solid var(--border);
    margin-top: 40px;
  }}

  /* SEARCH */
  .search-box {{
    width: 100%;
    background: var(--surface2);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 8px 14px;
    color: var(--text);
    font-size: 13px;
    margin-bottom: 16px;
    outline: none;
  }}
  .search-box:focus {{ border-color: var(--accent); }}

  @media (max-width: 768px) {{
    .sidebar {{ display: none; }}
    .main {{ padding: 16px; }}
    .hero-stats {{ gap: 10px; }}
  }}
</style>
</head>
<body>

<!-- NAVBAR -->
<nav class="navbar">
  <div class="navbar-brand">
    <div class="dot"></div>
    OSINT Recon Framework
  </div>
  <div class="navbar-meta">
    Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S UTC')}
  </div>
</nav>

<div class="layout">

<!-- SIDEBAR -->
<aside class="sidebar">
  <div class="sidebar-label">Navigation</div>
  <a href="#overview" class="active"><span class="icon">🎯</span> Overview</a>
  <a href="#whois"><span class="icon">📋</span> WHOIS</a>
  <a href="#dns"><span class="icon">🌐</span> DNS Records</a>
  <a href="#mail"><span class="icon">✉️</span> Mail Security</a>
  <a href="#subdomains"><span class="icon">🔍</span> Subdomains</a>
  <a href="#shodan"><span class="icon">📡</span> Shodan</a>
  <a href="#findings"><span class="icon">⚠️</span> Findings</a>
  <div class="sidebar-label" style="margin-top:20px;">Raw Data</div>
  <a href="#raw"><span class="icon">💾</span> JSON Export</a>
</aside>

<!-- MAIN -->
<main class="main">

  <!-- HERO -->
  <section id="overview" class="section">
    <div class="hero">
      <div class="hero-target">Reconnaissance Report: <span>{self.target}</span></div>
      <div class="hero-sub">Scan completed · {self.results['meta']['scan_time']} · Modules: {', '.join(self.results['meta'].get('modules_run', []))}</div>
      <div class="hero-stats">
        {self._hero_stats()}
      </div>
      {self._risk_badge()}
    </div>
  </section>

  <!-- WHOIS -->
  {self._whois_section()}

  <!-- DNS -->
  {self._dns_section()}

  <!-- MAIL SECURITY -->
  {self._mail_section()}

  <!-- SUBDOMAINS -->
  {self._subdomain_section()}

  <!-- SHODAN -->
  {self._shodan_section()}

  <!-- FINDINGS -->
  {self._findings_section()}

  <!-- RAW JSON -->
  <section id="raw" class="section">
    <div class="section-header">
      <span class="section-icon">💾</span>
      <span class="section-title">Raw JSON Data</span>
    </div>
    <div class="card">
      <div class="card-header">Full scan output (copy for use in other tools)</div>
      <div class="card-body">
        <pre style="font-family:'Courier New',monospace;font-size:11px;color:var(--muted);white-space:pre-wrap;word-break:break-all;max-height:400px;overflow-y:auto;">{json.dumps(self.results, indent=2, default=str)}</pre>
      </div>
    </div>
  </section>

</main>
</div>

<footer class="footer">
  OSINT Recon Framework · For authorized penetration testing only · {datetime.now().year}
</footer>

<script>
  // Sidebar active link on scroll
  const sections = document.querySelectorAll('.section');
  const links = document.querySelectorAll('.sidebar a');
  window.addEventListener('scroll', () => {{
    let current = '';
    sections.forEach(s => {{
      if (window.scrollY >= s.offsetTop - 100) current = s.id;
    }});
    links.forEach(l => {{
      l.classList.toggle('active', l.getAttribute('href') === '#' + current);
    }});
  }});

  // Subdomain search
  const searchBox = document.getElementById('subdomain-search');
  if (searchBox) {{
    searchBox.addEventListener('input', function() {{
      const q = this.value.toLowerCase();
      document.querySelectorAll('.sub-row').forEach(row => {{
        row.style.display = row.dataset.name.includes(q) ? '' : 'none';
      }});
    }});
  }}
</script>
</body>
</html>"""
        with open(self.output_path, "w", encoding="utf-8") as f:
            f.write(html)
        logger.info(f"HTML report saved: {self.output_path}")
        return self.output_path

    # ------------------------------------------------------------------ helpers

    def _hero_stats(self) -> str:
        r = self.results
        subdomain_count = len(r.get("subdomains", {}).get("found", []))
        dns_count = sum(len(v) for v in r.get("dns", {}).get("records", {}).values())
        shodan_ports = len(r.get("shodan", {}).get("summary", {}).get("open_ports", []))
        modules = len(r["meta"].get("modules_run", []))
        return f"""
        <div class="stat-card"><div class="stat-value">{subdomain_count}</div><div class="stat-label">Subdomains</div></div>
        <div class="stat-card"><div class="stat-value">{dns_count}</div><div class="stat-label">DNS Records</div></div>
        <div class="stat-card"><div class="stat-value">{shodan_ports}</div><div class="stat-label">Open Ports</div></div>
        <div class="stat-card"><div class="stat-value">{modules}</div><div class="stat-label">Modules Run</div></div>
        """

    def _risk_badge(self) -> str:
        risk = self.results.get("shodan", {}).get("summary", {}).get("risk_level", "UNKNOWN")
        icons = {"HIGH": "🔴", "MEDIUM": "🟡", "LOW": "🟢", "UNKNOWN": "⚪"}
        return f'<div class="risk-badge risk-{risk}">{icons.get(risk,"⚪")} Risk Level: {risk}</div>'

    def _whois_section(self) -> str:
        if "whois" not in self.results or "error" in self.results["whois"]:
            return ""
        w = self.results["whois"].get("domain_whois", {})
        ip = self.results["whois"].get("ip_info", {})
        ns = ', '.join(w.get('name_servers') or []) or 'N/A'
        return f"""
  <section id="whois" class="section">
    <div class="section-header">
      <span class="section-icon">📋</span>
      <span class="section-title">WHOIS Information</span>
    </div>
    <div style="display:grid;grid-template-columns:1fr 1fr;gap:12px;">
      <div class="card">
        <div class="card-header">Domain Registration</div>
        <div class="card-body">
          <table class="kv-table">
            <tr><td>Registrar</td><td>{w.get('registrar','N/A')}</td></tr>
            <tr><td>Created</td><td>{w.get('creation_date','N/A')}</td></tr>
            <tr><td>Expires</td><td>{w.get('expiration_date','N/A')}</td></tr>
            <tr><td>Updated</td><td>{w.get('updated_date','N/A')}</td></tr>
            <tr><td>DNSSEC</td><td>{w.get('dnssec','N/A')}</td></tr>
            <tr><td>Name Servers</td><td class="mono">{ns}</td></tr>
            <tr><td>Status</td><td>{', '.join(w.get('status') or [])}</td></tr>
            <tr><td>Emails</td><td>{', '.join(w.get('emails') or []) or 'N/A'}</td></tr>
          </table>
        </div>
      </div>
      <div class="card">
        <div class="card-header">IP & Hosting</div>
        <div class="card-body">
          <table class="kv-table">
            <tr><td>IP Address</td><td class="mono">{ip.get('ip','N/A')}</td></tr>
            <tr><td>ISP</td><td>{ip.get('isp','N/A')}</td></tr>
            <tr><td>Organisation</td><td>{ip.get('org','N/A')}</td></tr>
            <tr><td>ASN</td><td class="mono">{ip.get('as','N/A')}</td></tr>
            <tr><td>Hosting Provider</td><td><span class="badge badge-blue">{ip.get('hosting','Unknown')}</span></td></tr>
            <tr><td>Country</td><td>{ip.get('country','N/A')}</td></tr>
            <tr><td>Region</td><td>{ip.get('region','N/A')}</td></tr>
            <tr><td>City</td><td>{ip.get('city','N/A')}</td></tr>
          </table>
        </div>
      </div>
    </div>
  </section>"""

    def _dns_section(self) -> str:
        if "dns" not in self.results or "error" in self.results["dns"]:
            return ""
        records = self.results["dns"].get("records", {})
        cards = ""
        for rtype, values in records.items():
            if values:
                vals_html = "".join(f'<div class="dns-value">{v}</div>' for v in values)
                cards += f"""
          <div class="dns-record-card">
            <div class="dns-record-type">{rtype}</div>
            <div class="dns-record-values">{vals_html}</div>
          </div>"""
        zt = self.results["dns"].get("zone_transfer", {})
        zt_alert = ""
        if zt.get("vulnerable"):
            zt_alert = f'<div class="alert alert-danger">🚨 Zone transfer is ENABLED on <strong>{zt.get("nameserver")}</strong> — this exposes all DNS records. Should be restricted immediately.</div>'
        return f"""
  <section id="dns" class="section">
    <div class="section-header">
      <span class="section-icon">🌐</span>
      <span class="section-title">DNS Records</span>
    </div>
    {zt_alert}
    <div class="dns-grid">{cards}</div>
  </section>"""

    def _mail_section(self) -> str:
        if "dns" not in self.results:
            return ""
        mail = self.results["dns"].get("mail_security", {})

        def sec_item(name, icon, present, status_text, policy):
            cls = "ok" if present else "fail"
            symbol = "✓" if present else "✗"
            return f"""
          <div class="mail-sec-item">
            <div class="mail-sec-icon">{icon}</div>
            <div>
              <div class="mail-sec-name">{name}</div>
              <div class="mail-sec-status {cls}">{symbol} {status_text}</div>
              <div class="mail-sec-policy">{policy}</div>
            </div>
          </div>"""

        spf_item = sec_item("SPF", "📧",
            bool(mail.get("spf")),
            "Configured" if mail.get("spf") else "Not Configured",
            mail.get("spf_policy", ""))
        dmarc_item = sec_item("DMARC", "🛡️",
            bool(mail.get("dmarc")),
            "Configured" if mail.get("dmarc") else "Not Configured",
            mail.get("dmarc_policy", ""))
        dkim_item = sec_item("DKIM", "🔑",
            mail.get("dkim_selector_found", False),
            f"Selector: {mail.get('dkim_selector','')}" if mail.get("dkim_selector_found") else "Not Detected",
            "")

        raw_spf = f'<tr><td>SPF Record</td><td class="mono">{mail.get("spf","–")}</td></tr>' if mail.get("spf") else ""
        raw_dmarc = f'<tr><td>DMARC Record</td><td class="mono">{mail.get("dmarc","–")}</td></tr>' if mail.get("dmarc") else ""

        return f"""
  <section id="mail" class="section">
    <div class="section-header">
      <span class="section-icon">✉️</span>
      <span class="section-title">Mail Security</span>
    </div>
    <div class="mail-sec-grid">{spf_item}{dmarc_item}{dkim_item}</div>
    {"<div class='card' style='margin-top:12px'><div class='card-header'>Raw Records</div><div class='card-body'><table class='kv-table'>" + raw_spf + raw_dmarc + "</table></div></div>" if raw_spf or raw_dmarc else ""}
  </section>"""

    def _subdomain_section(self) -> str:
        if "subdomains" not in self.results or "error" in self.results["subdomains"]:
            return ""
        sub = self.results["subdomains"]
        found = sub.get("found", [])
        sources = sub.get("sources", {})
        rows = ""
        for s in found:
            ips = ', '.join(s.get('ips', [])) if s.get('ips') else '–'
            src = s.get('source', 'bruteforce')
            badge = 'badge-blue' if src == 'bruteforce' else 'badge-green'
            rows += f"""
          <tr class="sub-row" data-name="{s['subdomain']}">
            <td class="mono">{s['subdomain']}</td>
            <td class="mono">{ips}</td>
            <td><span class="badge {badge}">{src.replace('_',' ')}</span></td>
          </tr>"""
        return f"""
  <section id="subdomains" class="section">
    <div class="section-header">
      <span class="section-icon">🔍</span>
      <span class="section-title">Subdomain Enumeration</span>
      <span class="section-count">{sub.get('total',0)} found</span>
    </div>
    <div style="display:flex;gap:12px;margin-bottom:16px;">
      <div class="stat-card"><div class="stat-value">{sources.get('bruteforce',0)}</div><div class="stat-label">DNS Brute-force</div></div>
      <div class="stat-card"><div class="stat-value">{sources.get('certificate_transparency',0)}</div><div class="stat-label">Cert Transparency</div></div>
      <div class="stat-card"><div class="stat-value">{sub.get('wordlist_size',0)}</div><div class="stat-label">Wordlist Size</div></div>
    </div>
    <input id="subdomain-search" class="search-box" type="text" placeholder="🔎  Filter subdomains...">
    <div class="card">
      <table class="data-table">
        <thead><tr><th>Subdomain</th><th>IP Address(es)</th><th>Source</th></tr></thead>
        <tbody>{rows if rows else '<tr><td colspan="3" style="text-align:center;color:var(--muted);padding:20px">No subdomains found</td></tr>'}</tbody>
      </table>
    </div>
  </section>"""

    def _shodan_section(self) -> str:
        if "shodan" not in self.results or "error" in self.results["shodan"]:
            return ""
        sh = self.results["shodan"]
        summary = sh.get("summary", {})
        ports_html = "".join(f'<div class="port-tag">{p}</div>' for p in summary.get("open_ports", []))
        techs = ', '.join(summary.get("detected_products", [])) or 'None detected'
        cves = summary.get("unique_vulnerabilities", [])
        cve_alert = ""
        if cves:
            cve_list = ' '.join(f'<span class="badge badge-red">{c}</span>' for c in cves)
            cve_alert = f'<div class="alert alert-danger">🚨 <strong>{len(cves)} CVE(s) detected:</strong> {cve_list}</div>'
        host_rows = ""
        for host in sh.get("hosts", []):
            if "error" not in host:
                svc_count = len(host.get("services", []))
                vuln_count = len(host.get("vulns", []))
                vuln_badge = f'<span class="badge badge-red">{vuln_count} CVEs</span>' if vuln_count else '<span class="badge badge-green">Clean</span>'
                host_rows += f"""
            <tr>
              <td class="mono">{host.get('ip')}</td>
              <td>{host.get('org','N/A')}</td>
              <td>{host.get('os','Unknown')}</td>
              <td>{svc_count} services</td>
              <td>{vuln_badge}</td>
            </tr>"""
        return f"""
  <section id="shodan" class="section">
    <div class="section-header">
      <span class="section-icon">📡</span>
      <span class="section-title">Shodan Infrastructure</span>
    </div>
    {cve_alert}
    <div style="display:grid;grid-template-columns:1fr 1fr;gap:12px;margin-bottom:12px;">
      <div class="card">
        <div class="card-header">Open Ports</div>
        <div class="card-body">
          <div class="port-grid">{ports_html if ports_html else '<span style="color:var(--muted)">None found</span>'}</div>
        </div>
      </div>
      <div class="card">
        <div class="card-header">Detected Technologies</div>
        <div class="card-body" style="color:var(--text)">{techs}</div>
      </div>
    </div>
    {"<div class='card'><table class='data-table'><thead><tr><th>IP</th><th>Organisation</th><th>OS</th><th>Services</th><th>Vulnerabilities</th></tr></thead><tbody>" + host_rows + "</tbody></table></div>" if host_rows else ""}
  </section>"""

    def _findings_section(self) -> str:
        findings = self.results.get("dns", {}).get("analysis", [])
        if not findings:
            return ""
        items = ""
        for f in findings:
            sev = f.get("severity", "INFO")
            items += f'<div class="finding finding-{sev}"><div class="finding-dot"></div><div>{f["finding"]}</div></div>'
        return f"""
  <section id="findings" class="section">
    <div class="section-header">
      <span class="section-icon">⚠️</span>
      <span class="section-title">Findings & Analysis</span>
      <span class="section-count">{len(findings)}</span>
    </div>
    {items}
  </section>"""
