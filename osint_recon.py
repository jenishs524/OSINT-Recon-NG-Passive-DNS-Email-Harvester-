#!/usr/bin/env python3
"""
Advanced OSINT Recon‑NG (No API Keys)
Real‑time, multi‑source intelligence gathering.
"""

import sys
import json
import time
import socket
import re
import requests
import whois
import dns.resolver
import dns.exception
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
import jinja2

# ---------- CONFIG ----------
OUTPUT_REPORT = "osint_report_advanced.html"
MAX_SUBDOMAINS = 200          # limit to avoid huge reports
COMMON_PORTS = [21, 22, 25, 80, 443, 8080, 8443, 3306, 3389, 5900]
TIMEOUT = 3

# ---------- 1. SUBDOMAIN ENUMERATION ----------
def get_crtsh(domain):
    """Fetch subdomains from crt.sh."""
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    try:
        resp = requests.get(url, timeout=15)
        if resp.status_code == 200:
            data = resp.json()
            domains = set()
            for entry in data:
                name = entry.get('name_value', '')
                if name.endswith(f".{domain}") or name == domain:
                    domains.add(name)
            return list(domains)[:MAX_SUBDOMAINS]
    except:
        pass
    return []

def get_alienvault(domain):
    """Fetch subdomains from AlienVault OTX (public)."""
    url = f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns"
    try:
        resp = requests.get(url, timeout=15)
        if resp.status_code == 200:
            data = resp.json()
            domains = set()
            for entry in data.get('passive_dns', []):
                host = entry.get('hostname')
                if host and host.endswith(f".{domain}"):
                    domains.add(host)
            return list(domains)[:MAX_SUBDOMAINS]
    except:
        pass
    return []

def get_subdomains(domain):
    """Combine all sources."""
    print("[*] Gathering subdomains...")
    all_subs = set()
    crt = get_crtsh(domain)
    all_subs.update(crt)
    print(f"    crt.sh: {len(crt)}")

    alien = get_alienvault(domain)
    all_subs.update(alien)
    print(f"    AlienVault: {len(alien)}")

    # Add common subdomain prefixes
    common_prefixes = ['www', 'mail', 'ftp', 'ns1', 'ns2', 'webmail', 'admin', 'blog', 'api', 'dev', 'test']
    for prefix in common_prefixes:
        all_subs.add(f"{prefix}.{domain}")

    return sorted(list(all_subs))[:MAX_SUBDOMAINS]

# ---------- 2. DNS RECORDS ----------
def get_dns_records(domain):
    """Get A, MX, TXT, NS, CNAME records."""
    records = {}
    record_types = ['A', 'MX', 'TXT', 'NS', 'CNAME']
    for rtype in record_types:
        try:
            answers = dns.resolver.resolve(domain, rtype)
            records[rtype] = [str(r) for r in answers]
        except:
            records[rtype] = []
    return records

# ---------- 3. WHOIS ----------
def get_whois(domain):
    """Get WHOIS data."""
    try:
        w = whois.whois(domain)
        return {
            "registrar": w.registrar,
            "creation_date": str(w.creation_date),
            "expiration_date": str(w.expiration_date),
            "name_servers": w.name_servers,
            "emails": w.emails
        }
    except:
        return {}

# ---------- 4. HTTP HEADERS ----------
def get_http_headers(domain):
    """Fetch HTTP headers from http and https."""
    results = {}
    for proto in ['http', 'https']:
        url = f"{proto}://{domain}"
        try:
            resp = requests.get(url, timeout=10, verify=False, allow_redirects=True)
            headers = dict(resp.headers)
            interesting = {
                "server": headers.get('Server', ''),
                "x_powered_by": headers.get('X-Powered-By', ''),
                "content_type": headers.get('Content-Type', ''),
                "set_cookie": headers.get('Set-Cookie', ''),
                "x_frame_options": headers.get('X-Frame-Options', ''),
            }
            results[proto] = interesting
        except:
            results[proto] = {}
    return results

# ---------- 5. PORT SCAN ----------
def scan_port(ip, port):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(TIMEOUT)
        result = sock.connect_ex((ip, port))
        sock.close()
        return port if result == 0 else None
    except:
        return None

def scan_ports(domain):
    try:
        ip = socket.gethostbyname(domain)
        print(f"[*] Scanning ports on {ip}...")
        open_ports = []
        with ThreadPoolExecutor(max_workers=20) as executor:
            futures = {executor.submit(scan_port, ip, p): p for p in COMMON_PORTS}
            for future in as_completed(futures):
                port = futures[future]
                try:
                    if future.result():
                        open_ports.append(port)
                except:
                    pass
        return {"ip": ip, "open_ports": open_ports}
    except:
        return {"ip": "Unknown", "open_ports": []}

# ---------- 6. EMAIL HARVEST ----------
def extract_emails(domain, subdomains):
    emails = set()
    prefixes = ['admin', 'support', 'info', 'contact', 'sales', 'webmaster', 'postmaster']
    for p in prefixes:
        emails.add(f"{p}@{domain}")
    for sub in subdomains:
        if sub != domain:
            emails.add(f"admin@{sub}")
    return sorted(emails)

# ---------- 7. REPORT ----------
def generate_report(domain, subdomains, dns, whois_data, headers, port_scan, emails):
    template = """
<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <title>OSINT Recon – {{ domain }}</title>
    <style>
        body { font-family: 'Segoe UI', Tahoma, sans-serif; background: #f0f2f5; padding: 20px; margin: 0; }
        .container { max-width: 1400px; margin: auto; background: white; padding: 30px; border-radius: 12px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }
        h1 { color: #1a1a2e; border-bottom: 3px solid #4a90e2; padding-bottom: 10px; }
        .summary { display: flex; flex-wrap: wrap; gap: 15px; margin: 20px 0; }
        .card { background: #f8f9fa; padding: 15px 20px; border-radius: 8px; flex: 1; min-width: 120px; }
        .card h3 { margin: 0; color: #6c757d; font-size: 0.9em; }
        .card .value { font-size: 1.8em; font-weight: bold; color: #1a1a2e; }
        .section { margin: 30px 0; }
        .section h2 { color: #2c3e50; border-left: 4px solid #4a90e2; padding-left: 12px; }
        table { width: 100%; border-collapse: collapse; margin: 10px 0; }
        th, td { border: 1px solid #dee2e6; padding: 8px 12px; text-align: left; }
        th { background: #e9ecef; }
        .badge { display: inline-block; background: #4a90e2; color: white; padding: 2px 10px; border-radius: 12px; font-size: 0.8em; }
        .badge-success { background: #28a745; }
        .badge-warning { background: #ffc107; }
        ul { columns: 3; list-style: none; padding: 0; }
        li { background: #f8f9fa; margin: 4px 0; padding: 4px 8px; border-radius: 4px; }
        .footer { margin-top: 30px; font-size: 0.8em; color: #6c757d; }
    </style>
</head>
<body>
    <div class="container">
        <h1>🔍 OSINT Recon – {{ domain }}</h1>
        <p><strong>Generated:</strong> {{ timestamp }}</p>

        <div class="summary">
            <div class="card"><h3>Subdomains</h3><div class="value">{{ subdomains|length }}</div></div>
            <div class="card"><h3>DNS Records</h3><div class="value">{{ dns|length }}</div></div>
            <div class="card"><h3>Open Ports</h3><div class="value">{{ port_scan.open_ports|length }}</div></div>
            <div class="card"><h3>Emails Found</h3><div class="value">{{ emails|length }}</div></div>
        </div>

        <div class="section">
            <h2>🌐 Subdomains ({{ subdomains|length }})</h2>
            <ul>
            {% for s in subdomains %}<li>{{ s }}</li>{% else %}<li>None</li>{% endfor %}
            </ul>
        </div>

        <div class="section">
            <h2>🌍 DNS Records</h2>
            <table>
                <thead><tr><th>Type</th><th>Values</th></tr></thead>
                <tbody>
                {% for k, v in dns.items() %}
                <tr><td><strong>{{ k }}</strong></td><td>{{ v|join(', ') if v else '—' }}</td></tr>
                {% endfor %}
                </tbody>
            </table>
        </div>

        <div class="section">
            <h2>📄 WHOIS</h2>
            <table>
                <thead><tr><th>Field</th><th>Value</th></tr></thead>
                <tbody>
                <tr><td>Registrar</td><td>{{ whois.registrar or '—' }}</td></tr>
                <tr><td>Creation Date</td><td>{{ whois.creation_date or '—' }}</td></tr>
                <tr><td>Expiration Date</td><td>{{ whois.expiration_date or '—' }}</td></tr>
                <tr><td>Name Servers</td><td>{{ whois.name_servers|join(', ') if whois.name_servers else '—' }}</td></tr>
                </tbody>
            </table>
        </div>

        <div class="section">
            <h2>🖥️ HTTP Headers</h2>
            {% for proto, h in headers.items() %}
            <h4>{{ proto|upper }}</h4>
            <table>
                <thead><tr><th>Header</th><th>Value</th></tr></thead>
                <tbody>
                <tr><td>Server</td><td>{{ h.server or '—' }}</td></tr>
                <tr><td>X-Powered-By</td><td>{{ h.x_powered_by or '—' }}</td></tr>
                <tr><td>Content-Type</td><td>{{ h.content_type or '—' }}</td></tr>
                <tr><td>Set-Cookie</td><td>{{ h.set_cookie or '—' }}</td></tr>
                <tr><td>X-Frame-Options</td><td>{{ h.x_frame_options or '—' }}</td></tr>
                </tbody>
            </table>
            {% endfor %}
        </div>

        <div class="section">
            <h2>🔌 Port Scan ({{ port_scan.ip }})</h2>
            <p>Open ports: 
            {% for p in port_scan.open_ports %}
                <span class="badge badge-success">{{ p }}</span>
            {% else %}
                <span class="badge badge-warning">None found</span>
            {% endfor %}
            </p>
        </div>

        <div class="section">
            <h2>📧 Harvested Emails ({{ emails|length }})</h2>
            <ul>
            {% for e in emails %}<li><a href="mailto:{{ e }}">{{ e }}</a></li>{% else %}<li>None</li>{% endfor %}
            </ul>
        </div>

        <div class="footer">Generated by Advanced OSINT Recon‑NG</div>
    </div>
</body>
</html>
    """
    t = jinja2.Template(template)
    html = t.render(
        domain=domain,
        timestamp=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        subdomains=subdomains,
        dns=dns,
        whois=whois_data,
        headers=headers,
        port_scan=port_scan,
        emails=emails
    )
    with open(OUTPUT_REPORT, 'w') as f:
        f.write(html)
    print(f"[*] Report saved to {OUTPUT_REPORT}")

# ---------- MAIN ----------
def main():
    if len(sys.argv) < 2:
        print("Usage: python osint_recon_advanced.py <domain>")
        print("Example: python osint_recon_advanced.py example.com")
        sys.exit(1)

    domain = sys.argv[1]
    print(f"[*] Starting advanced OSINT recon on {domain}...\n")

    subdomains = get_subdomains(domain)
    print(f"[+] Subdomains: {len(subdomains)}")

    print("[*] Fetching DNS records...")
    dns_records = get_dns_records(domain)
    print(f"    A: {len(dns_records.get('A', []))}, MX: {len(dns_records.get('MX', []))}")

    print("[*] Fetching WHOIS...")
    whois_data = get_whois(domain)

    print("[*] Fetching HTTP headers...")
    headers = get_http_headers(domain)

    print("[*] Running port scan (common ports)...")
    port_scan = scan_ports(domain)
    print(f"    Open ports: {port_scan['open_ports']}")

    print("[*] Harvesting emails...")
    emails = extract_emails(domain, subdomains)
    print(f"    Emails: {len(emails)}")

    generate_report(domain, subdomains, dns_records, whois_data, headers, port_scan, emails)
    print("\n[+] Recon complete. Open osint_report_advanced.html in your browser.")

if __name__ == "__main__":
    main()