📁 OSINT Recon‑NG (Passive DNS + Email Harvester)

Description
Gathers passive intelligence on a domain using public sources: subdomains from crt.sh and AlienVault, plus DNS brute‑force. Optionally uses Hunter.io and Shodan (if API keys provided). Generates a comprehensive HTML report.


1. Navigate to the project folder.

2. Create a virtual environment (recommended):
bash

python3 -m venv venv
source venv/bin/activate   # On Windows: venv\Scripts\activate

    Install dependencies – each project has its own requirements.txt or lists the required packages.

    Run the main script as described in the project’s section.

    Note: Some projects require system tools (e.g., nmap, subfinder, httpx, zeek). Installation instructions are provided per project.

    

Core Technologies

    requests, dnspython, socket, jinja2

Features

    Multi‑source subdomain enumeration (crt.sh, AlienVault, brute‑force)

    DNS record resolution (A, MX, TXT, NS)

    WHOIS lookup

    Email pattern harvesting (admin@, support@, etc.)

    Optional Shodan / Hunter.io integration (free API keys available)

Installation & Setup
bash

pip install requests dnspython python-whois jinja2

Usage
bash

python osint_recon_advanced.py example.com

Output

    osint_report_advanced.html – a visual dashboard with all intelligence.
