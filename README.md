# PhishGuard Analyzer

A web-based **Phishing vs. Legitimate URL Risk Analyzer & Online Safety Awareness Tool** built with Python, Flask, and SQLite. PhishGuard Analyzer inspects user-submitted URLs using transparent heuristic rules, assigns an explainable risk score (`Low`, `Medium`, or `High`), highlights common phishing indicators, and logs scan history in a local relational database.

# Problem Statement

Many internet users struggle to distinguish legitimate websites from deceptive lookalike links, making them vulnerable to credential theft, financial fraud, and social engineering attacks. PhishGuard Analyzer addresses this gap by giving users an accessible tool to inspect suspicious links before interacting with them while explaining *why* specific URL patterns indicate elevated risk.

# Key Features

**Heuristic URL Risk Scoring (`analyzer.py`):** Evaluates URLs across multiple structural and lexical signals—including HTTP vs. HTTPS usage, embedded `@` symbols, raw IPv4 hosts, excessive subdomains, hyphenated lookalike domains, unusually long URLs, and urgency/credential keywords—to produce a `0–100` risk score.
**Explainable Breakdown:** Displays clear, human-readable reasons for every triggered rule so users understand the exact red flags rather than relying on an opaque label.
**Online Safety Awareness Guide ("Spot the Phish"):** Highlights common social engineering and URL manipulation techniques to help users recognize deceptive links independently.
**Persistent Scan History (`SQLite`):** Stores evaluated URLs, risk scores, risk classifications, triggered reasons, and UTC timestamps in a local SQLite database (`scans.db`) and renders recent activity in the web interface.

# Tech Stack

**Backend:** Python, Flask
**Detection Engine:** Python standard library (`urllib.parse`, `re`)
**Database:** SQLite (`sqlite3`)
**Frontend:** HTML5, CSS3 (Jinja2 templates)
**Version Control:** Git & GitHub

# Project Structure

```text
phishguard-analyzer/
├── static/
│   └── style.css          # Dark-mode UI styling and risk badges
├── templates/
│   └── index.html         # Web interface, educational tips, and scan history table
├── analyzer.py            # Modular heuristic URL scoring engine
├── app.py                 # Flask routes and SQLite persistence layer
├── requirements.txt       # Python dependencies
├── .gitignore             # Excludes venv/, __pycache__/, and local scans.db
├── LICENSE                # MIT License
└── README.md              # Project documentation

Getting Started (Local Setup)

1. Clone the Repository

git clone [https://github.com/Samruddhi-Sadme/phishguard-analyzer.git](https://github.com/Samruddhi-Sadme/phishguard-analyzer.git)
cd phishguard-analyzer

2. Create and Activate a Virtual Environment
Windows (PowerShell):

python -m venv venv
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\venv\Scripts\Activate.ps1

macOS / Linux:
python3 -m venv venv
source venv/bin/activate

3. Install Dependencies
pip install -r requirements.txt

4. Run the Application
python app.py

Open your browser and navigate to http://127.0.0.1:5000.

Sample Test Inputs

Low-Risk Example: https://www.python.org
High-Risk Example (Synthetic Test Case): http://192.168.1.10/login-verify-account@example.com

Limitations & Security Notes
Heuristic Scope: Current detection relies on lexical and structural URL heuristics rather than live external threat-intelligence feeds or active page crawling. Both false positives (e.g., legitimate sites using hyphens or HTTP in local/test environments) and false negatives (e.g., newly registered lookalike domains without obvious keyword patterns) are possible.

Advisory Use Only: Results are intended for educational awareness and preliminary triage; users should always verify sender identity and domain authenticity independently.

Future Scope

Domain Age & WHOIS Inspection: Flag newly registered domains commonly used in short-lived phishing campaigns.
TLS/SSL Certificate Metadata Checks: Inspect certificate issuer, validity window, and subject alignment.
Threat Intelligence API Enrichment: Cross-check URLs against public reputation feeds (such as PhishTank or URLhaus).
Interactive "Spot the Phish" Quiz Mode: Add side-by-side simulated email/landing page comparisons for user training.

Browser Extension Integration: Provide real-time warning badges directly inside the browser.
