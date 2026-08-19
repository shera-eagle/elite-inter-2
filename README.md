# Task 2 - Web Application Vulnerability Scanner

A Python-based scanner to identify common web vulnerabilities (SQL Injection, XSS) in web applications.

## ⚠️ Legal Warning
**Only scan applications you own or have explicit written permission to test!**
- Use with local test apps: DVWA, OWASP Juice Shop, or your own sandbox
- Scanning third-party sites without authorization is illegal

## Features
- Crawls target website to discover pages and forms
- Tests for SQL Injection vulnerabilities
- Tests for Cross-Site Scripting (XSS) vulnerabilities
- Tests URL parameters for vulnerabilities
- Configurable crawl depth and request delay
- JSON report output

## Requirements
- Python 3.9+
- `requests` library
- `beautifulsoup4` library

## Installation
```bash
cd Task2_WebVulnScanner
pip install -r requirements.txt
```

## Usage
```bash
# Basic scan
python web_vuln_scanner.py http://localhost:3000

# With custom depth and delay
python web_vuln_scanner.py http://localhost:3000 -d 3 --delay 2.0

# Save report to JSON
python web_vuln_scanner.py http://localhost:3000 -o report.json
```

## Example Output
```
Starting scan on: http://localhost:3000
Max depth: 2, Delay: 1.0s
------------------------------------------------------------
[Crawling] http://localhost:3000
[Crawling] http://localhost:3000/login
[Crawling] http://localhost:3000/search

Discovered 15 URLs and 4 forms

Testing forms for vulnerabilities...
  Testing form at: http://localhost:3000/login
  Testing form at: http://localhost:3000/search

Testing URL parameters...

============================================================
VULNERABILITY SCAN REPORT
============================================================
Target: http://localhost:3000
Pages crawled: 15
Forms tested: 4
Vulnerabilities found: 2
------------------------------------------------------------

HIGH SEVERITY (1):
  1. SQL Injection
     URL: http://localhost:3000/login
     Method: POST
     Parameter: username
     Payload: ' OR '1'='1
     Evidence: SQL error pattern matched: sql syntax.*mysql

MEDIUM SEVERITY (1):
  1. Cross-Site Scripting (XSS)
     URL: http://localhost:3000/search
     Method: GET
     Parameter: q
     Payload: <script>alert('XSS')</script>
     Evidence: Payload reflected in response
============================================================
```

## Test Targets
Set up a safe test environment:
- **DVWA**: `docker run -d -p 80:80 vulnerables/web-dvwa`
- **OWASP Juice Shop**: `docker run -d -p 3000:3000 bkimminich/juice-shop`

## How It Works
1. **Crawling**: Discovers all pages and forms on the target site
2. **Form Analysis**: Extracts form actions, methods, and input fields
3. **SQL Injection Testing**: Sends SQL payloads, checks for error patterns
4. **XSS Testing**: Sends XSS payloads, checks for reflection in response
5. **Parameter Testing**: Tests URL query parameters for both vulnerability types

## Payloads Used
### SQL Injection
- `'`, `"`
- `' OR '1'='1`, `" OR "1"="1`
- `' OR '1'='1' --`
- `'; DROP TABLE users; --`
- `admin'--`

### XSS
- `<script>alert('XSS')</script>`
- `<img src=x onerror=alert('XSS')>`
- `<svg onload=alert('XSS')>`
- `javascript:alert('XSS')`

## Limitations
- Basic scanner for educational purposes
- Does not handle complex authentication
- Limited to reflected XSS and error-based SQLi
- No blind SQL injection detection
- No CSRF, SSRF, or other vulnerability types

## Ethical Use
- Only test on authorized systems
- Report findings responsibly
- Do not exploit vulnerabilities
- Follow responsible disclosure practices