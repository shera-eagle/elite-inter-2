#!/usr/bin/env python3
"""
Web Application Vulnerability Scanner
Identifies common vulnerabilities: SQL Injection, XSS
Only test on applications you own or have explicit permission to test!
"""

import requests
from bs4 import BeautifulSoup
import re
import argparse
import sys
from urllib.parse import urljoin, urlparse, parse_qs
from typing import List, Dict, Set, Optional
import time


class VulnerabilityScanner:
    def __init__(self, target_url: str, max_depth: int = 2, delay: float = 1.0):
        self.target_url = target_url.rstrip('/')
        self.base_domain = urlparse(target_url).netloc
        self.max_depth = max_depth
        self.delay = delay
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) VulnScanner/1.0'
        })
        self.visited_urls: Set[str] = set()
        self.forms: List[Dict] = []
        self.vulnerabilities: List[Dict] = []
        
        # SQL Injection payloads
        self.sqli_payloads = [
            "'",
            "\"",
            "' OR '1'='1",
            "\" OR \"1\"=\"1",
            "' OR '1'='1' --",
            "\" OR \"1\"=\"1\" --",
            "'; DROP TABLE users; --",
            "1' UNION SELECT NULL,NULL,NULL--",
            "admin'--",
            "' OR 1=1#"
        ]
        
        # XSS payloads
        self.xss_payloads = [
            "<script>alert('XSS')</script>",
            "<img src=x onerror=alert('XSS')>",
            "<svg onload=alert('XSS')>",
            "javascript:alert('XSS')",
            "<body onload=alert('XSS')>",
            "<input onfocus=alert('XSS') autofocus>",
            "<details open ontoggle=alert('XSS')>"
        ]
        
        # Error patterns for SQL injection detection
        self.sql_errors = [
            r"sql syntax.*mysql",
            r"warning.*mysql",
            r"valid mysql result",
            r"mysqlclient",
            r"postgresql.*error",
            r"warning.*pg_",
            r"valid postgresql result",
            r"Npgsql",
            r"Driver.*SQL.*Server",
            r"OLE DB.*SQL Server",
            r"(\W|\A)ODBC.*Driver",
            r"SQLServer JDBC Driver",
            r"SQLite/JDBCDriver",
            r"SQLite.Exception",
            r"System.Data.SQLite.SQLiteException",
            r"Warning.*sqlite_",
            r"warning.*SQLite3::",
            r"\[SQLite Error\]",
            r"SQLite3::",
            r"ORA-\d{5}",
            r"Oracle error",
            r"Oracle.*Driver",
            r"Warning.*oci_",
            r"Warning.*ora_"
        ]

    def is_same_domain(self, url: str) -> bool:
        """Check if URL belongs to the same domain."""
        return urlparse(url).netloc == self.base_domain

    def normalize_url(self, url: str) -> str:
        """Normalize URL by removing fragments and query parameters for visited tracking."""
        parsed = urlparse(url)
        return f"{parsed.scheme}://{parsed.netloc}{parsed.path}"

    def crawl(self, url: str, depth: int = 0) -> None:
        """Crawl the website to discover pages and forms."""
        if depth > self.max_depth:
            return
        
        normalized = self.normalize_url(url)
        if normalized in self.visited_urls:
            return
        
        self.visited_urls.add(normalized)
        
        try:
            print(f"[Crawling] {url}")
            response = self.session.get(url, timeout=10)
            time.sleep(self.delay)
            
            if response.status_code != 200:
                return
            
            soup = BeautifulSoup(response.text, 'html.parser')
            
            # Find forms
            for form in soup.find_all('form'):
                form_info = self.parse_form(form, url)
                if form_info:
                    self.forms.append(form_info)
            
            # Find links
            for link in soup.find_all('a', href=True):
                href = link['href']
                absolute_url = urljoin(url, href)
                if self.is_same_domain(absolute_url):
                    self.crawl(absolute_url, depth + 1)
                    
        except requests.RequestException as e:
            print(f"[Error] Failed to crawl {url}: {e}")

    def parse_form(self, form, base_url: str) -> Optional[Dict]:
        """Extract form details."""
        action = form.get('action', '')
        method = form.get('method', 'get').lower()
        action_url = urljoin(base_url, action) if action else base_url
        
        inputs = []
        for input_tag in form.find_all(['input', 'textarea', 'select']):
            input_type = input_tag.get('type', 'text')
            name = input_tag.get('name')
            value = input_tag.get('value', '')
            
            if name and input_type not in ['submit', 'button', 'image', 'reset', 'file']:
                inputs.append({
                    'name': name,
                    'type': input_type,
                    'value': value
                })
        
        if inputs:
            return {
                'action': action_url,
                'method': method,
                'inputs': inputs,
                'page_url': base_url
            }
        return None

    def test_sql_injection(self, form: Dict) -> List[Dict]:
        """Test form for SQL injection vulnerabilities."""
        vulns = []
        action = form['action']
        method = form['method']
        inputs = form['inputs']
        
        for payload in self.sqli_payloads:
            data = {}
            for inp in inputs:
                data[inp['name']] = payload
            
            try:
                if method == 'post':
                    response = self.session.post(action, data=data, timeout=10)
                else:
                    response = self.session.get(action, params=data, timeout=10)
                
                time.sleep(self.delay)
                
                # Check for SQL errors in response
                for error_pattern in self.sql_errors:
                    if re.search(error_pattern, response.text, re.IGNORECASE):
                        vulns.append({
                            'type': 'SQL Injection',
                            'url': action,
                            'method': method.upper(),
                            'parameter': list(data.keys())[0] if data else 'unknown',
                            'payload': payload,
                            'evidence': f"SQL error pattern matched: {error_pattern}",
                            'severity': 'HIGH'
                        })
                        break
                        
            except requests.RequestException as e:
                print(f"[Error] SQLi test failed for {action}: {e}")
        
        return vulns

    def test_xss(self, form: Dict) -> List[Dict]:
        """Test form for XSS vulnerabilities."""
        vulns = []
        action = form['action']
        method = form['method']
        inputs = form['inputs']
        
        for payload in self.xss_payloads:
            data = {}
            for inp in inputs:
                data[inp['name']] = payload
            
            try:
                if method == 'post':
                    response = self.session.post(action, data=data, timeout=10)
                else:
                    response = self.session.get(action, params=data, timeout=10)
                
                time.sleep(self.delay)
                
                # Check if payload is reflected in response
                if payload in response.text:
                    vulns.append({
                        'type': 'Cross-Site Scripting (XSS)',
                        'url': action,
                        'method': method.upper(),
                        'parameter': list(data.keys())[0] if data else 'unknown',
                        'payload': payload,
                        'evidence': 'Payload reflected in response',
                        'severity': 'MEDIUM'
                    })
                    break
                    
            except requests.RequestException as e:
                print(f"[Error] XSS test failed for {action}: {e}")
        
        return vulns

    def test_url_parameters(self, url: str) -> List[Dict]:
        """Test URL parameters for vulnerabilities."""
        vulns = []
        parsed = urlparse(url)
        params = parse_qs(parsed.query)
        
        if not params:
            return vulns
        
        base_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
        
        for param_name in params:
            for payload in self.sqli_payloads + self.xss_payloads:
                test_params = params.copy()
                test_params[param_name] = [payload]
                
                # Reconstruct query string
                query_parts = []
                for k, v in test_params.items():
                    query_parts.append(f"{k}={v[0]}")
                test_url = f"{base_url}?{'&'.join(query_parts)}"
                
                try:
                    response = self.session.get(test_url, timeout=10)
                    time.sleep(self.delay)
                    
                    # Check SQL errors
                    for error_pattern in self.sql_errors:
                        if re.search(error_pattern, response.text, re.IGNORECASE):
                            vulns.append({
                                'type': 'SQL Injection (URL Parameter)',
                                'url': test_url,
                                'method': 'GET',
                                'parameter': param_name,
                                'payload': payload,
                                'evidence': f"SQL error pattern matched: {error_pattern}",
                                'severity': 'HIGH'
                            })
                            break
                    
                    # Check XSS reflection
                    if payload in response.text:
                        vulns.append({
                            'type': 'Cross-Site Scripting (XSS) (URL Parameter)',
                            'url': test_url,
                            'method': 'GET',
                            'parameter': param_name,
                            'payload': payload,
                            'evidence': 'Payload reflected in response',
                            'severity': 'MEDIUM'
                        })
                        break
                        
                except requests.RequestException as e:
                    print(f"[Error] Parameter test failed for {test_url}: {e}")
        
        return vulns

    def scan(self) -> List[Dict]:
        """Run complete vulnerability scan."""
        print(f"Starting scan on: {self.target_url}")
        print(f"Max depth: {self.max_depth}, Delay: {self.delay}s")
        print("-" * 60)
        
        # Crawl the site
        self.crawl(self.target_url)
        print(f"\nDiscovered {len(self.visited_urls)} URLs and {len(self.forms)} forms")
        
        # Test forms
        print("\nTesting forms for vulnerabilities...")
        for form in self.forms:
            print(f"  Testing form at: {form['action']}")
            self.vulnerabilities.extend(self.test_sql_injection(form))
            self.vulnerabilities.extend(self.test_xss(form))
        
        # Test URL parameters
        print("\nTesting URL parameters...")
        for url in self.visited_urls:
            self.vulnerabilities.extend(self.test_url_parameters(url))
        
        return self.vulnerabilities

    def report(self) -> None:
        """Print vulnerability report."""
        print("\n" + "="*60)
        print("VULNERABILITY SCAN REPORT")
        print("="*60)
        print(f"Target: {self.target_url}")
        print(f"Pages crawled: {len(self.visited_urls)}")
        print(f"Forms tested: {len(self.forms)}")
        print(f"Vulnerabilities found: {len(self.vulnerabilities)}")
        print("-"*60)
        
        if not self.vulnerabilities:
            print("No vulnerabilities detected.")
        else:
            # Group by severity
            high = [v for v in self.vulnerabilities if v['severity'] == 'HIGH']
            medium = [v for v in self.vulnerabilities if v['severity'] == 'MEDIUM']
            low = [v for v in self.vulnerabilities if v['severity'] == 'LOW']
            
            for severity, vulns in [('HIGH', high), ('MEDIUM', medium), ('LOW', low)]:
                if vulns:
                    print(f"\n{severity} SEVERITY ({len(vulns)}):")
                    for i, vuln in enumerate(vulns, 1):
                        print(f"  {i}. {vuln['type']}")
                        print(f"     URL: {vuln['url']}")
                        print(f"     Method: {vuln['method']}")
                        print(f"     Parameter: {vuln['parameter']}")
                        print(f"     Payload: {vuln['payload'][:50]}...")
                        print(f"     Evidence: {vuln['evidence']}")
        
        print("="*60)


def main():
    parser = argparse.ArgumentParser(description="Web Application Vulnerability Scanner")
    parser.add_argument('url', help='Target URL (e.g., http://localhost:3000)')
    parser.add_argument('-d', '--depth', type=int, default=2, help='Max crawl depth (default: 2)')
    parser.add_argument('--delay', type=float, default=1.0, help='Delay between requests (default: 1.0s)')
    parser.add_argument('-o', '--output', help='Output report to JSON file')
    
    args = parser.parse_args()
    
    # Safety warning
    print("="*60)
    print("⚠️  LEGAL WARNING ⚠️")
    print("Only scan applications you own or have explicit permission to test!")
    print("Scanning unauthorized targets is illegal.")
    print("="*60)
    
    confirm = input("Do you have authorization to scan this target? (yes/no): ")
    if confirm.lower() != 'yes':
        print("Scan aborted. Exiting.")
        sys.exit(1)
    
    scanner = VulnerabilityScanner(args.url, args.depth, args.delay)
    vulnerabilities = scanner.scan()
    scanner.report()
    
    if args.output:
        import json
        with open(args.output, 'w') as f:
            json.dump(vulnerabilities, f, indent=2)
        print(f"\nReport saved to {args.output}")


if __name__ == "__main__":
    main()