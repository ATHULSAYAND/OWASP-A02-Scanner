#!/usr/bin/env python3
"""
OWASP A02: Cryptographic Failures Scanner
Author: Security Tools Series
License: MIT
Description: Tests for weak cryptography, SSL/TLS issues, and data exposure
"""

import ssl
import socket
import requests
import argparse
import json
import hashlib
import base64
from urllib.parse import urlparse, urljoin
from datetime import datetime, timedelta
import warnings
from typing import List, Dict, Tuple
import sys

warnings.filterwarnings('ignore', message='Unverified HTTPS request')

class Colors:
    HEADER = '\033[95m'
    BLUE = '\033[94m'
    CYAN = '\033[96m'
    GREEN = '\033[92m'
    WARNING = '\033[93m'
    FAIL = '\033[91m'
    END = '\033[0m'
    BOLD = '\033[1m'

class CryptoFailureScanner:
    def __init__(self, target_url: str, verbose: bool = False):
        self.target_url = target_url.rstrip('/')
        self.parsed_url = urlparse(target_url)
        self.hostname = self.parsed_url.hostname
        self.port = self.parsed_url.port or (443 if self.parsed_url.scheme == 'https' else 80)
        self.verbose = verbose
        self.results = []
        
        # Weak ciphers to check for
        self.weak_ciphers = [
            'DES-CBC3-SHA', 'RC4-SHA', 'RC4-MD5', 'NULL-SHA', 'NULL-MD5',
            'EXP-RC4-MD5', 'EXP-DES-CBC-SHA', 'AECDH-NULL-SHA'
        ]
        
        # Weak protocols
        self.weak_protocols = ['SSLv2', 'SSLv3', 'TLSv1.0', 'TLSv1.1']
        
    def print_banner(self):
        banner = f"""
{Colors.CYAN}╔═══════════════════════════════════════════════════════════╗
║     OWASP A02: Cryptographic Failures Scanner v1.0       ║
║              SSL/TLS & Crypto Testing Tool                ║
╚═══════════════════════════════════════════════════════════╝{Colors.END}
{Colors.WARNING}[!] Educational purposes only - Test only authorized systems{Colors.END}
"""
        print(banner)

    def log(self, message: str, level: str = "INFO"):
        timestamp = datetime.now().strftime("%H:%M:%S")
        colors = {
            "INFO": Colors.BLUE,
            "SUCCESS": Colors.GREEN,
            "WARNING": Colors.WARNING,
            "ERROR": Colors.FAIL
        }
        print(f"[{timestamp}] {colors.get(level, '')}{message}{Colors.END}")

    def test_ssl_version(self) -> List[Dict]:
        """Test for weak SSL/TLS protocol versions"""
        self.log("Testing SSL/TLS protocol versions", "INFO")
        vulnerabilities = []
        
        protocol_map = {
            'SSLv2': ssl.PROTOCOL_SSLv23,
            'SSLv3': ssl.PROTOCOL_SSLv23,
            'TLSv1.0': ssl.PROTOCOL_TLSv1,
            'TLSv1.1': ssl.PROTOCOL_TLSv1_1,
        }
        
        for protocol_name, protocol_const in protocol_map.items():
            try:
                context = ssl.SSLContext(protocol_const)
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
                
                with socket.create_connection((self.hostname, self.port), timeout=5) as sock:
                    with context.wrap_socket(sock, server_hostname=self.hostname) as ssock:
                        vuln = {
                            "type": "Weak SSL/TLS Protocol",
                            "severity": "HIGH",
                            "protocol": protocol_name,
                            "detail": f"Server supports deprecated {protocol_name}",
                            "cipher": ssock.cipher()[0] if ssock.cipher() else "Unknown"
                        }
                        vulnerabilities.append(vuln)
                        self.log(f"Vulnerable: Server supports {protocol_name}", "WARNING")
                        
            except (ssl.SSLError, socket.error, AttributeError) as e:
                if self.verbose:
                    self.log(f"{protocol_name} not supported (Good)", "SUCCESS")
                    
        return vulnerabilities

    def test_certificate(self) -> List[Dict]:
        """Test SSL certificate validity and configuration"""
        self.log("Testing SSL certificate", "INFO")
        vulnerabilities = []
        
        try:
            context = ssl.create_default_context()
            
            with socket.create_connection((self.hostname, self.port), timeout=10) as sock:
                with context.wrap_socket(sock, server_hostname=self.hostname) as ssock:
                    cert = ssock.getpeercert()
                    
                    # Check certificate expiration
                    not_after = datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y %Z')
                    days_until_expiry = (not_after - datetime.now()).days
                    
                    if days_until_expiry < 0:
                        vuln = {
                            "type": "Expired Certificate",
                            "severity": "CRITICAL",
                            "detail": f"Certificate expired {abs(days_until_expiry)} days ago",
                            "expiry_date": cert['notAfter']
                        }
                        vulnerabilities.append(vuln)
                        self.log(f"Certificate EXPIRED {abs(days_until_expiry)} days ago!", "ERROR")
                        
                    elif days_until_expiry < 30:
                        vuln = {
                            "type": "Certificate Expiring Soon",
                            "severity": "MEDIUM",
                            "detail": f"Certificate expires in {days_until_expiry} days",
                            "expiry_date": cert['notAfter']
                        }
                        vulnerabilities.append(vuln)
                        self.log(f"Certificate expires in {days_until_expiry} days", "WARNING")
                    
                    # Check for self-signed certificate
                    issuer = dict(x[0] for x in cert['issuer'])
                    subject = dict(x[0] for x in cert['subject'])
                    
                    if issuer == subject:
                        vuln = {
                            "type": "Self-Signed Certificate",
                            "severity": "HIGH",
                            "detail": "Certificate is self-signed",
                            "issuer": issuer.get('organizationName', 'Unknown')
                        }
                        vulnerabilities.append(vuln)
                        self.log("Certificate is self-signed", "WARNING")
                    
                    # Check certificate key size
                    cipher_info = ssock.cipher()
                    if cipher_info and len(cipher_info) >= 3:
                        key_size = cipher_info[2]
                        if key_size < 2048:
                            vuln = {
                                "type": "Weak Certificate Key",
                                "severity": "HIGH",
                                "detail": f"Certificate uses {key_size}-bit key (minimum 2048 recommended)",
                                "key_size": key_size
                            }
                            vulnerabilities.append(vuln)
                            self.log(f"Weak key size: {key_size} bits", "WARNING")
                            
        except ssl.SSLError as e:
            vuln = {
                "type": "SSL Certificate Error",
                "severity": "HIGH",
                "detail": str(e)
            }
            vulnerabilities.append(vuln)
            self.log(f"SSL Error: {str(e)}", "ERROR")
            
        except socket.error as e:
            self.log(f"Connection error: {str(e)}", "ERROR")
            
        return vulnerabilities

    def test_cipher_suites(self) -> List[Dict]:
        """Test for weak cipher suites"""
        self.log("Testing cipher suites", "INFO")
        vulnerabilities = []
        
        try:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            
            with socket.create_connection((self.hostname, self.port), timeout=10) as sock:
                with context.wrap_socket(sock, server_hostname=self.hostname) as ssock:
                    cipher = ssock.cipher()
                    
                    if cipher:
                        cipher_name = cipher[0]
                        protocol = cipher[1]
                        key_bits = cipher[2]
                        
                        # Check for weak ciphers
                        if any(weak in cipher_name for weak in ['RC4', 'DES', 'MD5', 'NULL', 'EXPORT', 'anon']):
                            vuln = {
                                "type": "Weak Cipher Suite",
                                "severity": "HIGH",
                                "cipher": cipher_name,
                                "protocol": protocol,
                                "key_bits": key_bits,
                                "detail": f"Server uses weak cipher: {cipher_name}"
                            }
                            vulnerabilities.append(vuln)
                            self.log(f"Weak cipher detected: {cipher_name}", "WARNING")
                        
                        # Check for CBC mode ciphers (BEAST/Lucky13)
                        if 'CBC' in cipher_name and protocol in ['TLSv1.0', 'TLSv1.1']:
                            vuln = {
                                "type": "CBC Mode Cipher with Old TLS",
                                "severity": "MEDIUM",
                                "cipher": cipher_name,
                                "protocol": protocol,
                                "detail": "CBC mode cipher vulnerable to BEAST/Lucky13 attacks"
                            }
                            vulnerabilities.append(vuln)
                            self.log(f"CBC cipher with {protocol}: {cipher_name}", "WARNING")
                            
        except Exception as e:
            if self.verbose:
                self.log(f"Cipher test error: {str(e)}", "ERROR")
                
        return vulnerabilities

    def test_http_security_headers(self) -> List[Dict]:
        """Test for missing security headers related to crypto"""
        self.log("Testing HTTP security headers", "INFO")
        vulnerabilities = []
        
        try:
            response = requests.get(self.target_url, timeout=10, verify=False)
            headers = response.headers
            
            # Check HSTS
            if 'Strict-Transport-Security' not in headers:
                vuln = {
                    "type": "Missing HSTS Header",
                    "severity": "MEDIUM",
                    "detail": "Strict-Transport-Security header not set",
                    "recommendation": "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains"
                }
                vulnerabilities.append(vuln)
                self.log("Missing Strict-Transport-Security header", "WARNING")
            else:
                hsts = headers['Strict-Transport-Security']
                max_age = 0
                
                if 'max-age=' in hsts:
                    try:
                        max_age = int(hsts.split('max-age=')[1].split(';')[0])
                    except:
                        pass
                
                if max_age < 31536000:  # Less than 1 year
                    vuln = {
                        "type": "Weak HSTS Configuration",
                        "severity": "LOW",
                        "detail": f"HSTS max-age too short: {max_age} seconds",
                        "recommendation": "Use max-age=31536000 (1 year) or longer"
                    }
                    vulnerabilities.append(vuln)
                    self.log(f"HSTS max-age too short: {max_age}s", "WARNING")
            
            # Check for insecure Content-Security-Policy
            if 'Content-Security-Policy' in headers:
                csp = headers['Content-Security-Policy']
                if 'upgrade-insecure-requests' not in csp.lower():
                    vuln = {
                        "type": "CSP Missing upgrade-insecure-requests",
                        "severity": "LOW",
                        "detail": "CSP does not include upgrade-insecure-requests directive"
                    }
                    vulnerabilities.append(vuln)
                    
        except requests.exceptions.RequestException as e:
            if self.verbose:
                self.log(f"Header test error: {str(e)}", "ERROR")
                
        return vulnerabilities

    def test_mixed_content(self) -> List[Dict]:
        """Test for mixed content (HTTP resources on HTTPS pages)"""
        if self.parsed_url.scheme != 'https':
            return []
            
        self.log("Testing for mixed content", "INFO")
        vulnerabilities = []
        
        try:
            response = requests.get(self.target_url, timeout=10, verify=False)
            content = response.text.lower()
            
            # Look for HTTP resources
            http_patterns = [
                'src="http://',
                "src='http://",
                'href="http://',
                "href='http://",
                'url(http://',
            ]
            
            found_mixed = False
            for pattern in http_patterns:
                if pattern in content:
                    found_mixed = True
                    break
            
            if found_mixed:
                vuln = {
                    "type": "Mixed Content",
                    "severity": "MEDIUM",
                    "detail": "HTTPS page loads HTTP resources (images, scripts, stylesheets)",
                    "url": self.target_url
                }
                vulnerabilities.append(vuln)
                self.log("Mixed content detected", "WARNING")
                
        except requests.exceptions.RequestException as e:
            if self.verbose:
                self.log(f"Mixed content test error: {str(e)}", "ERROR")
                
        return vulnerabilities

    def test_sensitive_data_exposure(self) -> List[Dict]:
        """Test for potential sensitive data exposure"""
        self.log("Testing for sensitive data exposure", "INFO")
        vulnerabilities = []
        
        # Test common endpoints for data leakage
        test_endpoints = [
            '/.env',
            '/.git/config',
            '/config.php',
            '/wp-config.php',
            '/database.yml',
            '/config/database.yml',
            '/.aws/credentials',
            '/api/users',
            '/api/keys',
            '/backup.sql',
            '/dump.sql'
        ]
        
        for endpoint in test_endpoints:
            url = urljoin(self.target_url, endpoint)
            try:
                response = requests.get(url, timeout=5, verify=False)
                
                if response.status_code == 200:
                    # Check for potential sensitive data patterns
                    content = response.text.lower()
                    sensitive_patterns = [
                        'password', 'api_key', 'apikey', 'secret', 'token',
                        'private_key', 'aws_access', 'db_password', 'mysql'
                    ]
                    
                    if any(pattern in content for pattern in sensitive_patterns):
                        vuln = {
                            "type": "Sensitive Data Exposure",
                            "severity": "CRITICAL",
                            "url": url,
                            "detail": f"Sensitive configuration file exposed: {endpoint}",
                            "status_code": response.status_code
                        }
                        vulnerabilities.append(vuln)
                        self.log(f"Sensitive data exposed: {endpoint}", "ERROR")
                        
            except requests.exceptions.RequestException:
                pass
                
        return vulnerabilities

    def test_weak_hash_detection(self) -> List[Dict]:
        """Test common endpoints for weak hash usage indicators"""
        self.log("Testing for weak hash algorithm indicators", "INFO")
        vulnerabilities = []
        
        try:
            response = requests.get(self.target_url, timeout=10, verify=False)
            
            # Check for MD5/SHA1 in headers or content
            headers_str = str(response.headers).lower()
            
            if 'md5' in headers_str:
                vuln = {
                    "type": "Weak Hash Algorithm",
                    "severity": "MEDIUM",
                    "detail": "MD5 hash detected in HTTP headers",
                    "algorithm": "MD5"
                }
                vulnerabilities.append(vuln)
                self.log("MD5 hash usage detected", "WARNING")
            
            # Check Set-Cookie for secure flags
            if 'Set-Cookie' in response.headers:
                cookies = response.headers['Set-Cookie']
                if 'Secure' not in cookies:
                    vuln = {
                        "type": "Insecure Cookie",
                        "severity": "HIGH",
                        "detail": "Cookie set without Secure flag",
                        "recommendation": "Add Secure flag to all cookies"
                    }
                    vulnerabilities.append(vuln)
                    self.log("Cookie without Secure flag", "WARNING")
                
                if 'HttpOnly' not in cookies:
                    vuln = {
                        "type": "Cookie Missing HttpOnly",
                        "severity": "MEDIUM",
                        "detail": "Cookie set without HttpOnly flag"
                    }
                    vulnerabilities.append(vuln)
                    self.log("Cookie without HttpOnly flag", "WARNING")
                    
        except requests.exceptions.RequestException as e:
            if self.verbose:
                self.log(f"Hash detection error: {str(e)}", "ERROR")
                
        return vulnerabilities

    def generate_report(self, output_file: str = None):
        """Generate a detailed report of findings"""
        report = {
            "scan_time": datetime.now().isoformat(),
            "target": self.target_url,
            "hostname": self.hostname,
            "port": self.port,
            "total_vulnerabilities": len(self.results),
            "vulnerabilities": self.results,
            "summary": {
                "CRITICAL": len([v for v in self.results if v.get("severity") == "CRITICAL"]),
                "HIGH": len([v for v in self.results if v.get("severity") == "HIGH"]),
                "MEDIUM": len([v for v in self.results if v.get("severity") == "MEDIUM"]),
                "LOW": len([v for v in self.results if v.get("severity") == "LOW"])
            }
        }
        
        print(f"\n{Colors.HEADER}{'='*60}")
        print(f"CRYPTOGRAPHIC FAILURES SCAN REPORT")
        print(f"{'='*60}{Colors.END}")
        print(f"Target: {self.target_url}")
        print(f"Total Vulnerabilities Found: {len(self.results)}")
        print(f"  CRITICAL: {report['summary']['CRITICAL']}")
        print(f"  HIGH: {report['summary']['HIGH']}")
        print(f"  MEDIUM: {report['summary']['MEDIUM']}")
        print(f"  LOW: {report['summary']['LOW']}")
        print(f"{'='*60}\n")
        
        if output_file:
            with open(output_file, 'w') as f:
                json.dump(report, f, indent=2)
            self.log(f"Report saved to {output_file}", "SUCCESS")
        
        return report

    def run_full_scan(self):
        """Execute all cryptographic tests"""
        self.print_banner()
        self.log(f"Starting cryptographic scan on {self.target_url}", "INFO")
        
        # Only run SSL tests if HTTPS
        if self.parsed_url.scheme == 'https':
            self.results.extend(self.test_ssl_version())
            self.results.extend(self.test_certificate())
            self.results.extend(self.test_cipher_suites())
            self.results.extend(self.test_mixed_content())
        else:
            self.log("Target uses HTTP - HTTPS strongly recommended!", "WARNING")
            vuln = {
                "type": "Unencrypted HTTP",
                "severity": "HIGH",
                "detail": "Site uses HTTP instead of HTTPS",
                "url": self.target_url
            }
            self.results.append(vuln)
        
        # Run HTTP header tests
        self.results.extend(self.test_http_security_headers())
        
        # Test for sensitive data exposure
        self.results.extend(self.test_sensitive_data_exposure())
        
        # Test for weak hashes
        self.results.extend(self.test_weak_hash_detection())
        
        self.log("Scan completed", "SUCCESS")

def main():
    parser = argparse.ArgumentParser(
        description="OWASP A02: Cryptographic Failures Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 a02_scanner.py -u https://example.com
  python3 a02_scanner.py -u https://example.com -o crypto_report.json
  python3 a02_scanner.py -u https://example.com -v
        """
    )
    
    parser.add_argument("-u", "--url", required=True, help="Target URL")
    parser.add_argument("-o", "--output", help="Output JSON report file")
    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose output")
    
    args = parser.parse_args()
    
    # Validate URL
    parsed = urlparse(args.url)
    if not parsed.scheme or not parsed.netloc:
        print(f"{Colors.FAIL}[ERROR] Invalid URL format{Colors.END}")
        sys.exit(1)
    
    scanner = CryptoFailureScanner(args.url, args.verbose)
    scanner.run_full_scan()
    scanner.generate_report(args.output)

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print(f"\n{Colors.WARNING}[!] Scan interrupted by user{Colors.END}")
        sys.exit(0)
    except Exception as e:
        print(f"{Colors.FAIL}[ERROR] {str(e)}{Colors.END}")
        sys.exit(1)
