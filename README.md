# OWASP A02: Cryptographic Failures Scanner

A professional security testing tool for detecting cryptographic vulnerabilities and SSL/TLS misconfigurations (OWASP Top 10 - A02).

## ⚠️ Disclaimer

**For educational and authorized testing purposes only.** Only test systems you own or have explicit permission to test.

## Features

- 🔒 **SSL/TLS Protocol Testing** - Detects weak protocols (SSLv2, SSLv3, TLSv1.0)
- 📜 **Certificate Validation** - Checks expiration, self-signed certs, key strength
- 🔐 **Cipher Suite Analysis** - Identifies weak encryption algorithms
- 🛡️ **Security Headers** - Tests HSTS and other crypto-related headers
- 🔍 **Mixed Content Detection** - Finds HTTP resources on HTTPS pages
- 💾 **Sensitive Data Exposure** - Scans for exposed config files
- 🍪 **Cookie Security** - Checks Secure and HttpOnly flags
- 📊 **JSON Reports** - Detailed vulnerability reports

## Installation
```bash
# Clone the repository
git clone https://github.com/YOUR_USERNAME/OWASP-A02-Scanner.git
cd OWASP-A02-Scanner

# Install dependencies
pip3 install -r requirements.txt

# Make executable
chmod +x a02_scanner.py
```

## Usage

### Basic Scan
```bash
python3 a02_scanner.py -u https://example.com
```

### Generate Report
```bash
python3 a02_scanner.py -u https://example.com -o report.json
```

### Verbose Mode
```bash
python3 a02_scanner.py -u https://example.com -v
```

## What It Tests

### SSL/TLS Configuration
- Weak protocol versions (SSLv2, SSLv3, TLSv1.0, TLSv1.1)
- Certificate expiration and validity
- Self-signed certificates
- Weak cipher suites (RC4, DES, MD5, NULL)
- CBC mode vulnerabilities (BEAST, Lucky13)

### HTTP Security
- Missing HSTS headers
- Weak HSTS configuration
- Missing CSP directives
- Insecure cookies (no Secure/HttpOnly flags)

### Data Protection
- Mixed content (HTTP on HTTPS pages)
- Exposed configuration files (.env, config.php, etc.)
- Weak hash algorithm usage (MD5, SHA1)
- Sensitive data in accessible endpoints

## Command-Line Options
```
-u, --url          Target URL (required)
-o, --output       Output JSON report file
-v, --verbose      Verbose output
```

## Sample Output
```
╔═══════════════════════════════════════════════════════════╗
║     OWASP A02: Cryptographic Failures Scanner v1.0       ║
║              SSL/TLS & Crypto Testing Tool                ║
╚═══════════════════════════════════════════════════════════╝

[12:34:56] Starting cryptographic scan on https://example.com
[12:34:57] Testing SSL/TLS protocol versions
[12:34:58] Vulnerable: Server supports TLSv1.0
[12:34:59] Testing SSL certificate
[12:35:00] Certificate expires in 25 days
[12:35:01] Testing cipher suites
[12:35:02] Weak cipher detected: DES-CBC3-SHA
[12:35:03] Testing HTTP security headers
[12:35:04] Missing Strict-Transport-Security header
[12:35:05] Scan completed

============================================================
CRYPTOGRAPHIC FAILURES SCAN REPORT
============================================================
Target: https://example.com
Total Vulnerabilities Found: 4
  CRITICAL: 0
  HIGH: 2
  MEDIUM: 2
  LOW: 0
============================================================
```

## Part of OWASP Top 10 Series

This is Tool #2 in a series covering all OWASP Top 10 vulnerabilities:
- ✅ A01: Broken Access Control
- ✅ A02: Cryptographic Failures (this tool)
- ⏳ A03: Injection
- ⏳ A04: Insecure Design
- ⏳ A05: Security Misconfiguration
- ⏳ A06: Vulnerable and Outdated Components
- ⏳ A07: Identification and Authentication Failures
- ⏳ A08: Software and Data Integrity Failures
- ⏳ A09: Security Logging and Monitoring Failures
- ⏳ A10: Server-Side Request Forgery (SSRF)

## Common Issues Found

### Critical
- Expired SSL certificates
- Sensitive data exposure (.env files, database configs)

### High
- Weak SSL/TLS protocols (SSLv3, TLSv1.0)
- Self-signed certificates in production
- Weak cipher suites
- HTTP instead of HTTPS
- Cookies without Secure flag

### Medium
- HSTS header missing or misconfigured
- Mixed content issues
- Certificate expiring soon
- Cookies without HttpOnly flag

## Testing Safely

Always ensure you have:
- Written permission to test the target system
- Legal authorization for security testing
- Understanding of your local laws regarding security testing

## Contributing

Contributions are welcome! Please feel free to submit a Pull Request.

## License

MIT License - See LICENSE file for details

## Author

Created as part of the OWASP Top 10 Security Tools Series

## Support

If you find this tool useful, please ⭐ star the repository!

## Links

- [OWASP A02:2021 – Cryptographic Failures](https://owasp.org/Top10/A02_2021-Cryptographic_Failures/)
- [Tool #1: A01 Scanner](https://github.com/YOUR_USERNAME/OWASP-A01-Scanner)
