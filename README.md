# 🔍 Web Vulnerability Scanner

![Python](https://img.shields.io/badge/Python-3.8%2B-blue?style=flat-square&logo=python)
![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)
![Status](https://img.shields.io/badge/Status-Active-brightgreen?style=flat-square)
![Security](https://img.shields.io/badge/Purpose-Educational-orange?style=flat-square)

A Python-based web vulnerability scanner that detects common web application security issues including SQL Injection, Cross-Site Scripting (XSS), Open Redirects, and missing HTTP Security Headers.

> ⚠️ **Disclaimer:** This tool is developed for **educational purposes only** as part of a Post Graduate Cybersecurity program. Only use it against systems you own or have **explicit written permission** to test. Unauthorized scanning is illegal.

---

## 📌 Features

| Module | Vulnerability | Severity |
|---|---|---|
| `sql_injection.py` | SQL Injection (Error-based, UNION-based) | 🔴 HIGH |
| `xss.py` | Reflected XSS (URL params + Forms) | 🔴 HIGH |
| `open_redirect.py` | Open Redirect via common parameters | 🟠 MEDIUM |
| `header_checker.py` | Missing HTTP Security Headers | 🟡 LOW–HIGH |
| `report.py` | HTML Report Generation | — |

---

## 🛠️ Installation

### Prerequisites
- Python 3.8+
- pip

### Clone and Setup

```bash
# Clone the repository
git clone https://github.com/yourusername/web-vuln-scanner.git
cd web-vuln-scanner

# Create a virtual environment (recommended)
python3 -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt
```

---

## 🚀 Usage

```bash
cd src

# Run all scans
python scanner.py -u http://target-url.com --all

# Run specific scans
python scanner.py -u http://target-url.com --sqli
python scanner.py -u http://target-url.com --xss
python scanner.py -u http://target-url.com --redirect
python scanner.py -u http://target-url.com --headers

# Custom output path
python scanner.py -u http://target-url.com --all -o ../reports/my_report.html
```

### Example — Test Against DVWA (Local Lab)

```bash
# Start DVWA via Docker
docker run --rm -it -p 80:80 vulnerables/web-dvwa

# Run scanner against it
python scanner.py -u http://localhost --all
```

---

## 📊 Sample Output

```
╔══════════════════════════════════════════════╗
║         Web Vulnerability Scanner           ║
║         PG Cybersecurity Project            ║
╚══════════════════════════════════════════════╝

10:32:14 [INFO] Target: http://localhost
10:32:14 [INFO] [SQLi] Scanning: http://localhost
10:32:15 [WARNING] [SQLi] VULNERABLE! Payload: ' OR '1'='1
10:32:16 [INFO] [XSS] Found 3 forms to test
10:32:18 [WARNING] [XSS] VULNERABLE via form! Payload: <script>alert('XSS')</script>
10:32:19 [WARNING] [Headers] Missing: Content-Security-Policy (HIGH)

==================================================
  Scan Complete!
  Total Vulnerabilities Found : 5
  HIGH   : 3
  MEDIUM : 1
  LOW    : 1
  Report saved to: reports/report.html
==================================================
```

---

## 📁 Project Structure

```
web-vuln-scanner/
├── src/
│   ├── scanner.py              ← Main entry point
│   ├── modules/
│   │   ├── sql_injection.py    ← SQLi detection
│   │   ├── xss.py              ← XSS detection
│   │   ├── open_redirect.py    ← Open redirect detection
│   │   ├── header_checker.py   ← Security header analysis
│   │   └── report.py           ← HTML report generator
│   └── utils/
│       └── logger.py           ← Logging utility
├── reports/                    ← Generated scan reports (gitignored)
├── demo/                       ← Screenshots and demo GIFs
├── requirements.txt
├── .gitignore
└── README.md
```

---

## 🧪 Lab Setup for Testing

This scanner is designed to be tested safely against **DVWA (Damn Vulnerable Web Application)**:

```bash
# Install Docker on Kali Linux
sudo apt install docker.io -y
sudo systemctl start docker

# Run DVWA
docker run --rm -it -p 80:80 vulnerables/web-dvwa

# Open browser → http://localhost → Create Database → Login (admin/password)
# Set Security Level to Low
# Then run the scanner!
```

---

## 🔐 Vulnerabilities Explained

### SQL Injection
Occurs when user input is directly embedded into SQL queries without sanitization. Allows attackers to read, modify, or delete database contents.

### Cross-Site Scripting (XSS)
Occurs when user input is reflected in the page without encoding. Allows attackers to execute malicious scripts in a victim's browser.

### Open Redirect
Occurs when an application redirects users to an attacker-controlled URL using a parameter. Used in phishing attacks.

### Missing Security Headers
HTTP response headers that improve security posture — CSP, HSTS, X-Frame-Options, etc.

---

## 🗺️ Roadmap

- [x] SQL Injection detection
- [x] XSS detection (URL + Forms)
- [x] Open Redirect detection
- [x] Security Headers check
- [x] HTML Report generation
- [ ] JSON output support
- [ ] Command injection detection
- [ ] Directory traversal detection
- [ ] CSRF detection
- [ ] Subdomain enumeration
- [ ] Login brute force module

---

## 📚 References

- [OWASP Top 10](https://owasp.org/www-project-top-ten/)
- [PortSwigger Web Security Academy](https://portswigger.net/web-security)
- [DVWA Project](https://dvwa.co.uk/)

---

## 📄 License

This project is licensed under the MIT License — see [LICENSE](LICENSE) for details.

---

## 👨‍💻 Author

**Your Name**
PG Student — Cybersecurity
[GitHub](https://github.com/yourusername) | [LinkedIn](https://linkedin.com/in/yourprofile)

---

*Built as part of a Post Graduate Cybersecurity program. For educational and research purposes only.*
