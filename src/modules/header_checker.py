"""
Security Headers Checker Module
Checks for missing or misconfigured HTTP security headers
"""

import requests
from utils.logger import setup_logger

logger = setup_logger()

# Security headers and their importance
SECURITY_HEADERS = {
    "Strict-Transport-Security": {
        "severity": "HIGH",
        "description": "HSTS header missing. Forces browsers to use HTTPS, "
                       "preventing protocol downgrade attacks and cookie hijacking.",
        "remediation": "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains"
    },
    "Content-Security-Policy": {
        "severity": "HIGH",
        "description": "CSP header missing. Without CSP, the browser has no policy "
                       "restricting which resources can load, enabling XSS attacks.",
        "remediation": "Add a Content-Security-Policy header. Start with: "
                       "Content-Security-Policy: default-src 'self'"
    },
    "X-Frame-Options": {
        "severity": "MEDIUM",
        "description": "X-Frame-Options missing. The site may be vulnerable to "
                       "clickjacking attacks via malicious iframes.",
        "remediation": "Add: X-Frame-Options: DENY or X-Frame-Options: SAMEORIGIN"
    },
    "X-Content-Type-Options": {
        "severity": "MEDIUM",
        "description": "X-Content-Type-Options missing. Browser may perform MIME "
                       "type sniffing, enabling content injection attacks.",
        "remediation": "Add: X-Content-Type-Options: nosniff"
    },
    "Referrer-Policy": {
        "severity": "LOW",
        "description": "Referrer-Policy header missing. Sensitive URL information "
                       "may be leaked to third-party sites via the Referer header.",
        "remediation": "Add: Referrer-Policy: strict-origin-when-cross-origin"
    },
    "Permissions-Policy": {
        "severity": "LOW",
        "description": "Permissions-Policy header missing. Browser features like "
                       "camera, microphone, geolocation are not explicitly restricted.",
        "remediation": "Add: Permissions-Policy: geolocation=(), microphone=(), camera=()"
    },
    "X-XSS-Protection": {
        "severity": "LOW",
        "description": "X-XSS-Protection header missing. Older browsers won't have "
                       "their built-in XSS filter enabled.",
        "remediation": "Add: X-XSS-Protection: 1; mode=block"
    }
}


class HeaderChecker:
    def __init__(self, target_url):
        self.target = target_url
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": "WebVulnScanner/1.0 (Educational Tool)"
        })

    def scan(self):
        """Check for missing security headers"""
        logger.info(f"[Headers] Checking: {self.target}")
        found = []

        try:
            response = self.session.get(self.target, timeout=10)
            response_headers = {k.lower(): v for k, v in response.headers.items()}

            for header, info in SECURITY_HEADERS.items():
                if header.lower() not in response_headers:
                    vuln = {
                        "type": f"Missing Security Header: {header}",
                        "severity": info["severity"],
                        "url": self.target,
                        "payload": "N/A",
                        "evidence": f"Header '{header}' not present in HTTP response",
                        "description": info["description"],
                        "remediation": info["remediation"]
                    }
                    found.append(vuln)
                    logger.warning(f"[Headers] Missing: {header} ({info['severity']})")
                else:
                    logger.info(f"[Headers] Present: {header} ✓")

        except requests.exceptions.RequestException as e:
            logger.error(f"[Headers] Could not connect to target: {e}")

        return found
