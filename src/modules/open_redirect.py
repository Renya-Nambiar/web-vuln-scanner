"""
Open Redirect Scanner Module
Tests for open redirect vulnerabilities in URL parameters
"""

import requests
from utils.logger import setup_logger

logger = setup_logger()

# Common redirect parameter names
REDIRECT_PARAMS = [
    "url", "redirect", "redirect_url", "next", "return",
    "return_url", "goto", "link", "target", "redir",
    "destination", "continue", "forward", "location"
]

# Test redirect destination
TEST_URL = "https://evil.example.com"


class OpenRedirectScanner:
    def __init__(self, target_url):
        self.target = target_url
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": "WebVulnScanner/1.0 (Educational Tool)"
        })

    def _test_redirect(self, param):
        """Test if a redirect parameter can be exploited"""
        try:
            test_url = f"{self.target}?{param}={TEST_URL}"
            response = self.session.get(test_url, timeout=10, allow_redirects=False)

            # Check if response redirects to our test URL
            if response.status_code in (301, 302, 303, 307, 308):
                location = response.headers.get("Location", "")
                if TEST_URL in location or "evil.example.com" in location:
                    return True, location

            # Also check meta refresh in body
            if TEST_URL in response.text:
                return True, "Reflected in body"

            return False, None

        except requests.exceptions.RequestException as e:
            logger.warning(f"[Redirect] Request failed: {e}")
            return False, None

    def scan(self):
        """Run open redirect scan"""
        logger.info(f"[Redirect] Scanning: {self.target}")
        found = []

        for param in REDIRECT_PARAMS:
            vulnerable, evidence = self._test_redirect(param)
            if vulnerable:
                vuln = {
                    "type": "Open Redirect",
                    "severity": "MEDIUM",
                    "url": f"{self.target}?{param}={TEST_URL}",
                    "payload": f"?{param}={TEST_URL}",
                    "evidence": f"Redirects to: {evidence}",
                    "description": f"Open redirect found via parameter '{param}'. "
                                   "Attackers can use this to redirect users to malicious sites "
                                   "while using your trusted domain as a disguise.",
                    "remediation": "Validate redirect URLs against an allowlist of trusted domains. "
                                   "Avoid using user-controlled input for redirect destinations. "
                                   "Use indirect references instead of direct URL values."
                }
                found.append(vuln)
                logger.warning(f"[Redirect] VULNERABLE! Parameter: {param}")

        if not found:
            logger.info("[Redirect] No Open Redirect vulnerabilities detected.")

        return found
