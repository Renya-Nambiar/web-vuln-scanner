#!/usr/bin/env python3
"""
Web Vulnerability Scanner
Author: Renya-Nambiar
Description: Scans web applications for common vulnerabilities
             including SQLi, XSS, Open Redirect, and more.
"""

import argparse
import sys
from datetime import datetime
from modules.sql_injection import SQLiScanner
from modules.xss import XSSScanner
from modules.open_redirect import OpenRedirectScanner
from modules.header_checker import HeaderChecker
from modules.report import ReportGenerator
from utils.logger import setup_logger

logger = setup_logger()

BANNER = """
╔══════════════════════════════════════════════╗
║         Web Vulnerability Scanner           ║
║         PG Cybersecurity Project            ║
║         github.com/Renya-Nambiar/web-vuln-scanner ║
╚══════════════════════════════════════════════╝
"""

def parse_args():
    parser = argparse.ArgumentParser(
        description="Web Vulnerability Scanner - Scan websites for common vulnerabilities"
    )
    parser.add_argument("-u", "--url", required=True, help="Target URL (e.g. http://localhost)")
    parser.add_argument("-o", "--output", default="reports/report.html", help="Output report path")
    parser.add_argument("--sqli", action="store_true", help="Run SQL Injection scan")
    parser.add_argument("--xss", action="store_true", help="Run XSS scan")
    parser.add_argument("--redirect", action="store_true", help="Run Open Redirect scan")
    parser.add_argument("--headers", action="store_true", help="Check Security Headers")
    parser.add_argument("--all", action="store_true", help="Run all scans")
    return parser.parse_args()


def main():
    print(BANNER)
    args = parse_args()

    target = args.url.rstrip("/")
    logger.info(f"Target: {target}")
    logger.info(f"Scan started at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")

    results = {
        "target": target,
        "scan_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "vulnerabilities": []
    }

    run_all = args.all

    if run_all or args.sqli:
        logger.info("[*] Running SQL Injection scan...")
        sqli = SQLiScanner(target)
        sqli_results = sqli.scan()
        results["vulnerabilities"].extend(sqli_results)

    if run_all or args.xss:
        logger.info("[*] Running XSS scan...")
        xss = XSSScanner(target)
        xss_results = xss.scan()
        results["vulnerabilities"].extend(xss_results)

    if run_all or args.redirect:
        logger.info("[*] Running Open Redirect scan...")
        redirect = OpenRedirectScanner(target)
        redirect_results = redirect.scan()
        results["vulnerabilities"].extend(redirect_results)

    if run_all or args.headers:
        logger.info("[*] Checking Security Headers...")
        headers = HeaderChecker(target)
        header_results = headers.scan()
        results["vulnerabilities"].extend(header_results)

    # Generate Report
    report = ReportGenerator(results, args.output)
    report.generate()

    total = len(results["vulnerabilities"])
    high = sum(1 for v in results["vulnerabilities"] if v.get("severity") == "HIGH")
    medium = sum(1 for v in results["vulnerabilities"] if v.get("severity") == "MEDIUM")
    low = sum(1 for v in results["vulnerabilities"] if v.get("severity") == "LOW")

    print(f"\n{'='*50}")
    print(f"  Scan Complete!")
    print(f"  Total Vulnerabilities Found : {total}")
    print(f"  HIGH   : {high}")
    print(f"  MEDIUM : {medium}")
    print(f"  LOW    : {low}")
    print(f"  Report saved to: {args.output}")
    print(f"{'='*50}\n")


if __name__ == "__main__":
    main()
