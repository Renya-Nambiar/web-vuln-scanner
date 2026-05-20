"""
Report Generator Module
Generates a clean HTML report of all discovered vulnerabilities
"""

import os
from datetime import datetime
from utils.logger import setup_logger

logger = setup_logger()


class ReportGenerator:
    def __init__(self, results, output_path):
        self.results = results
        self.output_path = output_path

    def _severity_color(self, severity):
        colors = {
            "HIGH": "#e74c3c",
            "MEDIUM": "#e67e22",
            "LOW": "#f1c40f",
            "INFO": "#3498db"
        }
        return colors.get(severity, "#95a5a6")

    def _severity_badge(self, severity):
        color = self._severity_color(severity)
        return f'<span style="background:{color};color:white;padding:3px 10px;border-radius:12px;font-size:12px;font-weight:bold;">{severity}</span>'

    def generate(self):
        """Generate HTML report"""
        os.makedirs(os.path.dirname(self.output_path), exist_ok=True)

        vulns = self.results.get("vulnerabilities", [])
        total = len(vulns)
        high = sum(1 for v in vulns if v.get("severity") == "HIGH")
        medium = sum(1 for v in vulns if v.get("severity") == "MEDIUM")
        low = sum(1 for v in vulns if v.get("severity") == "LOW")

        vuln_rows = ""
        for i, v in enumerate(vulns, 1):
            vuln_rows += f"""
            <div class="vuln-card">
                <div class="vuln-header">
                    <span class="vuln-num">#{i}</span>
                    <span class="vuln-type">{v.get('type', 'Unknown')}</span>
                    {self._severity_badge(v.get('severity', 'INFO'))}
                </div>
                <table class="vuln-table">
                    <tr><td><b>URL</b></td><td><code>{v.get('url', 'N/A')}</code></td></tr>
                    <tr><td><b>Payload</b></td><td><code>{v.get('payload', 'N/A')}</code></td></tr>
                    <tr><td><b>Evidence</b></td><td>{v.get('evidence', 'N/A')}</td></tr>
                    <tr><td><b>Description</b></td><td>{v.get('description', 'N/A')}</td></tr>
                    <tr><td><b>Remediation</b></td><td style="color:#27ae60">{v.get('remediation', 'N/A')}</td></tr>
                </table>
            </div>
            """

        if not vuln_rows:
            vuln_rows = '<div class="no-vuln">✅ No vulnerabilities found during this scan.</div>'

        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Web Vulnerability Scan Report</title>
    <style>
        * {{ box-sizing: border-box; margin: 0; padding: 0; }}
        body {{ font-family: 'Segoe UI', Arial, sans-serif; background: #1a1a2e; color: #eee; }}
        .header {{ background: linear-gradient(135deg, #16213e, #0f3460); padding: 30px 40px; }}
        .header h1 {{ font-size: 28px; color: #e94560; }}
        .header p {{ color: #aaa; margin-top: 5px; }}
        .container {{ max-width: 1100px; margin: 30px auto; padding: 0 20px; }}
        .summary {{ display: flex; gap: 20px; margin-bottom: 30px; flex-wrap: wrap; }}
        .summary-card {{ flex: 1; min-width: 150px; background: #16213e; border-radius: 12px;
                         padding: 20px; text-align: center; border-top: 4px solid; }}
        .summary-card.total {{ border-color: #3498db; }}
        .summary-card.high {{ border-color: #e74c3c; }}
        .summary-card.medium {{ border-color: #e67e22; }}
        .summary-card.low {{ border-color: #f1c40f; }}
        .summary-card .num {{ font-size: 40px; font-weight: bold; }}
        .summary-card .label {{ font-size: 13px; color: #aaa; margin-top: 5px; }}
        .section-title {{ font-size: 20px; color: #e94560; margin: 20px 0 15px; border-bottom: 1px solid #333; padding-bottom: 8px; }}
        .vuln-card {{ background: #16213e; border-radius: 10px; margin-bottom: 20px;
                      padding: 20px; border-left: 4px solid #e94560; }}
        .vuln-header {{ display: flex; align-items: center; gap: 12px; margin-bottom: 15px; flex-wrap: wrap; }}
        .vuln-num {{ background: #e94560; color: white; width: 28px; height: 28px;
                    border-radius: 50%; display: flex; align-items: center; justify-content: center;
                    font-size: 13px; font-weight: bold; flex-shrink: 0; }}
        .vuln-type {{ font-size: 16px; font-weight: bold; flex: 1; }}
        .vuln-table {{ width: 100%; border-collapse: collapse; font-size: 14px; }}
        .vuln-table td {{ padding: 8px 12px; border-bottom: 1px solid #1a1a2e; vertical-align: top; }}
        .vuln-table td:first-child {{ color: #aaa; width: 130px; white-space: nowrap; }}
        code {{ background: #0f3460; padding: 2px 6px; border-radius: 4px; font-size: 13px; word-break: break-all; }}
        .no-vuln {{ background: #16213e; border-radius: 10px; padding: 30px; text-align: center; color: #27ae60; font-size: 18px; }}
        .footer {{ text-align: center; padding: 30px; color: #555; font-size: 13px; }}
        .meta-info {{ background: #16213e; border-radius: 10px; padding: 15px 20px; margin-bottom: 25px; font-size: 14px; color: #aaa; }}
        .meta-info span {{ color: #eee; margin-left: 8px; }}
    </style>
</head>
<body>
    <div class="header">
        <h1>🔍 Web Vulnerability Scan Report</h1>
        <p>Automated security assessment — for educational purposes only</p>
    </div>
    <div class="container">
        <div class="meta-info">
            🎯 Target: <span>{self.results.get('target')}</span> &nbsp;&nbsp;
            🕒 Scan Time: <span>{self.results.get('scan_time')}</span>
        </div>

        <div class="summary">
            <div class="summary-card total">
                <div class="num" style="color:#3498db">{total}</div>
                <div class="label">Total Found</div>
            </div>
            <div class="summary-card high">
                <div class="num" style="color:#e74c3c">{high}</div>
                <div class="label">High Severity</div>
            </div>
            <div class="summary-card medium">
                <div class="num" style="color:#e67e22">{medium}</div>
                <div class="label">Medium Severity</div>
            </div>
            <div class="summary-card low">
                <div class="num" style="color:#f1c40f">{low}</div>
                <div class="label">Low Severity</div>
            </div>
        </div>

        <div class="section-title">Vulnerability Details</div>
        {vuln_rows}

        <div class="footer">
            Generated by Web Vulnerability Scanner &nbsp;|&nbsp;
            PG Cybersecurity Project &nbsp;|&nbsp;
            {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
            <br><br>
            ⚠️ This tool is for educational purposes only. Only scan systems you own or have explicit permission to test.
        </div>
    </div>
</body>
</html>"""

        with open(self.output_path, "w") as f:
            f.write(html)

        logger.info(f"[Report] Saved to: {self.output_path}")
