"""Report generation module for vulnerability scan results."""

import json
import os
from datetime import datetime
from typing import List, Dict, Any, Optional
from pathlib import Path

from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich import box

console = Console()


class ReportGenerator:
    SEVERITY_COLORS = {
        'CRITICAL': 'red', 'HIGH': 'red', 'MEDIUM': 'yellow',
        'LOW': 'blue', 'UNKNOWN': 'white', 'NONE': 'green',
    }

    def __init__(self, target: str, scan_results: List[Dict],
                 cve_findings: Dict[str, List], web_findings: Optional[List] = None):
        self.target = target
        self.scan_results = scan_results
        self.cve_findings = cve_findings
        self.web_findings = web_findings or []
        self.scan_time = datetime.now()

    def _count_by_severity(self) -> Dict[str, int]:
        counts = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0, 'INFO': 0}
        for cves in self.cve_findings.values():
            for cve in cves:
                sev = cve.get('cvss_severity', 'UNKNOWN').upper()
                if sev in counts:
                    counts[sev] += 1
        for f in self.web_findings:
            sev = f.get('severity', 'INFO').upper()
            if sev in counts:
                counts[sev] += 1
        return counts

    def _calculate_risk_score(self) -> int:
        s = self._count_by_severity()
        score = s.get('CRITICAL', 0) * 25 + s.get('HIGH', 0) * 10 + s.get('MEDIUM', 0) * 4 + s.get('LOW', 0) * 1
        return min(score, 100)

    def generate_terminal_report(self):
        severity_counts = self._count_by_severity()
        risk_score = self._calculate_risk_score()

        console.print("\n" + "=" * 70)
        console.print("[bold red]HELLSTOCK — SECURITY ASSESSMENT REPORT[/]")
        console.print("=" * 70)
        console.print(f"[bold]Target:[/] {self.target}")
        console.print(f"[bold]Scan Date:[/] {self.scan_time.strftime('%Y-%m-%d %H:%M:%S')}")
        console.print(f"[bold]Services Discovered:[/] {len(self.scan_results)}")

        if risk_score >= 50:
            color = 'red'
        elif risk_score >= 20:
            color = 'yellow'
        else:
            color = 'green'
        console.print(f"[bold]Risk Score:[/] [{color}]{risk_score}/100[/]\n")

        table = Table(title="Finding Severity Summary", box=box.ROUNDED)
        table.add_column("Severity", style="bold")
        table.add_column("Count", justify="right")
        for sev in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']:
            count = severity_counts.get(sev, 0)
            if count > 0:
                table.add_row(f"[{self.SEVERITY_COLORS.get(sev, 'white')}]{sev}[/]",
                              f"[{self.SEVERITY_COLORS.get(sev, 'white')}]{count}[/]")
        console.print(table)

        console.print("\n[bold]Vulnerability Details:[/]")
        for service_key, cves in self.cve_findings.items():
            if not cves:
                continue
            console.print(f"\n[bold underline cyan]{service_key}[/]")
            high_risk = [c for c in cves if c.get('cvss_severity', '').upper() in ('CRITICAL', 'HIGH')]
            if high_risk:
                for cve in high_risk[:5]:
                    sev_color = self.SEVERITY_COLORS.get(cve.get('cvss_severity', 'UNKNOWN').upper(), 'white')
                    console.print(Panel(
                        f"[bold]{cve.get('cve_id', 'N/A')}[/]\n"
                        f"[{sev_color}]CVSS: {cve.get('cvss_score', 'N/A')} ({cve.get('cvss_severity', 'UNKNOWN')})[/]\n"
                        f"{cve.get('description', '')[:200]}...\n"
                        f"[bold green]Remediation:[/] {cve.get('remediation', 'Apply vendor patch.')}",
                        title=f"[{sev_color}]{cve.get('cvss_severity', 'UNKNOWN')}[/]",
                        border_style=sev_color
                    ))

        if self.web_findings:
            console.print(f"\n[bold underline yellow]Web Application Findings:[/]")
            for finding in self.web_findings:
                sev_color = self.SEVERITY_COLORS.get(finding.get('severity', 'INFO').upper(), 'white')
                console.print(f"  [{sev_color}][{finding.get('severity', 'INFO')}][/] {finding.get('title', '')}")

        console.print("\n" + "=" * 70)
        console.print("[bold green]Report generated successfully![/]")
        console.print("=" * 70 + "\n")

    def generate_html_report(self, output_path: str = "hellstock_report.html") -> str:
        severity_counts = self._count_by_severity()
        risk_score = self._calculate_risk_score()

        if risk_score >= 70:
            risk_label, risk_color = "Critical", "#dc3545"
        elif risk_score >= 40:
            risk_label, risk_color = "High", "#fd7e14"
        elif risk_score >= 20:
            risk_label, risk_color = "Medium", "#ffc107"
        else:
            risk_label, risk_color = "Low", "#28a745"

        sev_html = ''
        for sev in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']:
            count = severity_counts.get(sev, 0)
            colors = {'CRITICAL': ('#dc3545', '#fff'), 'HIGH': ('#fd7e14', '#fff'),
                      'MEDIUM': ('#ffc107', '#000'), 'LOW': ('#28a745', '#fff')}
            bg, fg = colors.get(sev, ('#6c757d', '#fff'))
            sev_html += f"""<div style="display:inline-block;background:{bg};color:{fg};
                        padding:8px 16px;margin:4px;border-radius:4px;
                        font-weight:bold;min-width:80px;text-align:center;">
                        {sev}: {count}</div>"""

        sev_color_map = {'CRITICAL': '#dc3545', 'HIGH': '#fd7e14',
                         'MEDIUM': '#ffc107', 'LOW': '#28a745', 'NONE': '#6c757d'}

        services_html = ''
        for svc in self.scan_results:
            service_key = f"{svc['service']} {svc.get('version', '')}".strip()
            cves = self.cve_findings.get(service_key, [])
            top_severity = 'NONE'
            if cves:
                for sev in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']:
                    if any(c.get('cvss_severity', '').upper() == sev for c in cves):
                        top_severity = sev
                        break
            badge_color = sev_color_map.get(top_severity, '#6c757d')

            cve_rows = ''
            for c in cves:
                cve_color = sev_color_map.get(c.get('cvss_severity', 'UNKNOWN').upper(), '#6c757d')
                cve_rows += f"""<tr>
                    <td><a href="https://nvd.nist.gov/vuln/detail/{c.get('cve_id', '')}" target="_blank">{c.get('cve_id', '')}</a></td>
                    <td><span style="background:{cve_color};color:#fff;padding:2px 8px;border-radius:3px;font-size:12px;">{c.get('cvss_severity', 'UNKNOWN')} ({c.get('cvss_score', 'N/A')})</span></td>
                    <td>{c.get('description', '')[:150]}</td>
                    <td>{c.get('remediation', '')}</td></tr>"""

            product_str = f"{svc.get('product', '') or svc.get('service', '')} {svc.get('version', '')}".strip()
            services_html += f"""<div class="service-card">
                <div class="service-header">
                    <span>{svc.get('host', '')}:{svc.get('port', '')}/{svc.get('protocol', '')} — {product_str}</span>
                    <span style="background:{badge_color};color:#fff;padding:4px 12px;border-radius:12px;font-size:12px;">{len(cves)} CVEs · {top_severity}</span>
                </div>
                {f'<table><thead><tr><th>CVE ID</th><th>Severity</th><th>Description</th><th>Remediation</th></tr></thead><tbody>{cve_rows}</tbody></table>' if cve_rows else '<p style="color:#6c757d;padding:12px;">No known CVEs matched.</p>'}
            </div>"""

        web_html = ''
        for f in self.web_findings:
            sev = f.get('severity', 'INFO').upper()
            wc = sev_color_map.get(sev, '#6c757d')
            web_html += f"""<div class="finding" style="border-left:4px solid {wc};">
                <strong style="color:{wc};">[{sev}]</strong> {f.get('title', '')}
                <p style="margin:4px 0 0 20px;color:#666;">{f.get('detail', '')}</p></div>"""

        total_cves = sum(len(cves) for cves in self.cve_findings.values())

        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>HellStock — Security Assessment Report</title>
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
                background: #0a0a0f; color: #e0e0e0; line-height: 1.6; }}
        .container {{ max-width: 1200px; margin: 0 auto; padding: 20px; }}
        .header {{ background: linear-gradient(135deg, #1a0000, #3d0000);
                   color: #ff4444; padding: 40px; border-radius: 12px; margin-bottom: 24px;
                   border: 1px solid #661111; }}
        .header h1 {{ font-size: 28px; margin-bottom: 8px; color: #ff6666; }}
        .header .meta {{ opacity: 0.9; font-size: 14px; color: #cc8888; }}
        .risk-meter {{ text-align: center; padding: 20px; margin-bottom: 24px;
                       background: #111118; border-radius: 8px; border: 1px solid #222; }}
        .risk-score {{ font-size: 48px; font-weight: bold; }}
        .risk-label {{ font-size: 18px; margin-top: 4px; }}
        .summary-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
                         gap: 16px; margin-bottom: 24px; }}
        .stat-card {{ background: #111118; padding: 20px; border-radius: 8px;
                      border: 1px solid #222; text-align: center; }}
        .stat-card .value {{ font-size: 32px; font-weight: bold; color: #fff; }}
        .stat-card .label {{ color: #888; font-size: 14px; }}
        .severity-badges {{ text-align: center; margin-bottom: 24px; }}
        .service-card {{ background: #111118; border-radius: 8px; margin-bottom: 16px;
                         border: 1px solid #222; overflow: hidden; }}
        .service-header {{ background: #1a1a24; padding: 12px 16px; font-weight: 600;
                           display: flex; justify-content: space-between; align-items: center;
                           color: #ccc; border-bottom: 1px solid #333; }}
        .service-card table {{ width: 100%; border-collapse: collapse; }}
        .service-card th {{ background: #1a1a24; padding: 10px 12px; text-align: left;
                            font-size: 13px; text-transform: uppercase; color: #888; }}
        .service-card td {{ padding: 10px 12px; border-bottom: 1px solid #1a1a24;
                            font-size: 14px; color: #ccc; }}
        .service-card tr:hover td {{ background: #1a1a24; }}
        .service-card a {{ color: #ff6666; text-decoration: none; }}
        .service-card a:hover {{ text-decoration: underline; }}
        .web-findings {{ background: #111118; border-radius: 8px; padding: 20px; margin-bottom: 24px;
                         border: 1px solid #222; }}
        .finding {{ padding: 12px; margin: 8px 0; background: #1a1a24; border-radius: 4px; }}
        .footer {{ text-align: center; padding: 20px; color: #555; font-size: 13px; }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🔥 HellStock — Security Assessment Report</h1>
            <div class="meta">
                <strong>Target:</strong> {self.target} |
                <strong>Scan Date:</strong> {self.scan_time.strftime('%Y-%m-%d %H:%M:%S')} |
                <strong>Services Discovered:</strong> {len(self.scan_results)}
            </div>
        </div>

        <div class="risk-meter">
            <div class="risk-score" style="color:{risk_color};">{risk_score}</div>
            <div class="risk-label" style="color:{risk_color};">{risk_label} Risk</div>
        </div>

        <div class="summary-grid">
            <div class="stat-card">
                <div class="value">{len(self.scan_results)}</div>
                <div class="label">Services Scanned</div>
            </div>
            <div class="stat-card">
                <div class="value">{total_cves}</div>
                <div class="label">Total CVEs Found</div>
            </div>
            <div class="stat-card">
                <div class="value">{severity_counts.get('CRITICAL', 0)}</div>
                <div class="label">Critical Findings</div>
            </div>
            <div class="stat-card">
                <div class="value">{len(self.web_findings)}</div>
                <div class="label">Web Findings</div>
            </div>
        </div>

        <div class="severity-badges">
            {sev_html}
        </div>

        <h2 style="margin-bottom:16px;color:#ff6666;">📋 Service Vulnerability Details</h2>
        {services_html}
        {f'<h2 style="margin:24px 0 16px;color:#ff6666;">🌐 Web Application Findings</h2><div class="web-findings">{web_html}</div>' if self.web_findings else ''}

        <div class="footer">
            Generated by HellStock on {self.scan_time.strftime('%Y-%m-%d %H:%M:%S')} |
            Data from NIST National Vulnerability Database (NVD)
        </div>
    </div>
</body>
</html>"""

        output_path = Path(output_path)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(html, encoding='utf-8')
        console.print(f"[bold green][✓] HTML report saved:[/] {output_path.resolve()}")
        return str(output_path.resolve())

    def export_json(self, output_path: str = "hellstock_report.json") -> str:
        severity_counts = self._count_by_severity()
        report = {
            "report_metadata": {
                "tool": "HellStock",
                "target": self.target,
                "scan_date": self.scan_time.isoformat(),
                "services_discovered": len(self.scan_results),
            },
            "risk_assessment": {
                "risk_score": self._calculate_risk_score(),
                "severity_counts": severity_counts,
            },
            "services": [],
            "web_findings": self.web_findings,
        }
        for svc in self.scan_results:
            service_key = f"{svc['service']} {svc.get('version', '')}".strip()
            report["services"].append({
                "host": svc.get('host'), "port": svc.get('port'),
                "protocol": svc.get('protocol'), "service": svc.get('service'),
                "product": svc.get('product'), "version": svc.get('version'),
                "cves": [{"cve_id": c.get('cve_id'), "cvss_score": c.get('cvss_score'),
                          "cvss_severity": c.get('cvss_severity'),
                          "description": c.get('description'),
                          "remediation": c.get('remediation')}
                         for c in self.cve_findings.get(service_key, [])],
            })
        output_path = Path(output_path)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(json.dumps(report, indent=2), encoding='utf-8')
        console.print(f"[bold green][✓] JSON report saved:[/] {output_path.resolve()}")
        return str(output_path.resolve())