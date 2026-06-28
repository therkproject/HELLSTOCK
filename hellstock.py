#!/usr/bin/env python3
"""
HellStock — Automated Vulnerability Scanner & Remediation Tool
==============================================================
A modular, production-ready security assessment tool that performs:

  1. Network reconnaissance with Nmap (service/version detection)
  2. CVE correlation via NIST National Vulnerability Database
  3. Basic web application security checks
  4. Professional HTML/JSON/terminal reporting
  5. Actionable remediation guidance

Usage:
    python hellstock.py <target> [options]

Examples:
    python hellstock.py 192.168.1.100
    python hellstock.py scanme.nmap.org -p 22,80,443 -o report
    python hellstock.py example.com --web --no-cve
"""

import argparse
import sys
import os
from typing import List, Dict, Any, Optional
from datetime import datetime
from pathlib import Path

from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich import print as rprint
from rich.progress import (
    Progress, SpinnerColumn, TextColumn, BarColumn,
    TimeRemainingColumn, MofNCompleteColumn
)

# Add project root to path
sys.path.insert(0, str(Path(__file__).parent))

from scanner.network import NetworkScanner
from scanner.cve_lookup import CVELookup
from scanner.web_scanner import WebScanner
from reporting.report import ReportGenerator

console = Console()

BANNER = """
[bold red]
╔══════════════════════════════════════════════════╗
║                  H E L L S T O C K               ║
║     Vulnerability Scanner, Remediation Tool      ║
╚══════════════════════════════════════════════════╝
[/bold red]
"""


def parse_args():
    parser = argparse.ArgumentParser(
        description='HellStock — Automated Vulnerability Scanner & Remediation Tool',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python hellstock.py 192.168.1.100
  python hellstock.py example.com -p 22,80,443 -o ./reports/
  python hellstock.py 10.0.0.0/24 --intense --web
  python hellstock.py scanme.nmap.org --no-cve --web
        """
    )
    parser.add_argument('target', help='Target IP address, hostname, or CIDR range (e.g., 192.168.1.0/24)')
    parser.add_argument('-p', '--ports', default='1-1024', help='Port range to scan (default: 1-1024)')
    parser.add_argument('-o', '--output', default='./reports/', help='Output directory for reports (default: ./reports/)')
    parser.add_argument('--intense', action='store_true', help='Use intense scan timing (T5, faster but more aggressive)')
    parser.add_argument('--web', action='store_true', help='Enable basic web application vulnerability checks on HTTP/HTTPS services')
    parser.add_argument('--no-cve', action='store_true', help='Skip CVE database lookup (faster, network scan only)')
    parser.add_argument('--api-key', help='NVD API key (optional — increases rate limit from 6/min to 20/sec)')
    parser.add_argument('--quick', action='store_true', help='Quick scan: top 100 ports only')
    return parser.parse_args()


def main():
    rprint(BANNER)
    args = parse_args()

    if not args.target:
        console.print("[bold red][!] No target specified.[/]")
        sys.exit(1)

    output_dir = Path(args.output)
    output_dir.mkdir(parents=True, exist_ok=True)

    ports = '--top-ports 100' if args.quick else args.ports
    intensity = 'T5' if args.intense else 'T4'

    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    safe_target = args.target.replace('/', '_').replace(':', '_')

    console.print(f"[bold]Target:[/] [yellow]{args.target}[/]")
    console.print(f"[bold]Ports:[/] [yellow]{ports}[/]")
    console.print(f"[bold]Intensity:[/] [yellow]-{intensity}[/]")
    console.print(f"[bold]Web Checks:[/] [yellow]{'Enabled' if args.web else 'Disabled'}[/]")
    console.print(f"[bold]CVE Lookup:[/] [yellow]{'Disabled' if args.no_cve else 'Enabled'}[/]")
    console.print(f"[bold]Output Dir:[/] [yellow]{output_dir.resolve()}[/]")
    console.print("-" * 50)

    # ─── Phase 1: Network Scan ───────────────────────────────────────────
    console.print("\n[bold underline]Phase 1: Network Reconnaissance[/]")

    network_scanner = NetworkScanner(target=args.target, ports=ports, intensity=intensity)
    scan_results = network_scanner.scan()

    if not scan_results:
        console.print("[bold red][!] No open services discovered. Exiting.[/]")
        sys.exit(1)

    # ─── Phase 2: CVE Lookup ─────────────────────────────────────────────
    cve_findings: Dict[str, List] = {}
    web_findings: List = []

    if not args.no_cve:
        console.print("\n[bold underline]Phase 2: CVE Correlation (NVD)[/]")
        cve_lookup = CVELookup(api_key=args.api_key)

        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            MofNCompleteColumn(),
            TimeRemainingColumn(),
            console=console,
        ) as progress:
            task = progress.add_task("[cyan]Looking up CVEs for discovered services...", total=len(scan_results))

            for svc in scan_results:
                service_name = svc['service']
                product = svc['product']
                version = svc['version']

                progress.update(task, description=f"[cyan]Checking {service_name} {version}...")

                cves = cve_lookup.lookup_service(service_name, product, version)
                service_key = f"{service_name} {version}".strip()

                if cves:
                    cve_findings[service_key] = cves
                    critical_count = sum(1 for c in cves if c.cvss_severity.upper() == 'CRITICAL')
                    if critical_count > 0:
                        console.print(f"  [red]⚠ {service_key}: {len(cves)} CVEs ({critical_count} critical)[/]")
                else:
                    cve_findings[service_key] = []

                progress.update(task, advance=1)

        # ─── Phase 2b: Web Application Checks ──────────────────────────
        if args.web:
            console.print("\n[bold underline]Phase 2b: Web Application Checks[/]")
            http_services = [
                svc for svc in scan_results
                if svc['service'] in ('http', 'https', 'http-proxy')
                or 'http' in svc.get('extrainfo', '').lower()
            ]

            if http_services:
                with Progress(
                    SpinnerColumn(),
                    TextColumn("[progress.description]{task.description}"),
                    console=console,
                ) as progress:
                    task = progress.add_task("[cyan]Scanning web services...", total=len(http_services))
                    for svc in http_services:
                        scheme = 'https' if svc['service'] == 'https' else 'http'
                        url = f"{scheme}://{svc['host']}:{svc['port']}"
                        progress.update(task, description=f"[cyan]Checking {url}...")
                        ws = WebScanner(url)
                        findings = ws.scan()
                        web_findings.extend(findings)
                        for finding in findings:
                            console.print(f"  [{finding.get('severity', 'INFO')}] {finding.get('title', '')}")
                        progress.update(task, advance=1)
            else:
                console.print("  [yellow]No HTTP/HTTPS services found to scan.[/]")

    # ─── Phase 3: Reporting ──────────────────────────────────────────────
    console.print("\n[bold underline]Phase 3: Report Generation[/]")

    report_gen = ReportGenerator(
        target=args.target,
        scan_results=scan_results,
        cve_findings={
            k: [
                {
                    'cve_id': v.cve_id,
                    'cvss_score': v.cvss_score,
                    'cvss_severity': v.cvss_severity,
                    'cvss_vector': v.cvss_vector,
                    'cvss_version': v.cvss_version,
                    'description': v.description,
                    'remediation': v.remediation,
                    'published_date': v.published_date,
                    'affected_product': v.affected_product,
                    'affected_version': v.affected_version,
                }
                for v in vals
            ]
            for k, vals in cve_findings.items()
        },
        web_findings=web_findings,
    )

    report_gen.generate_terminal_report()

    html_path = report_gen.generate_html_report(
        str(output_dir / f"hellstock_{safe_target}_{timestamp}.html")
    )

    json_path = report_gen.export_json(
        str(output_dir / f"hellstock_{safe_target}_{timestamp}.json")
    )

    # ─── Summary ─────────────────────────────────────────────────────────
    total_cves = sum(len(cves) for cves in cve_findings.values())
    critical_cves = sum(
        sum(1 for c in cves if c.cvss_severity.upper() == 'CRITICAL')
        for cves in cve_findings.values()
    )

    console.print("\n" + "=" * 60)
    console.print("[bold green]✓ SCAN COMPLETE[/bold green]")
    console.print("=" * 60)
    console.print(f"[bold]Target:[/] {args.target}")
    console.print(f"[bold]Services Found:[/] {len(scan_results)}")
    console.print(f"[bold]CVEs Discovered:[/] {total_cves}")
    if critical_cves > 0:
        console.print(f"[bold red]Critical CVEs:[/] {critical_cves}[/]")
    else:
        console.print(f"[bold green]Critical CVEs:[/] 0[/]")
    console.print(f"[bold]Web Findings:[/] {len(web_findings)}")
    console.print(f"[bold]HTML Report:[/] {html_path}")
    console.print(f"[bold]JSON Report:[/] {json_path}")
    console.print("=" * 60)
    console.print("[bold red]HellStock — Security Assessment Complete[/bold red]")
    console.print("=" * 60)


if __name__ == '__main__':
    try:
        main()
    except KeyboardInterrupt:
        console.print("\n[bold yellow][!] Scan interrupted by user.[/]")
        sys.exit(0)
    except Exception as e:
        console.print(f"\n[bold red][!] Fatal error: {e}[/]")
        import traceback
        console.print(f"[dim]{traceback.format_exc()}[/]")
        sys.exit(1)
