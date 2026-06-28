"""Network scanning module using Nmap with service version detection."""

import nmap
from typing import List, Dict, Any
from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TimeRemainingColumn

console = Console()


class NetworkScanner:
    """Performs network reconnaissance using Nmap."""

    def __init__(self, target: str, ports: str = "1-1024", intensity: str = "T4"):
        self.target = target
        self.ports = ports
        self.intensity = intensity
        self.scanner = nmap.PortScanner()
        self.results: List[Dict[str, Any]] = []

    def scan(self) -> List[Dict[str, Any]]:
        console.print(f"\n[bold cyan][*] Scanning target:[/] [yellow]{self.target}[/]")
        console.print(f"[bold cyan][*] Ports:[/] [yellow]{self.ports}[/]  "
                      f"[bold cyan]Intensity:[/] [yellow]-{self.intensity}[/]\n")

        arguments = f"-sV -{self.intensity} --open"

        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
            TimeRemainingColumn(),
            console=console,
        ) as progress:
            task = progress.add_task("[cyan]Scanning...", total=None)
            try:
                self.scanner.scan(hosts=self.target, ports=self.ports, arguments=arguments, timeout=300)
                progress.update(task, total=100, completed=100)
            except Exception as e:
                progress.update(task, total=100, completed=100)
                console.print(f"\n[bold red][!] Scan failed: {e}[/]")
                return []

        if not self.scanner.all_hosts():
            console.print("[bold yellow][!] No hosts discovered.[/]")
            return []

        for host in self.scanner.all_hosts():
            hostname = self.scanner[host].hostname() or host
            state = self.scanner[host].state()
            console.print(f"\n[bold green][+] Host:[/] {host} ({hostname})  [bold green]State:[/] {state}")

            for proto in self.scanner[host].all_protocols():
                ports = sorted(self.scanner[host][proto].keys())
                for port in ports:
                    svc = self.scanner[host][proto][port]
                    if svc['state'] != 'open':
                        continue

                    service_name = svc.get('name', 'unknown')
                    product = svc.get('product', '').lower()
                    version = svc.get('version', '').lower()
                    extrainfo = svc.get('extrainfo', '')

                    vendor = product.split()[0] if product else service_name
                    cpe_product = product.replace(' ', '_') if product else service_name
                    cpe_version = version.replace(' ', '_') if version else '*'

                    entry = {
                        'host': host,
                        'hostname': hostname,
                        'port': port,
                        'protocol': proto,
                        'service': service_name,
                        'product': product or service_name,
                        'version': version,
                        'extrainfo': extrainfo,
                        'state': svc['state'],
                        'cpe_vendor': vendor,
                        'cpe_product': cpe_product,
                        'cpe_version': cpe_version,
                        'cpe_string': f"cpe:2.3:a:{vendor}:{cpe_product}:{cpe_version}:*:*:*:*:*:*:*"
                    }

                    self.results.append(entry)

                    version_str = f" {product} {version}".strip() if product or version else ""
                    console.print(f"  [blue]Port[/] [white]{port}/{proto}[/] [green]{service_name}[/]{version_str}")

        console.print(f"\n[bold green][✓] Scan complete. {len(self.results)} services discovered.[/]")
        return self.results