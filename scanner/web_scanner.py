"""Basic web application vulnerability scanner."""

from typing import List, Dict, Any
import requests
from urllib.parse import urljoin
from rich.console import Console

console = Console()
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


class WebScanner:
    COMMON_PATHS = [
        '/admin', '/login', '/wp-admin', '/administrator',
        '/.git/config', '/.env', '/backup', '/config',
        '/phpinfo.php', '/server-status', '/robots.txt',
        '/.well-known/security.txt', '/sitemap.xml',
        '/crossdomain.xml', '/clientaccesspolicy.xml',
    ]
    COMMON_HEADERS = [
        'X-Content-Type-Options', 'X-Frame-Options',
        'Content-Security-Policy', 'Strict-Transport-Security',
        'X-XSS-Protection',
    ]

    def __init__(self, base_url: str, timeout: int = 10):
        self.base_url = base_url.rstrip('/')
        self.timeout = timeout
        self.session = requests.Session()
        self.session.verify = False
        self.session.headers.update({'User-Agent': 'HellStock/1.0 (Security Assessment)'})

    def scan(self) -> List[Dict[str, Any]]:
        findings = []
        findings.extend(self._check_headers())
        findings.extend(self._check_paths())
        findings.extend(self._check_info_disclosure())
        return findings

    def _check_headers(self) -> List[Dict[str, Any]]:
        findings = []
        try:
            resp = self.session.get(self.base_url, timeout=self.timeout)
            missing = [h for h in self.COMMON_HEADERS if h not in resp.headers]
            if missing:
                findings.append({
                    'type': 'web', 'severity': 'MEDIUM',
                    'title': 'Missing Security Headers',
                    'detail': f"Missing: {', '.join(missing)}",
                    'remediation': 'Add the following headers: ' + ', '.join(f"{h}" for h in missing)
                })
            server = resp.headers.get('Server', '')
            if server and server not in ('Apache', 'nginx', 'cloudflare'):
                findings.append({
                    'type': 'web', 'severity': 'LOW',
                    'title': 'Server Version Disclosure',
                    'detail': f"Server header reveals: {server}",
                    'remediation': 'Obfuscate or remove the Server header.'
                })
        except requests.RequestException:
            pass
        return findings

    def _check_paths(self) -> List[Dict[str, Any]]:
        findings = []
        for path in self.COMMON_PATHS:
            try:
                url = urljoin(self.base_url, path)
                resp = self.session.get(url, timeout=self.timeout, allow_redirects=False)
                if resp.status_code == 200 and len(resp.text) > 50:
                    findings.append({
                        'type': 'web', 'severity': 'MEDIUM',
                        'title': f'Exposed Path: {path}',
                        'detail': f'Path returns 200 ({len(resp.text)} bytes)',
                        'remediation': 'Restrict access to this path or remove it.'
                    })
                elif resp.status_code in (401, 403):
                    findings.append({
                        'type': 'web', 'severity': 'LOW',
                        'title': f'Restricted Path Found: {path}',
                        'detail': f'Returns {resp.status_code} - may be sensitive',
                        'remediation': 'Verify access controls are properly configured.'
                    })
            except requests.RequestException:
                continue
        return findings

    def _check_info_disclosure(self) -> List[Dict[str, Any]]:
        findings = []
        for path in ['/images/', '/css/', '/js/', '/static/', '/uploads/']:
            try:
                url = urljoin(self.base_url, path)
                resp = self.session.get(url, timeout=self.timeout)
                if resp.status_code == 200 and '<title>' not in resp.text:
                    if any(m in resp.text for m in ['Index of', 'Directory listing', '[DIR]', '<td>']):
                        findings.append({
                            'type': 'web', 'severity': 'MEDIUM',
                            'title': f'Directory Listing Enabled: {path}',
                            'detail': 'Server discloses directory contents',
                            'remediation': 'Disable directory listing in web server config.'
                        })
                        break
            except requests.RequestException:
                continue
        return findings