"""CVE lookup module using NVD API (via nvdlib with fallback to direct requests)."""

import time
import json
from typing import List, Dict, Any, Optional
from dataclasses import dataclass

import requests
from rich.console import Console

console = Console()


@dataclass
class CVESummary:
    cve_id: str
    description: str
    cvss_score: float
    cvss_severity: str
    cvss_vector: str
    cvss_version: str
    exploitability: str
    attack_vector: str
    published_date: str
    affected_product: str
    affected_version: str
    remediation: str = ""


class CVELookup:
    NVD_API_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    RATE_LIMIT = 0.6
    RATE_LIMIT_KEYED = 0.05

    def __init__(self, api_key: Optional[str] = None):
        self.api_key = api_key
        self.last_request = 0.0
        self._use_nvdlib = self._check_nvdlib()

    def _check_nvdlib(self) -> bool:
        try:
            import nvdlib
            return True
        except ImportError:
            return False

    def _rate_limit(self):
        elapsed = time.time() - self.last_request
        delay = self.RATE_LIMIT_KEYED if self.api_key else self.RATE_LIMIT
        if elapsed < delay:
            time.sleep(delay - elapsed)
        self.last_request = time.time()

    def lookup_service(self, service_name: str, product: str, version: str) -> List[CVESummary]:
        results = []

        if self._use_nvdlib:
            results = self._lookup_nvdlib(service_name, product, version)

        if not results:
            results = self._lookup_direct_api(service_name, product, version)

        results.sort(key=lambda x: x.cvss_score, reverse=True)
        return results

    def _lookup_nvdlib(self, service_name: str, product: str, version: str) -> List[CVESummary]:
        try:
            import nvdlib
            self._rate_limit()

            keywords = []
            if product and product != service_name:
                keywords.append(product)
            else:
                keywords.append(service_name)
            if version and version != '*':
                keywords.append(version)

            keyword_str = ' '.join(keywords[:2])

            search_results = nvdlib.searchCVE(
                keywordSearch=keyword_str,
                keywordExactMatch=False,
                limit=20,
                key=self.api_key or '',
                delay=6 if not self.api_key else 1
            )

            cvss_list = []
            for cve in search_results:
                try:
                    if hasattr(cve, 'v31score') and cve.v31score:
                        score = cve.v31score
                        severity = getattr(cve, 'v31severity', 'UNKNOWN')
                        vector = getattr(cve, 'v31vector', '')
                        ver = '3.1'
                        exploitability = getattr(cve, 'v31exploitability', 'UNKNOWN')
                        attack_vector = getattr(cve, 'v31attackVector', 'UNKNOWN')
                    elif hasattr(cve, 'v30score') and cve.v30score:
                        score = cve.v30score
                        severity = getattr(cve, 'v30severity', 'UNKNOWN')
                        vector = getattr(cve, 'v30vector', '')
                        ver = '3.0'
                        exploitability = 'UNKNOWN'
                        attack_vector = 'UNKNOWN'
                    elif hasattr(cve, 'v2score') and cve.v2score:
                        score = cve.v2score
                        severity = getattr(cve, 'v2severity', 'UNKNOWN')
                        vector = getattr(cve, 'v2vector', '')
                        ver = '2.0'
                        exploitability = 'UNKNOWN'
                        attack_vector = 'UNKNOWN'
                    else:
                        continue

                    description = ''
                    if hasattr(cve, 'descriptions') and cve.descriptions:
                        for desc in cve.descriptions:
                            if hasattr(desc, 'lang') and desc.lang == 'en':
                                description = desc.value
                                break
                        if not description:
                            description = cve.descriptions[0].value

                    summary = CVESummary(
                        cve_id=cve.id,
                        description=description[:300],
                        cvss_score=float(score),
                        cvss_severity=str(severity),
                        cvss_vector=str(vector),
                        cvss_version=str(ver),
                        exploitability=str(exploitability),
                        attack_vector=str(attack_vector),
                        published_date=str(getattr(cve, 'publishedDate', '')),
                        affected_product=product or service_name,
                        affected_version=version,
                        remediation=self._generate_remediation(cve.id, description)
                    )
                    cvss_list.append(summary)
                except Exception:
                    continue
            return cvss_list
        except Exception as e:
            console.print(f"[dim]nvdlib lookup failed: {e}[/]")
            return []

    def _lookup_direct_api(self, service_name: str, product: str, version: str) -> List[CVESummary]:
        try:
            self._rate_limit()
            keyword = product if product and product != service_name else service_name
            params = {'keywordSearch': keyword, 'resultsPerPage': 20}
            if version and version != '*':
                params['keywordSearch'] = f"{keyword} {version}"

            headers = {}
            if self.api_key:
                headers['apiKey'] = self.api_key

            resp = requests.get(self.NVD_API_BASE, params=params, headers=headers, timeout=30)
            resp.raise_for_status()
            data = resp.json()

            cvss_list = []
            for item in data.get('vulnerabilities', []):
                try:
                    cve_data = item.get('cve', {})
                    cve_id = cve_data.get('id', '')
                    descriptions = cve_data.get('descriptions', [])
                    description = ''
                    for desc in descriptions:
                        if desc.get('lang') == 'en':
                            description = desc.get('value', '')[:300]
                            break
                    if not description and descriptions:
                        description = descriptions[0].get('value', '')[:300]

                    metrics = cve_data.get('metrics', {})
                    score, severity, vector, cvss_ver = 0.0, 'UNKNOWN', '', ''
                    for ver_key in ['cvssMetricV31', 'cvssMetricV30', 'cvssMetricV2']:
                        if ver_key in metrics and metrics[ver_key]:
                            met = metrics[ver_key][0]
                            cvss_data = met.get('cvssData', {})
                            score = float(cvss_data.get('baseScore', 0))
                            severity = cvss_data.get('baseSeverity', 'UNKNOWN')
                            vector = cvss_data.get('vectorString', '')
                            cvss_ver = cvss_data.get('version', '')
                            break

                    summary = CVESummary(
                        cve_id=cve_id,
                        description=description,
                        cvss_score=score,
                        cvss_severity=str(severity),
                        cvss_vector=str(vector),
                        cvss_version=str(cvss_ver),
                        exploitability='',
                        attack_vector='',
                        published_date=cve_data.get('published', ''),
                        affected_product=product or service_name,
                        affected_version=version,
                        remediation=self._generate_remediation(cve_id, description)
                    )
                    cvss_list.append(summary)
                except Exception:
                    continue
            return cvss_list
        except Exception as e:
            console.print(f"[dim]Direct API lookup failed: {e}[/]")
            return []

    @staticmethod
    def _generate_remediation(cve_id: str, description: str) -> str:
        desc_lower = description.lower()
        if any(t in desc_lower for t in ['remote code execution', 'arbitrary code', 'rce', 'code execution']):
            return "CRITICAL: Apply vendor patch immediately. Restrict network access to the affected service. Consider WAF rules if patching cannot occur immediately."
        if 'sql injection' in desc_lower:
            return "Apply input validation and parameterized queries. Update to latest patched version. Review database access controls."
        if any(t in desc_lower for t in ['cross-site scripting', 'xss']):
            return "Apply output encoding. Set Content-Security-Policy headers. Update to patched version."
        if 'privilege escalation' in desc_lower:
            return "Apply security patch. Review user permissions and least-privilege configurations."
        if any(t in desc_lower for t in ['denial of service', 'dos', 'denial-of-service']):
            return "Apply vendor patch. Implement rate limiting. Consider DoS mitigation services."
        if any(t in desc_lower for t in ['information disclosure', 'information leak', 'information exposure']):
            return "Apply patch. Review access controls and encryption for sensitive data in transit/at rest."
        return "Apply latest vendor security patches. Verify configuration hardening guidelines."