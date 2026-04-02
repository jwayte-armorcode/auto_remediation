"""
ArmorCode API client for retrieving findings and updating statuses.

Verified endpoint patterns from ArmorCode tenant testing:
  - POST {base_url}/user/findings/  (list/filter findings)
  - Auth: Bearer token in Authorization header
  - Rate limit: 100 req/min, 2 concurrent
"""

import time
import requests

MAX_RETRIES = 3
RETRY_BACKOFF = 2.0
REQUEST_TIMEOUT = 60
REQUEST_DELAY = 0.7  # stay well under 100 req/min


class ArmorCodeClient:
    def __init__(self, base_url: str, token: str):
        self.base_url = base_url.rstrip("/")
        self.session = requests.Session()
        self.session.headers.update({
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        })

    def _request(self, method: str, path: str, **kwargs):
        kwargs.setdefault("timeout", REQUEST_TIMEOUT)
        url = f"{self.base_url}{path}"
        for attempt in range(1, MAX_RETRIES + 1):
            try:
                r = self.session.request(method, url, **kwargs)
                if r.status_code == 429:
                    wait = int(r.headers.get("X-Rate-Limit-Retry-After-Seconds", RETRY_BACKOFF ** attempt))
                    print(f"  [RATE LIMITED] 429 on attempt {attempt}, waiting {wait}s ...")
                    time.sleep(wait)
                    continue
                if r.status_code >= 500:
                    wait = RETRY_BACKOFF ** attempt
                    print(f"  [RETRY] {r.status_code} on attempt {attempt}, waiting {wait:.1f}s ...")
                    time.sleep(wait)
                    continue
                r.raise_for_status()
                return r
            except requests.exceptions.ConnectionError:
                if attempt < MAX_RETRIES:
                    wait = RETRY_BACKOFF ** attempt
                    print(f"  [RETRY] Connection error on attempt {attempt}, waiting {wait:.1f}s ...")
                    time.sleep(wait)
                else:
                    raise
        # Final attempt without catching
        r = self.session.request(method, url, **kwargs)
        r.raise_for_status()
        return r

    def get_findings(self, filters: dict, page_size: int = 100, max_pages: int = 100) -> list:
        """Fetch findings matching filters. Returns list of finding dicts."""
        all_findings = []
        for page in range(max_pages):
            body = {
                "filters": filters,
                "pageSize": page_size,
                "pageNumber": page,
            }
            r = self._request("POST", "/user/findings/", json=body)
            data = r.json()
            items = data.get("content", [])
            if not items:
                break
            all_findings.extend(items)
            print(f"  [ArmorCode] Fetched page {page}, {len(items)} findings (total: {len(all_findings)})")
            time.sleep(REQUEST_DELAY)
        return all_findings

    def update_finding_status(self, finding_id, status: str, comment: str = ""):
        """Update a finding's status. Status values: OPEN, CONFIRMED, MITIGATED, etc."""
        body = {
            "findingIds": [finding_id],
            "status": status,
        }
        if comment:
            body["comment"] = comment
        try:
            self._request("PUT", "/user/findings/status", json=body)
            return True
        except requests.exceptions.HTTPError as e:
            print(f"  [WARN] Failed to update finding {finding_id} status: {e}")
            return False

    def get_finding_by_id(self, finding_id):
        """Fetch a single finding by ID."""
        body = {
            "filters": {"findingId": [str(finding_id)]},
            "pageSize": 1,
            "pageNumber": 0,
        }
        r = self._request("POST", "/user/findings/", json=body)
        data = r.json()
        items = data.get("content", [])
        return items[0] if items else None
