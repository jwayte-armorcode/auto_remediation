"""
GitHub REST API v3 client for creating branches, committing fixes, and opening PRs.

Uses pure requests — no PyGithub dependency required.
"""

import base64
import requests

API_BASE = "https://api.github.com"
REQUEST_TIMEOUT = 30


class GitHubClient:
    def __init__(self, token: str):
        self.session = requests.Session()
        self.session.headers.update({
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        })

    def _request(self, method: str, path: str, **kwargs):
        kwargs.setdefault("timeout", REQUEST_TIMEOUT)
        url = f"{API_BASE}{path}"
        r = self.session.request(method, url, **kwargs)
        r.raise_for_status()
        return r

    # ── Repository info ─────────────────────────────────────────────────

    def get_default_branch(self, owner: str, repo: str) -> str:
        r = self._request("GET", f"/repos/{owner}/{repo}")
        return r.json()["default_branch"]

    def get_branch_sha(self, owner: str, repo: str, branch: str) -> str:
        r = self._request("GET", f"/repos/{owner}/{repo}/git/ref/heads/{branch}")
        return r.json()["object"]["sha"]

    # ── File operations ─────────────────────────────────────────────────

    def get_file(self, owner: str, repo: str, path: str, ref: str = None) -> dict:
        """Get file content + SHA. Returns {'content': str, 'sha': str, 'encoding': str}."""
        params = {}
        if ref:
            params["ref"] = ref
        r = self._request("GET", f"/repos/{owner}/{repo}/contents/{path}", params=params)
        data = r.json()
        content = base64.b64decode(data["content"]).decode("utf-8")
        return {"content": content, "sha": data["sha"], "encoding": data["encoding"]}

    def update_file(self, owner: str, repo: str, path: str, content: str,
                    message: str, branch: str, file_sha: str) -> dict:
        """Create or update a file on a branch. Returns commit data."""
        body = {
            "message": message,
            "content": base64.b64encode(content.encode("utf-8")).decode("ascii"),
            "sha": file_sha,
            "branch": branch,
        }
        r = self._request("PUT", f"/repos/{owner}/{repo}/contents/{path}", json=body)
        return r.json()

    # ── Branch operations ───────────────────────────────────────────────

    def create_branch(self, owner: str, repo: str, branch_name: str, from_sha: str) -> dict:
        body = {
            "ref": f"refs/heads/{branch_name}",
            "sha": from_sha,
        }
        r = self._request("POST", f"/repos/{owner}/{repo}/git/refs", json=body)
        return r.json()

    # ── PR operations ───────────────────────────────────────────────────

    def create_pull_request(self, owner: str, repo: str, title: str, body: str,
                            head: str, base: str, labels: list = None) -> dict:
        """Create a pull request. Returns PR data including 'html_url'."""
        pr_body = {
            "title": title,
            "body": body,
            "head": head,
            "base": base,
        }
        r = self._request("POST", f"/repos/{owner}/{repo}/pulls", json=pr_body)
        pr_data = r.json()

        # Add labels if requested (requires separate API call)
        if labels and pr_data.get("number"):
            try:
                self._request(
                    "POST",
                    f"/repos/{owner}/{repo}/issues/{pr_data['number']}/labels",
                    json={"labels": labels},
                )
            except requests.exceptions.HTTPError:
                pass  # Labels are best-effort

        return pr_data

    # ── Issue operations (fallback for unfixable findings) ──────────────

    def create_issue(self, owner: str, repo: str, title: str, body: str,
                     labels: list = None) -> dict:
        """Create a GitHub Issue. Returns issue data including 'html_url'."""
        issue_body = {
            "title": title,
            "body": body,
        }
        if labels:
            issue_body["labels"] = labels
        r = self._request("POST", f"/repos/{owner}/{repo}/issues", json=issue_body)
        return r.json()
