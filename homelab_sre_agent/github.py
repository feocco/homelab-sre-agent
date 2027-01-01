from __future__ import annotations

import json
import re
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Any
from urllib.error import HTTPError
from urllib.parse import quote
from urllib.request import Request, urlopen

from .config import Config

_SECRET_RE = re.compile(r"(?i)\b(?:gh[pousr]_|github_pat_)[A-Za-z0-9_]+|\bBearer\s+\S+")


def public_github_message(details: str) -> str:
    """Return GitHub's error message with credentials removed.

    The raw body is not logged. Tokens and private keys sometimes appear in
    upstream error text, and the incident log is copied into GitHub issues.
    """
    try:
        parsed = json.loads(details)
    except json.JSONDecodeError:
        parsed = None
    message = ""
    if isinstance(parsed, dict) and isinstance(parsed.get("message"), str):
        message = parsed["message"]
    if not message:
        return ""
    message = _SECRET_RE.sub("[redacted]", message)
    message = " ".join(message.split())
    if len(message) > 180:
        return message[:177] + "..."
    return message


class GitHubAPIError(RuntimeError):
    def __init__(self, status: int, details: str) -> None:
        self.status = status
        self.details = details
        summary = public_github_message(details)
        text = f"HTTP {status} {summary}" if summary else f"HTTP {status}"
        super().__init__(f"GitHub API request failed: {text}")


@dataclass(frozen=True)
class IssueResult:
    repo: str
    number: int
    url: str


@dataclass(frozen=True)
class GitHubIssue:
    repo: str
    number: int
    url: str
    title: str
    labels: tuple[str, ...]


@dataclass(frozen=True)
class GitHubIssueDetails:
    repo: str
    number: int
    url: str
    title: str
    state: str
    labels: tuple[str, ...]


@dataclass(frozen=True)
class GitHubPullRequest:
    repo: str
    number: int
    url: str
    title: str
    state: str
    branch: str


class GitHubAppInstallationAuth:
    def __init__(
        self,
        *,
        app_id: str,
        installation_id: str,
        private_key: str,
        api_url: str,
        timeout_seconds: float,
        now_func: Callable[[], float] | None = None,
    ) -> None:
        self.app_id = app_id
        self.installation_id = installation_id
        self.private_key = private_key
        self.api_url = api_url.rstrip("/")
        self.timeout_seconds = timeout_seconds
        self.now_func = now_func or time.time
        self._token: str | None = None
        self._expires_at = 0.0
        self._lock = threading.Lock()

    def token(self) -> str:
        now = self.now_func()
        if self._token and now < self._expires_at - 300:
            return self._token

        with self._lock:
            now = self.now_func()
            if self._token and now < self._expires_at - 300:
                return self._token
            response = self._post_installation_token(self._make_jwt(now))
            token = str(response.get("token") or "")
            expires_at = str(response.get("expires_at") or "")
            if not token or not expires_at:
                raise RuntimeError("GitHub App installation token response was missing token or expires_at")
            self._token = token
            self._expires_at = datetime.fromisoformat(expires_at.replace("Z", "+00:00")).timestamp()
            return self._token

    def invalidate(self) -> None:
        """Drop the cached installation token.

        A token keeps the repository list from the moment it was minted. A
        repository added to the installation later, including pirate-radio,
        answers HTTP 403 until the next token is requested.
        """
        with self._lock:
            self._token = None
            self._expires_at = 0.0

    def _make_jwt(self, now: float) -> str:
        import jwt

        payload = {
            "iat": int(now) - 60,
            "exp": int(now) + 540,
            "iss": self.app_id,
        }
        return str(jwt.encode(payload, self.private_key, algorithm="RS256"))

    def _post_installation_token(self, jwt_token: str) -> dict[str, Any]:
        request = Request(
            f"{self.api_url}/app/installations/{quote(self.installation_id, safe='')}/access_tokens",
            data=b"{}",
            method="POST",
            headers={
                "Accept": "application/vnd.github+json",
                "Authorization": f"Bearer {jwt_token}",
                "Content-Type": "application/json",
                "User-Agent": "homelab-sre-agent",
                "X-GitHub-Api-Version": "2022-11-28",
            },
        )
        try:
            with urlopen(request, timeout=self.timeout_seconds) as response:
                data = response.read()
        except HTTPError as exc:
            details = exc.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"GitHub App token request failed: {exc.code} {details}") from exc
        return json.loads(data.decode("utf-8"))


class GitHubClient:
    def __init__(
        self,
        *,
        token: str | None,
        api_url: str,
        dry_run: bool,
        timeout_seconds: float,
        token_provider: Callable[[], str | None] | None = None,
        invalidate_token: Callable[[], None] | None = None,
    ) -> None:
        self.token = token
        self.token_provider = token_provider
        self.invalidate_token = invalidate_token
        self.api_url = api_url.rstrip("/")
        self.dry_run = dry_run
        self.timeout_seconds = timeout_seconds
        self.dry_run_actions: list[dict[str, Any]] = []
        self._auth_lock = threading.Lock()
        self._token_refresh_exhausted = False

    def create_issue(self, *, repo: str, title: str, body: str, labels: list[str]) -> IssueResult:
        if self.dry_run:
            self.dry_run_actions.append(
                {"action": "create_issue", "repo": repo, "title": title, "body": body, "labels": labels}
            )
            return IssueResult(repo=repo, number=0, url=f"https://github.com/{repo}/issues/dry-run")
        response = self._request(
            "POST",
            f"/repos/{repo_path(repo)}/issues",
            {"title": title, "body": body, "labels": labels},
        )
        return IssueResult(repo=repo, number=int(response["number"]), url=str(response["html_url"]))

    def comment_issue(self, *, repo: str, issue_number: int, body: str) -> None:
        if self.dry_run:
            self.dry_run_actions.append(
                {"action": "comment_issue", "repo": repo, "issue_number": issue_number, "body": body}
            )
            return
        self._request("POST", f"/repos/{repo_path(repo)}/issues/{issue_number}/comments", {"body": body})

    def close_issue(self, *, repo: str, issue_number: int) -> None:
        if self.dry_run:
            self.dry_run_actions.append({"action": "close_issue", "repo": repo, "issue_number": issue_number})
            return
        self._request(
            "PATCH",
            f"/repos/{repo_path(repo)}/issues/{issue_number}",
            {"state": "closed", "state_reason": "completed"},
        )

    def find_open_issue_by_title(self, *, repo: str, title: str, label: str | None = None) -> IssueResult | None:
        if self.dry_run:
            return None
        query = f"/repos/{repo_path(repo)}/issues?state=open&per_page=100"
        if label:
            query += f"&labels={quote(label, safe='')}"
        response = self._request("GET", query, None)
        if not isinstance(response, list):
            raise RuntimeError("GitHub API returned a non-list issue response")
        for item in response:
            if not isinstance(item, dict) or "pull_request" in item:
                continue
            if str(item.get("title") or "") == title:
                return IssueResult(repo=repo, number=int(item["number"]), url=str(item["html_url"]))
        return None

    def ensure_label(self, *, repo: str, name: str, color: str, description: str) -> None:
        if self.dry_run:
            return
        existing = self._request(
            "GET",
            f"/repos/{repo_path(repo)}/labels/{quote(name, safe='')}",
            None,
            not_found_ok=True,
        )
        if existing is not None:
            return
        self._request(
            "POST",
            f"/repos/{repo_path(repo)}/labels",
            {"name": name, "color": color, "description": description},
        )

    def get_issue_details(self, *, repo: str, issue_number: int) -> GitHubIssueDetails | None:
        if self.dry_run:
            return None
        response = self._request(
            "GET",
            f"/repos/{repo_path(repo)}/issues/{issue_number}",
            None,
            not_found_ok=True,
        )
        if response is None:
            return None
        if not isinstance(response, dict):
            raise RuntimeError("GitHub API returned a non-object issue response")
        if "pull_request" in response:
            return None
        labels = labels_from_issue_response(response)
        return GitHubIssueDetails(
            repo=repo,
            number=int(response["number"]),
            url=str(response["html_url"]),
            title=str(response.get("title") or ""),
            state=str(response.get("state") or "unknown"),
            labels=labels,
        )

    def find_pull_request_by_branch(
        self,
        *,
        repo: str,
        branch: str,
        state: str = "all",
    ) -> GitHubPullRequest | None:
        if self.dry_run:
            return None
        owner, _ = repo.split("/", 1)
        head = quote(f"{owner}:{branch}", safe="")
        response = self._request(
            "GET",
            f"/repos/{repo_path(repo)}/pulls?state={quote(state, safe='')}&head={head}&per_page=1",
            None,
        )
        if not isinstance(response, list):
            raise RuntimeError("GitHub API returned a non-list pull request response")
        if not response:
            return None
        item = response[0]
        if not isinstance(item, dict):
            raise RuntimeError("GitHub API returned a malformed pull request response")
        head = item.get("head")
        head_info = head if isinstance(head, dict) else {}
        return GitHubPullRequest(
            repo=repo,
            number=int(item["number"]),
            url=str(item["html_url"]),
            title=str(item.get("title") or ""),
            state=str(item.get("state") or "unknown"),
            branch=str(head_info.get("ref") or branch),
        )

    def list_commits(self, *, repo: str, path: str | None = None, limit: int = 3) -> list[dict[str, str]]:
        if not self._auth_token():
            return []
        query = f"per_page={max(1, min(limit, 5))}"
        if path:
            query += f"&path={quote(path)}"
        payload = self._request("GET", f"/repos/{repo_path(repo)}/commits?{query}", None)
        if not isinstance(payload, list):
            return []
        commits: list[dict[str, str]] = []
        for item in payload:
            if not isinstance(item, dict):
                continue
            raw_commit = item.get("commit")
            commit = raw_commit if isinstance(raw_commit, dict) else {}
            raw_author = commit.get("author")
            author = raw_author if isinstance(raw_author, dict) else {}
            message = str(commit.get("message") or "").splitlines()[0] if commit else ""
            commits.append(
                {
                    "sha": str(item.get("sha") or ""),
                    "date": str(author.get("date") or ""),
                    "subject": message,
                    "url": str(item.get("html_url") or ""),
                }
            )
        return commits

    def list_workflow_runs(self, *, repo: str, workflow: str, limit: int = 3) -> list[dict[str, str]]:
        if not self._auth_token():
            return []
        payload = self._request(
            "GET",
            f"/repos/{repo_path(repo)}/actions/workflows/{workflow}/runs?per_page={max(1, min(limit, 5))}",
            None,
        )
        runs = payload.get("workflow_runs") if isinstance(payload, dict) else None
        if not isinstance(runs, list):
            return []
        found: list[dict[str, str]] = []
        for item in runs:
            if not isinstance(item, dict):
                continue
            found.append(
                {
                    "conclusion": str(item.get("conclusion") or item.get("status") or ""),
                    "date": str(item.get("created_at") or ""),
                    "url": str(item.get("html_url") or ""),
                    "sha": str(item.get("head_sha") or ""),
                }
            )
        return found

    def _request(
        self,
        method: str,
        path: str,
        payload: dict[str, Any] | None,
        *,
        expect_json: bool = True,
        not_found_ok: bool = False,
        allow_refresh: bool = True,
    ) -> Any:
        token = self._auth_token()
        if not token:
            raise RuntimeError("GITHUB_TOKEN or GitHub App auth is required when SRE_DRY_RUN=false")
        body = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = {
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "User-Agent": "homelab-sre-agent",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if payload is not None:
            headers["Content-Type"] = "application/json"
        request = Request(
            f"{self.api_url}{path}",
            data=body,
            method=method,
            headers=headers,
        )
        try:
            with urlopen(request, timeout=self.timeout_seconds) as response:
                data = response.read()
        except HTTPError as exc:
            if not_found_ok and exc.code == 404:
                return None
            details = exc.read().decode("utf-8", errors="replace")
            error = GitHubAPIError(exc.code, details)
            if exc.code == 403 and allow_refresh and self.invalidate_token is not None:
                with self._auth_lock:
                    refresh = not self._token_refresh_exhausted
                    if refresh:
                        self.invalidate_token()
                if refresh:
                    try:
                        return self._request(
                            method,
                            path,
                            payload,
                            expect_json=expect_json,
                            not_found_ok=not_found_ok,
                            allow_refresh=False,
                        )
                    except GitHubAPIError as retry_error:
                        if retry_error.status == 403:
                            with self._auth_lock:
                                self._token_refresh_exhausted = True
                        raise
                    except Exception as retry_exc:
                        # A failed remint must not turn the original 403 into a 500.
                        with self._auth_lock:
                            self._token_refresh_exhausted = True
                        raise error from retry_exc
            raise error from exc
        if response.status == 204:
            return {}
        if not expect_json or not data:
            return {}
        decoded = json.loads(data.decode("utf-8"))
        return decoded

    def _auth_token(self) -> str | None:
        if self.token_provider is not None:
            return self.token_provider()
        return self.token


def github_client_from_config(config: Config) -> GitHubClient:
    token_provider = None
    invalidate_token = None
    token = config.github_token
    if config.github_auth_mode == "app":
        missing = [
            name
            for name, value in (
                ("GITHUB_APP_ID", config.github_app_id),
                ("GITHUB_APP_INSTALLATION_ID", config.github_app_installation_id),
                ("GITHUB_APP_PRIVATE_KEY_B64", config.github_app_private_key),
            )
            if not value
        ]
        if missing and not config.dry_run:
            raise ValueError(f"GitHub App auth is missing required config: {', '.join(missing)}")
        if not missing:
            app_auth = GitHubAppInstallationAuth(
                app_id=config.github_app_id or "",
                installation_id=config.github_app_installation_id or "",
                private_key=config.github_app_private_key or "",
                api_url=config.github_api_url,
                timeout_seconds=config.http_timeout_seconds,
            )
            token_provider = app_auth.token
            invalidate_token = app_auth.invalidate
            token = None
    elif config.github_auth_mode != "token":
        raise ValueError("GITHUB_AUTH_MODE must be 'token' or 'app'")

    return GitHubClient(
        token=token,
        token_provider=token_provider,
        invalidate_token=invalidate_token,
        api_url=config.github_api_url,
        dry_run=config.dry_run,
        timeout_seconds=config.http_timeout_seconds,
    )


def repo_path(repo: str) -> str:
    owner, name = repo.split("/", 1)
    return f"{quote(owner, safe='')}/{quote(name, safe='')}"


def labels_from_issue_response(item: dict[str, Any]) -> tuple[str, ...]:
    return tuple(
        str(label_item.get("name"))
        for label_item in item.get("labels", [])
        if isinstance(label_item, dict) and label_item.get("name")
    )
