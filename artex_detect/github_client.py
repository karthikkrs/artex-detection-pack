"""Read-only GitHub REST client. GET requests only. Never clones or executes code."""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable

from artex_detect.token_store import redact


API = "https://api.github.com"
USER_AGENT = "artex-detection-pack-collector/0.1 (defensive; static analysis)"
SEARCH_RESULT_CAP = 1000
GITHUB_HOSTS = frozenset(
    {
        "api.github.com",
        "github.com",
        "www.github.com",
        "raw.githubusercontent.com",
        "objects.githubusercontent.com",
        "codeload.github.com",
    }
)


class RateLimitExceeded(RuntimeError):
    def __init__(self, reset_epoch: int | None, remaining: int | None):
        self.reset_epoch = reset_epoch
        self.remaining = remaining
        super().__init__(f"GitHub rate limit exceeded (remaining={remaining}, reset={reset_epoch})")


class GitHubAuthError(RuntimeError):
    def __init__(self, message: str = "GitHub rejected the token. It may be invalid, expired, or revoked."):
        super().__init__(message)


class GitHubTransportError(RuntimeError):
    pass


@dataclass
class GitHubStats:
    requests: int = 0
    bytes_read: int = 0
    rate_limit: int | None = None
    rate_remaining: int | None = None
    rate_reset: int | None = None
    errors: list[str] = field(default_factory=list)
    authenticated: bool = False


@dataclass
class PageResult:
    items: list[Any]
    pages_fetched: int
    complete: bool
    accessible: bool
    total_count: int | None = None
    stop_reason: str | None = None
    next_page: int | None = None


def assert_github_https(url: str) -> urllib.parse.ParseResult:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or (parsed.hostname or "") not in GITHUB_HOSTS:
        raise GitHubTransportError("GitHub requests must use HTTPS on a GitHub host.")
    if parsed.username or parsed.password:
        raise GitHubTransportError("GitHub URLs must not include credentials.")
    return parsed


class SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Follow redirects only to GitHub HTTPS hosts, and never forward the token off the API host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        assert_github_https(newurl)
        redirected = super().redirect_request(req, fp, code, msg, headers, newurl)
        if redirected is None:
            return None
        dest = urllib.parse.urlparse(newurl).hostname
        if dest != "api.github.com":
            redirected.remove_header("Authorization")
        return redirected


_OPENER = urllib.request.build_opener(SafeRedirectHandler)


class GitHubClient:
    def __init__(
        self,
        token: str | None = None,
        timeout: float = 30.0,
        max_requests: int | None = None,
        *,
        read_environment: bool = True,
        on_progress: Callable[[dict[str, Any]], None] | None = None,
    ):
        if token is None and read_environment:
            token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
        self.token = token or None
        self.timeout = timeout
        self.max_requests = max_requests
        self.on_progress = on_progress
        self.stats = GitHubStats(authenticated=bool(self.token))

    def __repr__(self) -> str:
        return f"GitHubClient(authenticated={bool(self.token)})"

    def _headers(self, *, authorize: bool) -> dict[str, str]:
        headers = {
            "Accept": "application/vnd.github+json",
            "User-Agent": USER_AGENT,
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if authorize and self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        return headers

    def _safe_error(self, text: str) -> str:
        return redact(text, [self.token] if self.token else None)

    def _open(self, url: str, headers: dict[str, str]):
        assert_github_https(url)
        req = urllib.request.Request(url, headers=headers, method="GET")
        return _OPENER.open(req, timeout=self.timeout)

    def get(self, path: str, params: dict[str, Any] | None = None) -> Any:
        if self.max_requests is not None and self.stats.requests >= self.max_requests:
            raise RateLimitExceeded(self.stats.rate_reset, self.stats.rate_remaining)
        query = f"?{urllib.parse.urlencode(params)}" if params else ""
        url = path if path.startswith("http") else f"{API}{path}{query}"
        self.stats.requests += 1
        try:
            with self._open(url, self._headers(authorize=True)) as resp:
                self._capture_rate(resp.headers)
                body = resp.read()
                self.stats.bytes_read += len(body)
                self._emit_progress(path)
                if not body:
                    return None
                return json.loads(body.decode("utf-8"))
        except GitHubTransportError:
            raise
        except urllib.error.HTTPError as exc:
            self._capture_rate(exc.headers)
            payload = exc.read().decode("utf-8", errors="replace")
            self._emit_progress(path)
            if exc.code == 401 or _credentials_rejected(exc.code, payload, self.stats.rate_remaining):
                raise GitHubAuthError(_auth_message(exc.code, payload)) from None
            if exc.code in {403, 429} and (
                (self.stats.rate_remaining is not None and self.stats.rate_remaining <= 0)
                or "rate limit" in payload.lower()
            ):
                raise RateLimitExceeded(self.stats.rate_reset, self.stats.rate_remaining) from None
            if exc.code == 404:
                return None
            self.stats.errors.append(self._safe_error(f"{exc.code} {url}: {payload[:240]}"))
            raise
        except urllib.error.URLError as exc:
            self.stats.errors.append(self._safe_error(f"network {url}: {exc}"))
            raise

    def validate(self) -> dict[str, Any]:
        data = self.get("/rate_limit") or {}
        core = ((data.get("resources") or {}).get("core") or {}) if isinstance(data, dict) else {}
        return {
            "authenticated": bool(self.token),
            "rate_limit": core.get("limit", self.stats.rate_limit),
            "rate_remaining": core.get("remaining", self.stats.rate_remaining),
            "rate_reset": core.get("reset", self.stats.rate_reset),
        }

    def paginate(
        self,
        path: str,
        params: dict[str, Any] | None = None,
        *,
        per_page: int = 100,
        search: bool = False,
        max_items: int | None = None,
        start_page: int = 1,
    ) -> PageResult:
        """Fetch every page until a short page, a cap, or an access failure.

        GitHub search cannot return more than SEARCH_RESULT_CAP hits. Fork, tag,
        and release listings have no such documented cap and are followed until
        a short page.
        """
        items: list[Any] = []
        pages_fetched = 0
        total_count: int | None = None
        page = start_page
        base = dict(params or {})
        while True:
            if max_items is not None and len(items) >= max_items:
                return PageResult(
                    items=items[:max_items],
                    pages_fetched=pages_fetched,
                    complete=False,
                    accessible=True,
                    total_count=total_count,
                    stop_reason="max_items",
                    next_page=page,
                )
            query = dict(base)
            query["per_page"] = per_page
            query["page"] = page
            data = self.get(path, query)
            pages_fetched += 1
            if data is None:
                return PageResult(
                    items=items,
                    pages_fetched=pages_fetched,
                    complete=False,
                    accessible=False,
                    total_count=total_count,
                    stop_reason="not_found",
                    next_page=page,
                )
            if search:
                if not isinstance(data, dict):
                    return PageResult(
                        items=items,
                        pages_fetched=pages_fetched,
                        complete=False,
                        accessible=True,
                        total_count=total_count,
                        stop_reason="unexpected_payload",
                        next_page=page,
                    )
                total_count = int(data.get("total_count") or 0)
                batch = list(data.get("items") or [])
            else:
                if not isinstance(data, list):
                    return PageResult(
                        items=items,
                        pages_fetched=pages_fetched,
                        complete=False,
                        accessible=True,
                        total_count=total_count,
                        stop_reason="unexpected_payload",
                        next_page=page,
                    )
                batch = data
            if max_items is not None:
                remaining = max_items - len(items)
                items.extend(batch[:remaining])
            else:
                items.extend(batch)
            if len(batch) < per_page:
                complete = True
                stop_reason = None
                if search and total_count is not None and total_count > len(items):
                    complete = False
                    stop_reason = "search_incomplete"
                return PageResult(
                    items=items,
                    pages_fetched=pages_fetched,
                    complete=complete,
                    accessible=True,
                    total_count=total_count,
                    stop_reason=stop_reason,
                    next_page=None,
                )
            if search and len(items) >= SEARCH_RESULT_CAP:
                complete = total_count is not None and total_count <= len(items)
                return PageResult(
                    items=items[:SEARCH_RESULT_CAP],
                    pages_fetched=pages_fetched,
                    complete=complete,
                    accessible=True,
                    total_count=total_count,
                    stop_reason=None if complete else "github_search_cap",
                    next_page=None if complete else page + 1,
                )
            page += 1

    def _capture_rate(self, headers: Any) -> None:
        if headers is None:
            return
        limit = headers.get("X-RateLimit-Limit")
        remaining = headers.get("X-RateLimit-Remaining")
        reset = headers.get("X-RateLimit-Reset")
        if limit is not None:
            self.stats.rate_limit = int(limit)
        if remaining is not None:
            self.stats.rate_remaining = int(remaining)
        if reset is not None:
            self.stats.rate_reset = int(reset)

    def _emit_progress(self, path: str) -> None:
        if not self.on_progress:
            return
        self.on_progress(
            {
                "stage": "github",
                "message": f"GitHub request {self.stats.requests}",
                "path": path if not path.startswith("http") else "github",
                "requests": self.stats.requests,
                "rate_limit": self.stats.rate_limit,
                "rate_remaining": self.stats.rate_remaining,
                "rate_reset": self.stats.rate_reset,
                "authenticated": self.stats.authenticated,
            }
        )

    def get_text_file(self, owner: str, repo: str, path: str, ref: str | None = None) -> str | None:
        params = {"ref": ref} if ref else None
        data = self.get(f"/repos/{owner}/{repo}/contents/{urllib.parse.quote(path)}", params)
        if not data or not isinstance(data, dict):
            return None
        if data.get("encoding") == "base64" and data.get("content"):
            import base64

            raw = base64.b64decode(data["content"])
            if b"\x00" in raw[:1024]:
                return None
            try:
                return raw.decode("utf-8")
            except UnicodeDecodeError:
                return raw.decode("utf-8", errors="replace")
        if data.get("type") == "file" and data.get("download_url"):
            return self._download_text(data["download_url"])
        return None

    def _download_text(self, url: str) -> str | None:
        if self.max_requests is not None and self.stats.requests >= self.max_requests:
            raise RateLimitExceeded(self.stats.rate_reset, self.stats.rate_remaining)
        self.stats.requests += 1
        try:
            # Raw file hosts do not need the token. Omitting it avoids leaking it on a redirect.
            with self._open(url, self._headers(authorize=False)) as resp:
                body = resp.read()
                self.stats.bytes_read += len(body)
                if b"\x00" in body[:1024]:
                    return None
                return body.decode("utf-8", errors="replace")
        except GitHubTransportError:
            raise
        except urllib.error.HTTPError:
            return None

    def sleep_until_reset_if_needed(self, min_remaining: int = 2) -> bool:
        remaining = self.stats.rate_remaining
        if remaining is None or remaining > min_remaining:
            return False
        reset = self.stats.rate_reset
        if not reset:
            return True
        wait = max(0, reset - int(time.time()) + 1)
        # Do not sleep for a long unauthenticated window inside an automated run.
        return wait > 0


def _credentials_rejected(code: int, payload: str, remaining: int | None) -> bool:
    if code != 403:
        return False
    text = payload.lower()
    if remaining is not None and remaining <= 0:
        return False
    return "bad credentials" in text or "requires authentication" in text


def _auth_message(code: int, payload: str) -> str:
    text = payload.lower()
    if "expired" in text:
        return "GitHub says this token has expired. Create a new short-lived token and try again."
    if code == 401 or "bad credentials" in text:
        return "GitHub rejected the token. It may be invalid, expired, or revoked."
    return "GitHub refused this token for the requested public read."
