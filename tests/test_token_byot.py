import json
import os
import stat
import threading
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from artex_detect.cli import main
from artex_detect.github_client import GitHubAuthError, GitHubClient, GitHubTransportError, assert_github_https
from artex_detect.log_analyze import analyze_uploads
from artex_detect.log_server import serve
from artex_detect.token_store import (
    clear_session_token,
    load_persistent,
    redact,
    remove_token,
    resolve_token,
    set_session_token,
    status,
    store_persistent,
    token_file,
)
from artex_detect.update import run_unified_update


SYNTHETIC = "ARTEX_SYNTHETIC_TOKEN_NOT_REAL_0001"
ROOT = Path(__file__).resolve().parent.parent

IOC_CSV = """indicator,type,actor,context,confidence,sources,first_seen
artex-update-check,user-agent,ARTEX (tool),ARTEX console update check,high,ARTEX-SRC,2026-11-25
"""


class FakeUpdateClient(GitHubClient):
    def __init__(self, token: str, mapping: dict, downloads: dict):
        super().__init__(token=token, read_environment=False, max_requests=200)
        self.mapping = mapping
        self.downloads = downloads

    def get(self, path, params=None):
        self.stats.requests += 1
        self.stats.rate_limit = 5000
        self.stats.rate_remaining = 4990
        self.stats.rate_reset = 2000000000
        key = path
        if params:
            key = path + "?" + "&".join(f"{k}={params[k]}" for k in sorted(params))
        if key in self.mapping:
            return self.mapping[key]
        if path in self.mapping:
            return self.mapping[path]
        return None

    def get_text_file(self, owner, repo, path, ref=None):
        self.stats.requests += 1
        return self.mapping.get(f"file:{owner}/{repo}:{path}")

    def _download_text(self, url):
        self.stats.requests += 1
        for suffix, text in self.downloads.items():
            if url.endswith(suffix):
                return text
        return None


class InvalidTokenClient(GitHubClient):
    def __init__(self, token: str):
        super().__init__(token=token, read_environment=False)

    def get(self, path, params=None):
        self.stats.requests += 1
        raise GitHubAuthError("GitHub rejected the token. It may be invalid, expired, or revoked.")


def _isolate(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setenv("ARTEX_TOKEN_DIR", str(tmp_path / "token-home"))
    monkeypatch.setenv("ARTEX_TOKEN_BACKEND", "file")
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.delenv("GH_TOKEN", raising=False)
    clear_session_token()
    clear_session_token("ui")
    remove_token()
    remove_token("ui")


def _pack_root(tmp_path: Path) -> Path:
    root = tmp_path / "pack"
    (root / "data").mkdir(parents=True)
    (root / "data" / "seeds.json").write_text(
        json.dumps({"seeds": [{"full_name": "BaaRai/ARTEX"}], "search_queries": [], "priority_files": ["go.mod"]}),
        encoding="utf-8",
    )
    (root / "data" / "versions.json").write_text(
        json.dumps({"versions": [{"repository": "BaaRai/ARTEX", "version": "v0.7.1", "kind": "github_tag"}]}),
        encoding="utf-8",
    )
    (root / "data" / "fingerprints.json").write_text(json.dumps({"fingerprints": [{"value": "keep-me"}]}), encoding="utf-8")
    (root / "data" / "community_intel.json").write_text(
        json.dumps({"indicators": [{"value": "previous-indicator"}], "commit": "old"}),
        encoding="utf-8",
    )
    (root / "VERSIONS.md").write_text("previous versions\n", encoding="utf-8")
    return root


def _success_client(token: str) -> FakeUpdateClient:
    mapping = {
        "/rate_limit": {"resources": {"core": {"limit": 5000, "remaining": 4990, "reset": 2000000000}}},
        "/repos/dale-sapalonah/artex-threat-intel": {"full_name": "dale-sapalonah/artex-threat-intel", "default_branch": "main"},
        "/repos/dale-sapalonah/artex-threat-intel/commits/main": {
            "sha": "abc123community",
            "commit": {"committer": {"date": "2026-12-25T05:21:39Z"}},
        },
        "/repos/dale-sapalonah/artex-threat-intel/git/trees/abc123community": {
            "truncated": False,
            "tree": [{"path": "iocs/iocs.csv", "type": "blob"}],
        },
        "/repos/BaaRai/ARTEX": {
            "full_name": "BaaRai/ARTEX",
            "default_branch": "main",
            "forks_count": 0,
            "stargazers_count": 1,
            "fork": False,
        },
        "/repos/BaaRai/ARTEX/commits/main": {"sha": "deadbeef", "commit": {"committer": {"date": "2026-12-27T00:00:00Z"}}},
        "/repos/BaaRai/ARTEX/tags": [{"name": "v0.7.2", "commit": {"sha": "deadbeef"}}],
        "/repos/BaaRai/ARTEX/releases": [
            {
                "tag_name": "v0.7.2",
                "published_at": "2026-12-14T16:45:04Z",
                "html_url": "https://github.com/BaaRai/ARTEX/releases/tag/v0.7.2",
                "prerelease": False,
                "draft": False,
            }
        ],
        "/repos/BaaRai/ARTEX/git/trees/deadbeef": {"truncated": False, "tree": []},
        "file:BaaRai/ARTEX:go.mod": "module github.com/Autumn-27/artex\n",
        "file:BaaRai/ARTEX:CHANGELOG.md": "## [0.7.2] - 2026-12-14\n",
    }
    downloads = {"/iocs/iocs.csv": IOC_CSV}
    return FakeUpdateClient(token, mapping, downloads)


def _assert_no_token(root: Path, extra: str = "") -> None:
    blob = extra
    for path in root.rglob("*"):
        if path.is_file():
            blob += path.read_text(encoding="utf-8", errors="replace")
    assert SYNTHETIC not in blob


def test_session_setup_does_not_write_a_file(monkeypatch, tmp_path):
    _isolate(monkeypatch, tmp_path)
    set_session_token(SYNTHETIC)
    resolved = resolve_token(allow_gh=False)
    assert resolved.token == SYNTHETIC
    assert resolved.source == "session"
    assert resolved.persistent is False
    assert not token_file().exists()
    shown = status()
    assert shown["configured"] is True
    assert SYNTHETIC not in json.dumps(shown)


def test_environment_and_github_cli_sources(monkeypatch, tmp_path):
    _isolate(monkeypatch, tmp_path)
    monkeypatch.setenv("GITHUB_TOKEN", SYNTHETIC)
    resolved = resolve_token(allow_gh=False)
    assert resolved.source == "environment:GITHUB_TOKEN"
    monkeypatch.delenv("GITHUB_TOKEN")
    monkeypatch.setattr("artex_detect.token_store.token_from_gh", lambda: SYNTHETIC)
    resolved = resolve_token(allow_env=False, allow_stored=False, allow_gh=True)
    assert resolved.source == "github_cli"
    assert resolved.token == SYNTHETIC


def test_hidden_prompt_setup(monkeypatch, tmp_path, capsys):
    _isolate(monkeypatch, tmp_path)
    monkeypatch.setattr("artex_detect.token_store.sys.stdin.isatty", lambda: True)
    monkeypatch.setattr("artex_detect.token_store.getpass.getpass", lambda prompt: SYNTHETIC)
    assert main(["token", "setup"]) == 0
    captured = capsys.readouterr()
    assert SYNTHETIC not in captured.out
    assert SYNTHETIC not in captured.err
    assert resolve_token(allow_env=False, allow_stored=False, allow_gh=False).source == "session"


def test_persist_uses_user_only_file_outside_project(monkeypatch, tmp_path):
    _isolate(monkeypatch, tmp_path)
    storage = store_persistent(SYNTHETIC, project_root=ROOT)
    assert storage == "user_file"
    path = token_file()
    assert path.is_file()
    assert ROOT not in path.resolve().parents
    mode = path.stat().st_mode
    assert mode & stat.S_IRWXG == 0
    assert mode & stat.S_IRWXO == 0
    loaded, backend = load_persistent()
    assert loaded == SYNTHETIC
    assert backend == "user_file"


def test_remove_clears_session_and_saved_token(monkeypatch, tmp_path):
    _isolate(monkeypatch, tmp_path)
    set_session_token(SYNTHETIC)
    store_persistent(SYNTHETIC, project_root=ROOT)
    result = remove_token()
    assert result["removed_file"] is True
    assert not token_file().exists()
    assert resolve_token(allow_gh=False).token is None


def test_redirect_and_non_https_are_rejected():
    try:
        assert_github_https("http://api.github.com/rate_limit")
        raise AssertionError("http should be rejected")
    except GitHubTransportError:
        pass
    try:
        assert_github_https("https://evil.example/steal")
        raise AssertionError("foreign host should be rejected")
    except GitHubTransportError:
        pass
    assert_github_https("https://api.github.com/rate_limit")
    assert SYNTHETIC not in redact(f"Authorization: Bearer {SYNTHETIC}", [SYNTHETIC])


def test_unified_update_merges_community_and_catalog(monkeypatch, tmp_path):
    _isolate(monkeypatch, tmp_path)
    monkeypatch.setattr(
        "artex_detect.update.refresh_offensive_agency",
        lambda *args, **kwargs: {
            "source": "offensive.agency",
            "refresh": {"status": "updated"},
            "hosts_total": 1,
            "domains_total": 1,
            "sigma_count": 1,
        },
    )
    root = _pack_root(tmp_path)
    client = _success_client(SYNTHETIC)
    summary = run_unified_update(root, client, max_repos=5, max_forks_per_seed=0)
    assert summary["ok"] is True
    assert summary["community"]["source_url"] == "https://github.com/dale-sapalonah/artex-threat-intel"
    assert summary["community"]["indicator_count"] >= 1
    assert summary["github"]["rate_remaining"] == 4990
    community = json.loads((root / "data" / "community_intel.json").read_text(encoding="utf-8"))
    assert any(item["value"] == "artex-update-check" for item in community["indicators"])
    assert community["license"] == "CC BY 4.0"
    versions = json.loads((root / "data" / "versions.json").read_text(encoding="utf-8"))
    labels = {(item.get("repository"), item.get("version")) for item in versions["versions"]}
    assert ("BaaRai/ARTEX", "v0.7.1") in labels
    assert ("BaaRai/ARTEX", "v0.7.2") in labels
    _assert_no_token(root, json.dumps(summary))


def test_invalid_token_keeps_last_good_data(monkeypatch, tmp_path):
    _isolate(monkeypatch, tmp_path)
    root = _pack_root(tmp_path)
    before = (root / "data" / "versions.json").read_text(encoding="utf-8")
    try:
        run_unified_update(root, InvalidTokenClient(SYNTHETIC))
        raise AssertionError("invalid token should fail")
    except GitHubAuthError as exc:
        assert "invalid" in str(exc) or "rejected" in str(exc)
        assert SYNTHETIC not in str(exc)
    assert (root / "data" / "versions.json").read_text(encoding="utf-8") == before
    community = json.loads((root / "data" / "community_intel.json").read_text(encoding="utf-8"))
    assert community["indicators"][0]["value"] == "previous-indicator"
    _assert_no_token(root)


def test_offline_analysis_works_without_a_token(monkeypatch, tmp_path):
    _isolate(monkeypatch, tmp_path)
    sample = (ROOT / "samples/logs/SAMPLE_http_artex_positive.access.log").read_text(encoding="utf-8")
    result = analyze_uploads(ROOT, [{"filename": "SAMPLE_http_artex_positive.access.log", "text": sample}])
    assert result["event_count"] >= 2
    assert SYNTHETIC not in json.dumps(result)


def _csrf_from_page(base: str) -> str:
    html = urlopen(base + "/", timeout=5).read().decode("utf-8")
    marker = 'name="csrf-token" content="'
    start = html.index(marker) + len(marker)
    return html[start : html.index('"', start)]


def test_localhost_ui_token_setup_csrf_and_no_leak(monkeypatch, tmp_path):
    _isolate(monkeypatch, tmp_path)
    seen = {}

    def updater(token, progress):
        seen["token"] = token
        progress({"stage": "community", "message": "Fetching community collection.", "rate_remaining": 10, "rate_limit": 60})
        return {"ok": True, "community": {"indicator_count": 1}, "privacy": "token omitted"}

    httpd = serve(ROOT, host="127.0.0.1", port=0, updater=updater)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        host, port = httpd.server_address[:2]
        base = f"http://{host}:{port}"
        html = urlopen(base + "/", timeout=5).read().decode("utf-8")
        assert "Update public catalogs with your GitHub token" in html
        assert "Public repositories" in html
        csrf = _csrf_from_page(base)
        origin = base

        blocked = Request(
            base + "/api/token",
            data=json.dumps({"token": SYNTHETIC}).encode("utf-8"),
            headers={"Content-Type": "application/json", "Origin": "http://evil.example"},
            method="POST",
        )
        try:
            urlopen(blocked, timeout=5)
            raise AssertionError("cross-site token post should fail")
        except HTTPError as exc:
            assert exc.code == 403
            assert SYNTHETIC not in exc.read().decode("utf-8")

        save = Request(
            base + "/api/token",
            data=json.dumps({"token": SYNTHETIC, "persist": False}).encode("utf-8"),
            headers={"Content-Type": "application/json", "Origin": origin, "X-ARTEX-CSRF": csrf},
            method="POST",
        )
        saved = json.loads(urlopen(save, timeout=5).read().decode("utf-8"))
        assert saved["ok"] is True
        assert SYNTHETIC not in json.dumps(saved)
        status_body = urlopen(base + "/api/token/status", timeout=5).read().decode("utf-8")
        assert SYNTHETIC not in status_body
        assert "session" in status_body

        start = Request(
            base + "/api/update",
            data=b"{}",
            headers={"Content-Type": "application/json", "Origin": origin, "X-ARTEX-CSRF": csrf},
            method="POST",
        )
        started = json.loads(urlopen(start, timeout=5).read().decode("utf-8"))
        assert started["started"] is True
        assert SYNTHETIC not in json.dumps(started)
        status_update = {}
        for _ in range(20):
            status_update = json.loads(urlopen(base + "/api/update/status", timeout=5).read().decode("utf-8"))
            if not status_update["running"] and (status_update["result"] or status_update["error"]):
                break
        assert seen.get("token") == SYNTHETIC
        assert SYNTHETIC not in json.dumps(status_update)
        assert status_update["result"]["ok"] is True

        remove = Request(
            base + "/api/token/remove",
            data=b"{}",
            headers={"Content-Type": "application/json", "Origin": origin, "X-ARTEX-CSRF": csrf},
            method="POST",
        )
        removed = json.loads(urlopen(remove, timeout=5).read().decode("utf-8"))
        assert SYNTHETIC not in json.dumps(removed)

        sample = (ROOT / "samples/logs/SAMPLE_http_artex_positive.access.log").read_text(encoding="utf-8")
        analyze = Request(
            base + "/api/analyze",
            data=json.dumps({"uploads": [{"filename": "SAMPLE_http_artex_positive.access.log", "text": sample}]}).encode("utf-8"),
            headers={"Content-Type": "application/json", "Origin": origin, "X-ARTEX-CSRF": csrf},
            method="POST",
        )
        result = json.loads(urlopen(analyze, timeout=5).read().decode("utf-8"))
        assert result["event_count"] >= 2
        assert SYNTHETIC not in json.dumps(result)
    finally:
        httpd.shutdown()
        httpd.server_close()
        clear_session_token("ui")


def test_packaged_tree_does_not_contain_a_bundled_token():
    skip = {".git", ".venv", "__pycache__", ".pytest_cache"}
    for path in ROOT.rglob("*"):
        if any(part in skip for part in path.parts):
            continue
        if not path.is_file():
            continue
        if path.suffix in {".png", ".jpg", ".zip", ".pyc"}:
            continue
        if path.name.startswith("test_") or path.name == "token_store.py":
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        assert SYNTHETIC not in text
        assert "ghp_" not in text
        assert "github_pat_" not in text
