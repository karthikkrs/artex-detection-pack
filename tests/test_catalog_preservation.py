import json
import shutil
import threading
from http.client import HTTPConnection
from pathlib import Path

from artex_detect.collector import Collector
from artex_detect.github_client import GitHubClient
from artex_detect.log_server import serve
from artex_detect.update import run_unified_update
from artex_detect.versions import (
    fill_release_dates,
    merge_catalog_documents,
    normalize_version,
    search_versions,
)

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"


class FakeClient(GitHubClient):
    def __init__(self, mapping, downloads=None):
        super().__init__(token="ARTEX_SYNTHETIC_TOKEN_NOT_REAL", read_environment=False, max_requests=5000)
        self.mapping = mapping
        self.downloads = downloads or {}
        self.stats.authenticated = True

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


def _catalog():
    return json.loads((DATA / "versions.json").read_text(encoding="utf-8"))


def _fingerprints():
    return json.loads((DATA / "fingerprints.json").read_text(encoding="utf-8"))


def _copy_pack(tmp_path: Path) -> Path:
    root = tmp_path / "pack"
    shutil.copytree(ROOT / "data", root / "data", ignore=shutil.ignore_patterns("cache", "state.json"))
    shutil.copytree(ROOT / "detections", root / "detections")
    (root / "VERSIONS.md").write_text((ROOT / "VERSIONS.md").read_text(encoding="utf-8"), encoding="utf-8")
    return root


def _mapping():
    return {
        "/rate_limit": {"resources": {"core": {"limit": 5000, "remaining": 4990, "reset": 2000000000}}},
        "/repos/dale-sapalonah/artex-threat-intel": {
            "full_name": "dale-sapalonah/artex-threat-intel",
            "default_branch": "main",
        },
        "/repos/dale-sapalonah/artex-threat-intel/commits/main": {
            "sha": "2af389fe1593f3e270abb12e34e2a531cd8a032f",
            "commit": {"committer": {"date": "2026-12-25T05:21:39Z"}},
        },
        "/repos/dale-sapalonah/artex-threat-intel/git/trees/2af389fe1593f3e270abb12e34e2a531cd8a032f": {
            "truncated": False,
            "tree": [{"path": "iocs/iocs.csv", "type": "blob"}],
        },
        "/repos/BaaRai/ARTEX": {
            "full_name": "BaaRai/ARTEX",
            "default_branch": "main",
            "forks_count": 1,
            "stargazers_count": 100000,
            "fork": False,
        },
        "/repos/BaaRai/ARTEX/commits/main": {
            "sha": "deadbeef",
            "commit": {"committer": {"date": "2026-12-27T00:00:00Z"}},
        },
        "/repos/BaaRai/ARTEX/tags": [{"name": "v9.9.9-preservation", "commit": {"sha": "cafe01"}}],
        "/repos/BaaRai/ARTEX/releases": [
            {
                "tag_name": "v9.9.9-preservation",
                "published_at": "2026-12-28T00:00:00Z",
                "html_url": "https://github.com/BaaRai/ARTEX/releases/tag/v9.9.9-preservation",
                "prerelease": False,
                "draft": False,
            }
        ],
        "/repos/BaaRai/ARTEX/git/trees/deadbeef": {"truncated": False, "tree": []},
        "/repos/BaaRai/ARTEX/forks": [{"full_name": "missing-fork/ARTEX", "fork": True}],
        "file:BaaRai/ARTEX:go.mod": "module github.com/Autumn-27/artex\n",
    }


def _keys(doc):
    return {(item.get("repository"), item.get("version")) for item in doc["versions"]}


def _fingerprint_ids(doc):
    return {
        (item.get("kind"), item.get("value"), item.get("repo"), item.get("file"), item.get("tag"), item.get("commit"))
        for item in doc["fingerprints"]
    }


def test_merged_catalog_keeps_every_imported_entry():
    catalog = _catalog()
    fingerprints = _fingerprints()
    assert len(catalog["versions"]) == 27324
    assert catalog["counts"]["entries"] == 27324
    assert catalog["counts"]["unique_repositories"] == 3814
    assert catalog["complete"] is False
    assert catalog["coverage"]["forks_listed"] == 31258
    assert catalog["coverage"]["stopped_for_rate_limit"] is False
    assert len(fingerprints["fingerprints"]) == 119
    assert sum(1 for item in catalog["versions"] if item.get("fingerprint_links")) == 114
    assert any(item.get("version") == "vulnhub-0.3.43.1" for item in catalog["versions"])


def test_normalize_strips_v_only_before_a_digit():
    assert normalize_version("v0.7.2") == "0.7.2"
    assert normalize_version("V1.2.3") == "1.2.3"
    assert normalize_version("vulnhub-0.3.43.1") == "vulnhub-0.3.43.1"
    assert normalize_version("version") == "version"


def test_release_dates_are_not_copied_across_different_versions():
    filled = fill_release_dates(
        [
            {
                "repository": "BaaRai/ARTEX",
                "version": "v0.7.2",
                "kind": "github_release",
                "release_date": "2026-12-14T16:45:04Z",
                "commit": "abc",
            },
            {
                "repository": "BaaRai/ARTEX",
                "version": "v0.7.3",
                "kind": "github_tag",
                "release_date": None,
                "commit": "abc",
            },
        ]
    )
    other = next(item for item in filled if item["version"] == "v0.7.3")
    assert other["release_date"] is None


def test_merge_versions_keeps_coverage_counts_from_the_merged_catalog():
    catalog = _catalog()
    merged = merge_catalog_documents(
        catalog,
        {
            "complete": False,
            "coverage": {"forks_listed": 1, "repos_discovered": 1, "missing": {}},
            "versions": [{"repository": "BaaRai/ARTEX", "version": "v9.9.9-merge", "kind": "github_tag"}],
        },
    )
    assert merged["counts"]["entries"] == 27325
    assert merged["coverage"]["forks_listed"] == 31258
    assert merged["coverage"]["catalog_entries"] == 27325
    assert merged["complete"] is False


def _assert_preserved(root: Path, before_versions, before_fingerprints, before_links):
    versions = json.loads((root / "data" / "versions.json").read_text(encoding="utf-8"))
    fingerprints = json.loads((root / "data" / "fingerprints.json").read_text(encoding="utf-8"))
    assert before_versions <= _keys(versions)
    assert len(versions["versions"]) >= 27324
    assert before_fingerprints <= _fingerprint_ids(fingerprints)
    assert len(fingerprints["fingerprints"]) >= 119
    linked = {
        (item.get("repository"), item.get("version"))
        for item in versions["versions"]
        if item.get("fingerprint_links")
    }
    assert before_links <= linked
    assert versions["complete"] is False
    assert not any(item.get("kind") == "fork_head" for item in versions["versions"])
    assert versions["coverage"]["forks_listed"] >= 31258


def test_full_refresh_and_incremental_update_keep_merged_catalog(tmp_path: Path, monkeypatch):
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
    before = _catalog()
    before_versions = _keys(before)
    before_links = {
        (item.get("repository"), item.get("version"))
        for item in before["versions"]
        if item.get("fingerprint_links")
    }
    before_fingerprints = _fingerprint_ids(_fingerprints())

    full_root = _copy_pack(tmp_path / "full")
    Collector(FakeClient(_mapping()), full_root, max_repos=5, max_forks_per_seed=0, max_version_repos=8).run(
        incremental=False,
        refresh_community=False,
    )
    _assert_preserved(full_root, before_versions, before_fingerprints, before_links)
    full_versions = json.loads((full_root / "data" / "versions.json").read_text(encoding="utf-8"))
    assert ("BaaRai/ARTEX", "v9.9.9-preservation") in _keys(full_versions)

    incremental_root = _copy_pack(tmp_path / "incremental")
    state = json.loads((incremental_root / "data" / "collector_state.json").read_text(encoding="utf-8"))
    state["repos"] = {}
    (incremental_root / "data" / "collector_state.json").write_text(json.dumps(state), encoding="utf-8")
    summary = run_unified_update(
        incremental_root,
        FakeClient(_mapping(), {"/iocs/iocs.csv": "indicator,type,actor,context,confidence,sources,first_seen\nartex-update-check,user-agent,ARTEX (tool),update check,high,ARTEX-SRC,2026-11-25\n"}),
        incremental=True,
        max_repos=5,
        max_forks_per_seed=0,
        max_version_repos=8,
    )
    assert summary["ok"] is True
    _assert_preserved(incremental_root, before_versions, before_fingerprints, before_links)
    versions = json.loads((incremental_root / "data" / "versions.json").read_text(encoding="utf-8"))
    assert ("BaaRai/ARTEX", "v9.9.9-preservation") in _keys(versions)

    full_update_root = _copy_pack(tmp_path / "full-update")
    summary = run_unified_update(
        full_update_root,
        FakeClient(_mapping(), {"/iocs/iocs.csv": "indicator,type,actor,context,confidence,sources,first_seen\nartex-update-check,user-agent,ARTEX (tool),update check,high,ARTEX-SRC,2026-11-25\n"}),
        incremental=False,
        max_repos=5,
        max_forks_per_seed=0,
        max_version_repos=8,
    )
    assert summary["ok"] is True
    _assert_preserved(full_update_root, before_versions, before_fingerprints, before_links)
    full_update_versions = json.loads((full_update_root / "data" / "versions.json").read_text(encoding="utf-8"))
    assert ("BaaRai/ARTEX", "v9.9.9-preservation") in _keys(full_update_versions)


def test_failed_repository_lookup_does_not_add_placeholder_version(tmp_path: Path):
    root = _copy_pack(tmp_path)
    Collector(FakeClient(_mapping()), root, max_repos=5, max_forks_per_seed=0, max_version_repos=0).run(
        incremental=True,
        refresh_community=False,
    )
    versions = json.loads((root / "data" / "versions.json").read_text(encoding="utf-8"))
    assert not any(item.get("repository") == "missing-fork/ARTEX" for item in versions["versions"])
    assert not any(item.get("version") == "fork-head" for item in versions["versions"])


def test_version_search_is_paginated():
    catalog = _catalog()
    page = search_versions(catalog, query="vulnhub", page=1, page_size=5)
    assert page["total"] >= 15
    assert len(page["results"]) == 5
    assert page["pages"] >= 3
    assert all("vulnhub" in str(item["version"]) for item in page["results"])
    assert page["complete"] is False

    httpd = serve(ROOT, host="127.0.0.1", port=0)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        host, port = httpd.server_address
        conn = HTTPConnection(host, port, timeout=30)
        conn.request("GET", "/api/versions?q=yangzifun/ARTEX&page=1&page_size=10")
        response = conn.getresponse()
        payload = json.loads(response.read().decode("utf-8"))
        assert response.status == 200
        assert payload["total"] >= 1
        assert len(payload["results"]) <= 10
        conn.close()
        conn = HTTPConnection(host, port, timeout=10)
        conn.request("GET", "/")
        html = conn.getresponse().read().decode("utf-8")
        assert "Search the version catalog" in html
        conn.close()
    finally:
        httpd.shutdown()
