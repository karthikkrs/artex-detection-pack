import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from artex_detect.cli import main
from artex_detect.collector import Collector
from artex_detect.community_intel import load_community_intel, refresh_community_intel
from artex_detect.github_client import GitHubClient
from artex_detect.log_ui import render_analyze_page
from artex_detect.schedule import freshness, load_schedule, record_success, status_path


class FakeClient(GitHubClient):
    def __init__(self, mapping, downloads=None):
        super().__init__(token="test", read_environment=False, max_requests=300)
        self.mapping = mapping
        self.downloads = downloads or {}

    def get(self, path, params=None):
        self.stats.requests += 1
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


def _seed_root(tmp_path: Path) -> Path:
    root = tmp_path
    (root / "data").mkdir()
    (root / "data/seeds.json").write_text(
        json.dumps({"seeds": [{"full_name": "BaaRai/ARTEX"}], "search_queries": [], "priority_files": ["go.mod"]}),
        encoding="utf-8",
    )
    return root


def _base_mapping():
    return {
        "/repos/BaaRai/ARTEX": {
            "full_name": "BaaRai/ARTEX",
            "default_branch": "main",
            "forks_count": 1,
            "stargazers_count": 1,
            "fork": False,
        },
        "/repos/BaaRai/ARTEX/forks": [
            {"full_name": "old/ARTEX", "id": 1, "fork": True, "forks_count": 0, "default_branch": "main"}
        ],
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
        "/repos/old/ARTEX/releases": [],
        "/repos/old/ARTEX/tags": [],
        "/repos/old/ARTEX/commits/main": {"sha": "aaa", "commit": {"committer": {"date": "2026-12-01T00:00:00Z"}}},
        "file:BaaRai/ARTEX:go.mod": "module github.com/Autumn-27/artex\n",
        "file:BaaRai/ARTEX:CHANGELOG.md": "## [0.7.2] - 2026-12-14\n",
    }


def test_incremental_run_finds_new_version_when_default_branch_is_unchanged(tmp_path: Path):
    root = _seed_root(tmp_path)
    mapping = _base_mapping()
    Collector(FakeClient(mapping), root, max_repos=5, max_forks_per_seed=0).run(incremental=True)
    mapping["/repos/BaaRai/ARTEX/tags"] = [
        {"name": "v0.7.2", "commit": {"sha": "deadbeef"}},
        {"name": "v0.7.3", "commit": {"sha": "deadbeef"}},
    ]
    mapping["/repos/BaaRai/ARTEX/releases"] = list(mapping["/repos/BaaRai/ARTEX/releases"]) + [
        {
            "tag_name": "v0.7.3",
            "published_at": "2026-12-28T00:00:00Z",
            "html_url": "https://github.com/BaaRai/ARTEX/releases/tag/v0.7.3",
            "prerelease": False,
            "draft": False,
        }
    ]
    Collector(FakeClient(mapping), root, max_repos=5, max_forks_per_seed=0).run(incremental=True)
    versions = json.loads((root / "data/versions.json").read_text(encoding="utf-8"))
    labels = {(item["repository"], item["version"]) for item in versions["versions"]}
    assert ("BaaRai/ARTEX", "v0.7.2") in labels
    assert ("BaaRai/ARTEX", "v0.7.3") in labels


def test_incremental_run_finds_new_and_renamed_and_nested_forks(tmp_path: Path):
    root = _seed_root(tmp_path)
    mapping = _base_mapping()
    Collector(FakeClient(mapping), root, max_repos=5, max_forks_per_seed=0).run(incremental=True)
    state = json.loads((root / "data/collector_state.json").read_text(encoding="utf-8"))
    assert state["forks"]["BaaRai/ARTEX"]["complete"] is True

    mapping["/repos/BaaRai/ARTEX"]["forks_count"] = 2
    mapping["/repos/BaaRai/ARTEX/forks"] = [
        {"full_name": "renamed/scopeweaver", "id": 1, "fork": True, "forks_count": 1, "default_branch": "main"},
        {"full_name": "new/ARTEX", "id": 2, "fork": True, "forks_count": 0, "default_branch": "main"},
    ]
    mapping["/repos/renamed/scopeweaver/forks"] = [
        {"full_name": "nested/ARTEX", "id": 3, "fork": True, "forks_count": 0, "default_branch": "main"}
    ]
    for name in ("renamed/scopeweaver", "new/ARTEX", "nested/ARTEX"):
        mapping[f"/repos/{name}/releases"] = []
        mapping[f"/repos/{name}/tags"] = []
        mapping[f"/repos/{name}/commits/main"] = {"sha": "bbb", "commit": {"committer": {"date": "2026-12-28T00:00:00Z"}}}
    Collector(FakeClient(mapping), root, max_repos=8, max_forks_per_seed=0).run(incremental=True)
    state = json.loads((root / "data/collector_state.json").read_text(encoding="utf-8"))
    listed = state["forks"]["BaaRai/ARTEX"]["listed"]
    assert "new/ARTEX" in listed
    assert "renamed/scopeweaver" in listed
    assert "old/ARTEX" not in listed
    assert "nested/ARTEX" in state["discovered"]


def test_partial_community_refresh_keeps_previous_complete_data(tmp_path: Path):
    root = tmp_path
    (root / "data").mkdir()
    (root / "detections" / "community").mkdir(parents=True)
    previous = {
        "commit": "oldcommit",
        "complete": True,
        "indicator_count": 2,
        "indicators": [{"value": "keep-one"}, {"value": "keep-two"}],
        "rules": [{"path": "detections/sigma/artex_user_agent.yml"}],
    }
    (root / "data" / "community_intel.json").write_text(json.dumps(previous), encoding="utf-8")
    (root / "detections" / "community" / "README.md").write_text("previous rules index\n", encoding="utf-8")
    mapping = {
        "/repos/dale-sapalonah/artex-threat-intel": {"default_branch": "main"},
        "/repos/dale-sapalonah/artex-threat-intel/commits/main": {
            "sha": "newcommit",
            "commit": {"committer": {"date": "2026-12-28T00:00:00Z"}},
        },
        "/repos/dale-sapalonah/artex-threat-intel/git/trees/newcommit": {
            "truncated": False,
            "tree": [
                {"path": "iocs/iocs.csv", "type": "blob"},
                {"path": "intel/tool-artifacts.md", "type": "blob"},
            ],
        },
    }
    downloads = {
        "/iocs/iocs.csv": "indicator,type,actor,context,confidence,sources,first_seen\nonly-one,user-agent,ARTEX,partial,high,SRC,2026-12-28\n",
    }
    catalog = refresh_community_intel(FakeClient(mapping, downloads), root, incremental=True)
    assert catalog["refresh"]["status"] == "failed_kept_previous"
    kept = load_community_intel(root)
    assert [item["value"] for item in kept["indicators"]] == ["keep-one", "keep-two"]
    assert (root / "detections" / "community" / "README.md").read_text(encoding="utf-8") == "previous rules index\n"


def test_daily_update_stays_off_until_enabled(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("ARTEX_TOKEN_DIR", str(tmp_path / "cfg"))
    monkeypatch.setenv("ARTEX_SCHEDULE_BACKEND", "fake")
    assert load_schedule().get("enabled") is False
    assert main(["schedule", "status"]) == 0
    status = json.loads(capsys.readouterr().out)
    assert status["daily_update_enabled"] is False
    assert status["stale"] is True
    assert main(["schedule", "enable"]) == 0
    enabled = json.loads(capsys.readouterr().out)
    assert enabled["enabled"] is True
    assert (tmp_path / "cfg" / "daily-update.enabled").exists()
    assert main(["schedule", "disable"]) == 0
    disabled = json.loads(capsys.readouterr().out)
    assert disabled["enabled"] is False
    assert not (tmp_path / "cfg" / "daily-update.enabled").exists()


def test_stale_warning_uses_last_success(monkeypatch, tmp_path):
    monkeypatch.setenv("ARTEX_TOKEN_DIR", str(tmp_path / "cfg"))
    record_success({"changes": {"added_versions": ["BaaRai/ARTEX v0.7.3"], "added_forks": ["new/ARTEX"], "changed_fingerprints": {}}})
    fresh = freshness()
    assert fresh["stale"] is False
    assert fresh["last_result"]["added_versions"] == ["BaaRai/ARTEX v0.7.3"]
    old = datetime.now(timezone.utc) - timedelta(hours=40)
    status_path().write_text(json.dumps({"last_success_at": old.replace(microsecond=0).isoformat()}), encoding="utf-8")
    stale = freshness()
    assert stale["stale"] is True
    assert "stale" in stale["warning"]


def test_analyzer_links_and_rule_execution_note():
    html = render_analyze_page("csrf")
    assert 'href="https://github.com/dale-sapalonah/artex-threat-intel"' in html
    assert "does not execute those rule files" in html
    assert "function link(url)" in html
