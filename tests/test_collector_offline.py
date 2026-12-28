import json
from pathlib import Path

from artex_detect.collector import Collector
from artex_detect.github_client import GitHubClient, PageResult


class FakeClient(GitHubClient):
    def __init__(self, mapping):
        super().__init__(token="test", max_requests=200)
        self.mapping = mapping
        self.stats.authenticated = True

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


def test_collector_incremental_skip(tmp_path: Path):
    root = tmp_path
    (root / "data").mkdir()
    (root / "data/seeds.json").write_text(
        json.dumps(
            {
                "seeds": [{"full_name": "BaaRai/ARTEX"}],
                "search_queries": [],
                "priority_files": ["go.mod"],
            }
        ),
        encoding="utf-8",
    )
    mapping = {
        "/repos/BaaRai/ARTEX": {
            "full_name": "BaaRai/ARTEX",
            "default_branch": "main",
            "forks_count": 0,
            "stargazers_count": 1,
            "fork": False,
        },
        "/repos/BaaRai/ARTEX/commits/main": {
            "sha": "deadbeef",
            "commit": {"committer": {"date": "2026-12-27T00:00:00Z"}},
        },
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
    collector = Collector(FakeClient(mapping), root, max_repos=5, max_forks_per_seed=0)
    first = collector.run(incremental=True)
    assert first["coverage"]["repos_fingerprinted"] == 1
    second = collector.run(incremental=True)
    assert second["coverage"]["repos_skipped_unchanged"] == 1
    catalog = json.loads((root / "data/fingerprints.json").read_text(encoding="utf-8"))
    assert any(fp["value"] == "github.com/Autumn-27/artex" for fp in catalog["fingerprints"])
    versions = json.loads((root / "data/versions.json").read_text(encoding="utf-8"))
    matched = [item for item in versions["versions"] if item["version"] == "v0.7.2"]
    assert len(matched) == 1
    assert matched[0]["kind"] == "github_release"
    assert "github_tag" in (matched[0].get("observed_as") or [])
    assert matched[0]["release_date"] == "2026-12-14T16:45:04Z"
    assert (root / "VERSIONS.md").exists()
    assert (root / "data/collector_state.json").exists()
    assert versions["complete"] is False
    assert versions["counts"]["unique_repository_version_pairs"] == len(versions["versions"])


def test_collector_fills_tag_date_from_commit(tmp_path: Path):
    root = tmp_path
    (root / "data").mkdir()
    (root / "data/seeds.json").write_text(
        json.dumps(
            {
                "seeds": [{"full_name": "MoLeft/ARTEX"}],
                "search_queries": [],
                "priority_files": ["go.mod"],
            }
        ),
        encoding="utf-8",
    )
    mapping = {
        "/repos/MoLeft/ARTEX": {
            "full_name": "MoLeft/ARTEX",
            "default_branch": "main",
            "forks_count": 0,
            "stargazers_count": 1,
            "fork": False,
        },
        "/repos/MoLeft/ARTEX/commits/main": {
            "sha": "abc123",
            "commit": {"committer": {"date": "2026-11-07T00:00:00Z"}},
        },
        "/repos/MoLeft/ARTEX/tags": [{"name": "v0.26.11.07.003-beta", "commit": {"sha": "abc123"}}],
        "/repos/MoLeft/ARTEX/releases": [],
        "/repos/MoLeft/ARTEX/commits?per_page=1&sha=abc123": [
            {"sha": "abc123", "commit": {"committer": {"date": "2026-11-07T12:00:00Z"}}}
        ],
        "/repos/MoLeft/ARTEX/git/trees/abc123": {"truncated": False, "tree": []},
        "file:MoLeft/ARTEX:go.mod": "module github.com/Autumn-27/artex\n",
    }
    collector = Collector(FakeClient(mapping), root, max_repos=5, max_forks_per_seed=0)
    collector.run(incremental=False)
    versions = json.loads((root / "data/versions.json").read_text(encoding="utf-8"))
    tag = next(item for item in versions["versions"] if item["kind"] == "github_tag")
    assert tag["release_date"] == "2026-11-07T12:00:00Z"
    assert tag["release_date_source"] == "github_commit"


def test_fork_listing_resumes_from_saved_page(tmp_path: Path):
    root = tmp_path
    (root / "data").mkdir()
    (root / "data/seeds.json").write_text(
        json.dumps({"seeds": [{"full_name": "BaaRai/ARTEX"}], "search_queries": [], "priority_files": ["go.mod"]}),
        encoding="utf-8",
    )
    (root / "data/collector_state.json").write_text(
        json.dumps(
            {
                "repos": {},
                "versions": {},
                "forks": {
                    "BaaRai/ARTEX": {
                        "complete": False,
                        "next_page": 2,
                        "listed": ["someone/ARTEX"],
                        "pages_fetched": 1,
                    }
                },
                "discovered": {},
            }
        ),
        encoding="utf-8",
    )
    mapping = {
        "/repos/BaaRai/ARTEX": {
            "full_name": "BaaRai/ARTEX",
            "default_branch": "main",
            "forks_count": 2,
            "stargazers_count": 1,
            "fork": False,
        },
        "/repos/BaaRai/ARTEX/forks": [{"full_name": "other/ARTEX", "fork": True, "default_branch": "main"}],
        "/repos/BaaRai/ARTEX/commits/main": {"sha": "deadbeef", "commit": {"committer": {"date": "2026-12-27T00:00:00Z"}}},
        "/repos/BaaRai/ARTEX/tags": [],
        "/repos/BaaRai/ARTEX/releases": [],
        "/repos/BaaRai/ARTEX/git/trees/deadbeef": {"truncated": False, "tree": []},
        "/repos/someone/ARTEX/releases": [],
        "/repos/someone/ARTEX/tags": [],
        "/repos/other/ARTEX/releases": [],
        "/repos/other/ARTEX/tags": [],
        "/repos/other/ARTEX/commits/main": {"sha": "abc", "commit": {"committer": {"date": "2026-12-01T00:00:00Z"}}},
        "file:BaaRai/ARTEX:go.mod": "module github.com/Autumn-27/artex\n",
    }
    collector = Collector(FakeClient(mapping), root, max_repos=1, max_forks_per_seed=0, max_version_repos=1)
    report = collector.run(incremental=True)
    assert report["coverage"]["forks_listed"] >= 1
    state = json.loads((root / "data/collector_state.json").read_text(encoding="utf-8"))
    listed = state["forks"]["BaaRai/ARTEX"]["listed"]
    assert "someone/ARTEX" in listed
    assert "other/ARTEX" in listed


def test_paginate_follows_full_pages():
    client = GitHubClient(token="test", max_requests=10)
    pages = {
        1: [{"name": f"v{i}"} for i in range(100)],
        2: [{"name": "v100"}],
    }

    def fake_get(path, params=None):
        client.stats.requests += 1
        return pages[params["page"]]

    client.get = fake_get  # type: ignore[method-assign]
    result = client.paginate("/repos/example/ARTEX/tags", per_page=100)
    assert isinstance(result, PageResult)
    assert result.complete is True
    assert result.pages_fetched == 2
    assert len(result.items) == 101
