from artex_detect.versions import (
    dedupe_entries,
    extract_declared_versions,
    fill_release_dates,
    is_related_repository,
    merge_catalog_documents,
    render_versions_markdown,
)


def test_extracts_changelog_and_package_versions():
    changelog = extract_declared_versions("## [Unreleased]\n## [0.3.15] - 2026-10-07\n", "CHANGELOG.md")
    assert changelog[0]["version"] == "0.3.15"
    assert changelog[0]["date"] == "2026-10-07"
    package = extract_declared_versions('{"name":"web","version":"0.7.2"}', "web/package.json")
    assert package[0]["version"] == "0.7.2"
    dotted = extract_declared_versions("## [0.3.15-ko.1] · 2026-10-12 · first release\n", "CHANGELOG.md")
    assert dotted[0]["date"] == "2026-10-12"


def test_fill_release_dates_from_matching_release():
    filled = fill_release_dates(
        [
            {"repository": "BaaRai/ARTEX", "version": "v0.7.2", "kind": "github_release", "release_date": "2026-12-14T16:45:04Z"},
            {"repository": "BaaRai/ARTEX", "version": "v0.7.2", "kind": "github_tag", "release_date": None, "commit": "abc"},
        ]
    )
    tag = next(item for item in filled if item["kind"] == "github_tag")
    assert tag["release_date"] == "2026-12-14T16:45:04Z"


def test_fill_release_dates_notes_undated_source_versions():
    filled = fill_release_dates(
        [
            {
                "repository": "BaaRai/ARTEX",
                "version": "2.2.0",
                "kind": "source_declared",
                "release_date": None,
            }
        ]
    )
    assert filled[0]["release_date"] is None
    assert "declared version" in filled[0]["release_date_note"]


def test_markdown_marks_incomplete_catalog():
    text = render_versions_markdown(
        {
            "generated_at": "2026-12-27T00:00:00Z",
            "complete": False,
            "coverage": {
                "repos_discovered": 1,
                "missing": {"fork_listings_incomplete": {"BaaRai/ARTEX": {"forks_count_reported": 19547, "forks_listed": 100}}},
            },
            "versions": [
                {
                    "repository": "Autumn-27/ARTEX",
                    "version": "v0.3.15",
                    "kind": "historical_tag",
                    "availability": "deleted_unavailable_on_github",
                    "source_link": "https://archive.softwareheritage.org/api/1/snapshot/f678847b038f94dc4e3dfccb11bad9db7d3d5775/",
                    "fingerprint_links": [],
                }
            ],
        }
    )
    assert "Complete GitHub census: no" in text
    assert "This catalog is incomplete" in text
    assert "deleted_unavailable_on_github" in text


def test_markdown_summarizes_long_missing_repo_lists():
    repos = [f"example/repo-{i}" for i in range(40)]
    text = render_versions_markdown(
        {
            "generated_at": "2026-12-27T00:00:00Z",
            "complete": False,
            "coverage": {
                "repos_discovered": 40,
                "missing": {
                    "repos_not_version_enumerated": {
                        "count": 40,
                        "repositories": repos,
                    }
                },
            },
            "versions": [],
        }
    )
    assert "example/repo-0" in text
    assert "example/repo-39" not in text
    assert "data/versions.json" in text


def test_dedupe_collapses_release_and_tag_rows():
    rows = dedupe_entries(
        [
            {"repository": "BaaRai/ARTEX", "version": "v0.7.2", "kind": "github_release", "release_date": "2026-12-14T16:45:04Z", "sources": ["github_releases"]},
            {"repository": "BaaRai/ARTEX", "version": "v0.7.2", "kind": "github_tag", "commit": "abc", "sources": ["github_tags"]},
        ]
    )
    assert len(rows) == 1
    assert rows[0]["kind"] == "github_release"
    assert rows[0]["commit"] == "abc"
    assert "github_tag" in rows[0]["observed_as"]


def test_merge_catalogs_keeps_rows_from_both_sides():
    merged = merge_catalog_documents(
        {"complete": False, "versions": [{"repository": "BaaRai/ARTEX", "version": "v0.7.2", "kind": "github_tag"}]},
        {"complete": False, "versions": [{"repository": "RuoJi6/ARTEX", "version": "v0.3.15", "kind": "github_release"}]},
    )
    repos = {item["repository"] for item in merged["versions"]}
    assert repos == {"BaaRai/ARTEX", "RuoJi6/ARTEX"}


def test_unrelated_repository_names_are_filtered():
    assert is_related_repository({"full_name": "BaaRai/ARTEX"})
    assert is_related_repository({"full_name": "cskwork/scopeweaver"})
    assert not is_related_repository({"full_name": "ArtExplorer/ArtExplorer"})
    assert not is_related_repository({"full_name": "Artexis10/Artexis10", "description": "profile README"})
