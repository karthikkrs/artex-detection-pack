"""Discover public ARTEX repositories and extract defensive fingerprints and versions."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from artex_detect.community_intel import refresh_community_intel
from artex_detect.fingerprint import Fingerprint, catalog_hash, extract_from_text, observable_delta
from artex_detect.github_client import GitHubAuthError, GitHubClient, RateLimitExceeded
from artex_detect.versions import (
    VERSION_SOURCE_FILES,
    attach_fingerprints,
    catalog_counts,
    completeness_from_coverage,
    dedupe_entries,
    extract_declared_versions,
    github_commit_url,
    github_file_url,
    github_release_url,
    github_releases_api,
    github_repo_url,
    github_tag_url,
    github_tags_api,
    fill_release_dates,
    is_related_repository,
    load_historical_versions,
    merge_coverage,
    merge_entries,
    merge_fingerprint_lists,
    refresh_catalog_coverage,
    render_versions_markdown,
)


ORIGINAL_REPO = "Autumn-27/ARTEX"
SEED_PRIORITY = {
    "BaaRai/ARTEX",
    "RuoJi6/ARTEX",
    "Hinln/ARTEX",
    "cskwork/scopeweaver",
    "jiwoochris/artex-global",
    "wpsec/ARTEX-Pro",
    "sharenjun/ARTEX-main",
    "RC-CHN/ARTEX",
    "MoLeft/ARTEX",
    "jaykwok/ARTEX",
}


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _public_repo_meta(meta: dict[str, Any]) -> dict[str, Any]:
    keep = (
        "full_name",
        "fork",
        "default_branch",
        "forks_count",
        "stargazers_count",
        "description",
        "pushed_at",
        "html_url",
    )
    return {key: meta.get(key) for key in keep if key in meta}


def sanitize_collector_state(state: dict[str, Any]) -> dict[str, Any]:
    repos = {}
    for name, row in (state.get("repos") or {}).items():
        repos[name] = {
            "sha": row.get("sha"),
            "tag": row.get("tag"),
            "date": row.get("date"),
            "files_scanned": row.get("files_scanned") or [],
            "fingerprint_count": row.get("fingerprint_count"),
            "fork": row.get("fork"),
            "stars": row.get("stars"),
            "version_fingerprints": {
                "complete": ((row.get("version_fingerprints") or {}).get("complete")),
                "tags_fingerprinted": ((row.get("version_fingerprints") or {}).get("tags_fingerprinted") or []),
            },
        }
    versions = {}
    for name, row in (state.get("versions") or {}).items():
        versions[name] = {
            "complete": row.get("complete"),
            "releases_complete": row.get("releases_complete"),
            "tags_complete": row.get("tags_complete"),
            "source_checked": row.get("source_checked"),
            "release_count": row.get("release_count"),
            "tag_count": row.get("tag_count"),
        }
    return {
        "updated_at": state.get("updated_at"),
        "note": "Safe collector resume state. It contains commit SHAs, pagination cursors, and completeness flags. It does not contain tokens or file contents.",
        "repos": repos,
        "versions": versions,
        "forks": state.get("forks") or {},
        "discovered": state.get("discovered") or {},
    }


def load_json(path: Path, default: Any) -> Any:
    if not path.exists():
        return default
    return json.loads(path.read_text(encoding="utf-8"))


def dump_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


@dataclass
class Coverage:
    search_queries_attempted: int = 0
    search_total_count_reported: dict[str, int] = field(default_factory=dict)
    search_items_retrieved: int = 0
    search_pages_fetched: dict[str, int] = field(default_factory=dict)
    seeds_attempted: int = 0
    seeds_found: int = 0
    seeds_missing: list[str] = field(default_factory=list)
    forks_listed: int = 0
    forks_count_reported: dict[str, int] = field(default_factory=dict)
    fork_pages_fetched: dict[str, int] = field(default_factory=dict)
    repos_discovered: int = 0
    repos_fingerprinted: int = 0
    repos_skipped_unchanged: int = 0
    repos_failed: list[str] = field(default_factory=list)
    files_scanned: int = 0
    repos_releases_enumerated: int = 0
    repos_tags_enumerated: int = 0
    repos_source_checked: int = 0
    stopped_for_rate_limit: bool = False
    notes: list[str] = field(default_factory=list)
    missing: dict[str, Any] = field(default_factory=dict)


class Collector:
    def __init__(
        self,
        client: GitHubClient,
        root: Path,
        max_repos: int = 12,
        max_forks_per_seed: int = 0,
        search_per_page: int = 100,
        max_version_repos: int = 0,
    ):
        self.client = client
        self.root = root
        self.max_repos = max_repos
        self.max_forks_per_seed = max_forks_per_seed
        self.search_per_page = search_per_page
        self.max_version_repos = max_version_repos
        self.seeds_path = root / "data" / "seeds.json"
        self.state_path = root / "data" / "state.json"
        self.packaged_state_path = root / "data" / "collector_state.json"
        self.catalog_path = root / "data" / "fingerprints.json"
        self.report_path = root / "data" / "collector_report.json"
        self.versions_path = root / "data" / "versions.json"
        self.versions_md_path = root / "VERSIONS.md"
        self.historical_path = root / "data" / "historical_versions.json"

    def run(self, incremental: bool = True, refresh_community: bool = True) -> dict:
        seeds_doc = load_json(self.seeds_path, {"seeds": [], "search_queries": [], "priority_files": []})
        previous_state = self._load_state() if incremental else {"repos": {}, "versions": {}, "forks": {}, "discovered": {}}
        previous_catalog = load_json(self.catalog_path, {"fingerprints": []})
        previous_versions = load_json(self.versions_path, {"versions": []})
        coverage = Coverage()
        discovered: dict[str, dict] = dict(previous_state.get("discovered") or {}) if incremental else {}
        previous_report = load_json(self.report_path, {})
        fingerprints: list[Fingerprint] = []
        state_repos: dict[str, Any] = dict(previous_state.get("repos") or {})
        version_state: dict[str, Any] = dict(previous_state.get("versions") or {})
        fork_state: dict[str, Any] = dict(previous_state.get("forks") or {})
        version_entries: list[dict[str, Any]] = []
        seed_names = {seed["full_name"] for seed in seeds_doc.get("seeds") or []}

        try:
            self._fetch_seeds(seeds_doc, discovered, coverage)
            # List forks through the forks API before broad version enumeration so
            # a short quota still records copy inventory and resume cursors.
            self._discover_forks_and_search(seeds_doc, discovered, coverage, fork_state, seed_names)
            coverage.repos_discovered = len(discovered)
            version_entries = self._enumerate_versions(
                discovered, version_state, coverage, incremental
            )
            selected = self._select_repos(discovered)
            for full_name, meta in selected:
                prior = state_repos.get(full_name) or {}
                try:
                    repo_fps, repo_state, skipped = self._fingerprint_repo(
                        full_name, meta, seeds_doc.get("priority_files") or [], prior, incremental, coverage
                    )
                except RateLimitExceeded:
                    coverage.stopped_for_rate_limit = True
                    coverage.notes.append("Stopped fingerprinting because the GitHub rate limit was reached.")
                    break
                except GitHubAuthError:
                    raise
                except Exception as exc:  # noqa: BLE001 - collector must continue and report
                    coverage.repos_failed.append(f"{full_name}: {exc}")
                    continue
                if skipped:
                    coverage.repos_skipped_unchanged += 1
                    fingerprints.extend(self._fingerprints_from_state(prior))
                else:
                    coverage.repos_fingerprinted += 1
                    fingerprints.extend(repo_fps)
                    state_repos[full_name] = repo_state
                try:
                    version_fps, version_state_row = self._fingerprint_tagged_versions(
                        full_name, meta, seeds_doc.get("priority_files") or [], state_repos.get(full_name) or repo_state, incremental, coverage
                    )
                    fingerprints.extend(version_fps)
                    if version_state_row:
                        current = dict(state_repos.get(full_name) or {})
                        current["version_fingerprints"] = version_state_row
                        state_repos[full_name] = current
                except RateLimitExceeded:
                    coverage.stopped_for_rate_limit = True
                    coverage.notes.append("Stopped version fingerprinting because the GitHub rate limit was reached.")
                    coverage.missing["version_fingerprints_incomplete"] = {
                        "reason": "rate_limit",
                        "note": "Default-branch fingerprints may be present. Tagged versions were not fully fingerprinted.",
                    }
                    break
        except RateLimitExceeded:
            coverage.stopped_for_rate_limit = True
            coverage.notes.append("Stopped discovery because the GitHub rate limit was reached.")
            coverage.repos_discovered = max(len(discovered), int((previous_versions.get("coverage") or {}).get("repos_discovered") or 0))
            fingerprints = fingerprints or []
            previous_missing = ((previous_versions.get("coverage") or {}).get("missing") or (previous_report.get("coverage") or {}).get("missing") or {})
            for key, value in previous_missing.items():
                coverage.missing.setdefault(key, value)

        historical = load_historical_versions(self.historical_path)
        if ORIGINAL_REPO in coverage.seeds_missing or ORIGINAL_REPO not in discovered:
            coverage.missing["original_repository_inaccessible"] = {
                "repository": ORIGINAL_REPO,
                "github_api": f"https://api.github.com/repos/{ORIGINAL_REPO}",
                "github_html": github_repo_url(ORIGINAL_REPO),
                "releases_api": github_releases_api(ORIGINAL_REPO),
                "tags_api": github_tags_api(ORIGINAL_REPO),
                "status": "GitHub returned not found; live releases and tags could not be enumerated.",
            }
            if historical:
                coverage.missing["original_versions_from_public_records"] = {
                    "count": len(historical),
                    "note": "Deleted original versions are listed from public records and marked unavailable on GitHub.",
                    "records": "data/historical_versions.json",
                }

        extracted = [fp.to_dict() for fp in fingerprints]
        catalog = merge_fingerprint_lists(list(previous_catalog.get("fingerprints") or []), extracted)
        if not extracted:
            coverage.notes.append("Kept the previous fingerprint catalog because this run did not extract new fingerprints.")
        elif len(catalog) > len(extracted):
            coverage.notes.append("Merged newly extracted fingerprints with the previous fingerprint catalog.")
        version_entries = self._fill_missing_commit_dates(version_entries, coverage)
        version_entries = fill_release_dates(version_entries)
        merged_versions = merge_entries(list(previous_versions.get("versions") or []), version_entries)
        merged_versions = merge_entries(merged_versions, historical)
        merged_versions = dedupe_entries(merged_versions)
        merged_versions = attach_fingerprints(merged_versions, catalog)
        if len(merged_versions) < len(previous_versions.get("versions") or []):
            raise RuntimeError("Refusing to write a version catalog smaller than the previous catalog.")
        if len(catalog) < len(previous_catalog.get("fingerprints") or []):
            raise RuntimeError("Refusing to write a fingerprint catalog smaller than the previous catalog.")
        counts = catalog_counts(merged_versions)
        coverage.complete_versions = completeness_from_coverage(
            {
                "stopped_for_rate_limit": coverage.stopped_for_rate_limit,
                "missing": coverage.missing,
            }
        )
        delta = observable_delta(previous_catalog.get("fingerprints") or [], catalog)
        coverage.notes.extend(
            [
                "This run does not claim to cover every public ARTEX copy or fork unless coverage.complete_versions is true.",
                "GitHub search cannot return more than 1000 hits per query.",
                "Fork, release, and tag listings are paginated until a short page or a recorded stop.",
                "Only selected text files are scanned; binaries are not downloaded or executed.",
                "Deleted original versions are marked unavailable on GitHub and sourced to public records.",
            ]
        )
        report = {
            "generated_at": utc_now(),
            "incremental": incremental,
            "github": {
                "authenticated": self.client.stats.authenticated,
                "requests": self.client.stats.requests,
                "bytes_read": self.client.stats.bytes_read,
                "rate_limit": self.client.stats.rate_limit,
                "rate_remaining": self.client.stats.rate_remaining,
                "rate_reset": self.client.stats.rate_reset,
                "errors": self.client.stats.errors,
            },
            "coverage": coverage.__dict__,
            "discovered_repos": sorted(discovered),
            "fingerprint_count": len(catalog),
            "version_count": len(merged_versions),
            "version_counts": counts,
            "versions_complete": coverage.complete_versions,
            "catalog_hash": catalog_hash(fingerprints) if fingerprints else None,
            "observable_changes": delta,
        }
        run_coverage = {
            "repos_discovered": coverage.repos_discovered,
            "repos_releases_enumerated": coverage.repos_releases_enumerated,
            "repos_tags_enumerated": coverage.repos_tags_enumerated,
            "repos_source_checked": coverage.repos_source_checked,
            "forks_listed": coverage.forks_listed,
            "forks_count_reported": coverage.forks_count_reported,
            "search_total_count_reported": coverage.search_total_count_reported,
            "search_items_retrieved": coverage.search_items_retrieved,
            "stopped_for_rate_limit": coverage.stopped_for_rate_limit,
            "seeds_missing": coverage.seeds_missing,
            "missing": coverage.missing,
        }
        versions_doc = refresh_catalog_coverage(
            {
                "generated_at": report["generated_at"],
                "complete": False,
                "source": previous_versions.get("source")
                or "GitHub REST releases, tags, and source files, plus public records for deleted original versions",
                "coverage": merge_coverage(previous_versions.get("coverage") or {}, run_coverage),
                "community_cited_repositories": previous_versions.get("community_cited_repositories") or [],
                "merge_note": previous_versions.get("merge_note"),
                "counts": counts,
                "versions": merged_versions,
            }
        )
        versions_doc["complete"] = False if (versions_doc.get("coverage") or {}).get("missing") else coverage.complete_versions
        if not coverage.complete_versions:
            versions_doc["complete"] = False
        dump_json(self.catalog_path, {"generated_at": report["generated_at"], "fingerprints": catalog})
        state_doc = {
            "updated_at": report["generated_at"],
            "repos": state_repos,
            "versions": version_state,
            "forks": fork_state,
            "discovered": {name: _public_repo_meta(meta) for name, meta in discovered.items()},
        }
        dump_json(self.state_path, state_doc)
        dump_json(self.packaged_state_path, sanitize_collector_state(state_doc))
        dump_json(self.report_path, report)
        dump_json(self.versions_path, versions_doc)
        self.versions_md_path.write_text(render_versions_markdown(versions_doc), encoding="utf-8")
        if refresh_community:
            try:
                community = refresh_community_intel(self.client, self.root, incremental=incremental)
                report["community_intel"] = {
                    "repository": community.get("repository"),
                    "commit": community.get("commit"),
                    "complete": community.get("complete"),
                    "indicator_count": community.get("indicator_count") or len(community.get("indicators") or []),
                    "refresh": community.get("refresh"),
                    "missing": community.get("missing") or [],
                    "files_failed": community.get("files_failed") or [],
                }
            except GitHubAuthError:
                raise
            except Exception as exc:  # noqa: BLE001 - collector must report and keep going
                report["community_intel"] = {"complete": False, "error": str(exc)}
        annotated = json.loads(self.versions_path.read_text(encoding="utf-8"))
        self.versions_md_path.write_text(render_versions_markdown(annotated), encoding="utf-8")
        dump_json(self.report_path, report)
        return report

    def _fetch_seeds(self, seeds_doc: dict, discovered: dict[str, dict], coverage: Coverage) -> None:
        for seed in seeds_doc.get("seeds") or []:
            full_name = seed["full_name"]
            coverage.seeds_attempted += 1
            owner, repo = full_name.split("/", 1)
            data = self.client.get(f"/repos/{owner}/{repo}")
            if not data:
                coverage.seeds_missing.append(full_name)
                continue
            coverage.seeds_found += 1
            discovered[data["full_name"]] = data
            coverage.forks_count_reported[data["full_name"]] = int(data.get("forks_count") or 0)

    def _load_state(self) -> dict[str, Any]:
        if self.state_path.exists():
            return load_json(self.state_path, {"repos": {}, "versions": {}, "forks": {}, "discovered": {}})
        if self.packaged_state_path.exists():
            return load_json(self.packaged_state_path, {"repos": {}, "versions": {}, "forks": {}, "discovered": {}})
        return {"repos": {}, "versions": {}, "forks": {}, "discovered": {}}

    def _discover_forks_and_search(
        self,
        seeds_doc: dict,
        discovered: dict[str, dict],
        coverage: Coverage,
        fork_state: dict[str, Any],
        seed_names: set[str],
    ) -> None:
        fork_incomplete: dict[str, Any] = {}
        search_incomplete: dict[str, Any] = {}
        search_cap: dict[str, Any] = {}
        unrelated: list[str] = []

        for seed in seeds_doc.get("seeds") or []:
            full_name = seed["full_name"]
            data = discovered.get(full_name)
            if not data:
                continue
            owner, repo = full_name.split("/", 1)
            forks_count = int(data.get("forks_count") or 0)
            coverage.forks_count_reported[data["full_name"]] = forks_count
            prior = fork_state.get(data["full_name"]) or {}
            listed_names = list(prior.get("listed") or [])
            for name in listed_names:
                if name not in discovered:
                    discovered[name] = {"full_name": name, "fork": True}
            if forks_count <= 0 and not listed_names:
                coverage.fork_pages_fetched[data["full_name"]] = 0
                fork_state[data["full_name"]] = {
                    "complete": True,
                    "next_page": None,
                    "listed": listed_names,
                    "ids": dict(prior.get("ids") or {}),
                    "forks_count": forks_count,
                    "pages_fetched": 0,
                }
                continue
            # A completed listing is rechecked from the newest page so later forks,
            # renamed forks, and a changed fork count are not skipped forever.
            max_items = self.max_forks_per_seed if self.max_forks_per_seed > 0 else None
            start_page = 1 if prior.get("complete") else int(prior.get("next_page") or 1)
            try:
                page = self.client.paginate(
                    f"/repos/{owner}/{repo}/forks",
                    {"sort": "newest"},
                    per_page=100,
                    max_items=max_items,
                    start_page=start_page,
                )
            except RateLimitExceeded:
                coverage.stopped_for_rate_limit = True
                fork_incomplete[data["full_name"]] = {
                    "forks_count_reported": forks_count,
                    "forks_listed": len(listed_names),
                    "pages_fetched": int(prior.get("pages_fetched") or 0),
                    "next_page": start_page,
                    "reason": "rate_limit",
                    "forks_api": f"https://api.github.com/repos/{owner}/{repo}/forks",
                }
                coverage.notes.append("Stopped fork listing because the GitHub rate limit was reached.")
                break
            coverage.fork_pages_fetched[data["full_name"]] = int(prior.get("pages_fetched") or 0) + page.pages_fetched
            if not page.accessible:
                fork_incomplete[data["full_name"]] = {
                    "forks_count_reported": forks_count,
                    "forks_listed": len(listed_names),
                    "pages_fetched": page.pages_fetched,
                    "reason": page.stop_reason or "inaccessible",
                    "next_page": start_page,
                }
                continue
            ids = dict(prior.get("ids") or {})
            fresh_names: list[str] = []
            for fork in page.items:
                discovered[fork["full_name"]] = fork
                fresh_names.append(fork["full_name"])
                if fork.get("id") is not None:
                    ids[fork["full_name"]] = fork.get("id")
                if fork["full_name"] not in listed_names:
                    listed_names.append(fork["full_name"])
                coverage.forks_listed += 1
            if page.complete and start_page == 1 and max_items is None:
                # A finished listing is authoritative, so a renamed fork's old name drops out.
                listed_names = list(dict.fromkeys(fresh_names))
            listed = len(listed_names)
            complete = bool(page.complete) and (max_items is not None or listed >= forks_count or forks_count <= 0)
            fork_state[data["full_name"]] = {
                "complete": complete,
                "next_page": None if complete else (page.next_page or start_page),
                "listed": listed_names,
                "ids": ids,
                "forks_count": forks_count,
                "pages_fetched": coverage.fork_pages_fetched[data["full_name"]],
            }
            if not complete:
                fork_incomplete[data["full_name"]] = {
                    "forks_count_reported": forks_count,
                    "forks_listed": listed,
                    "pages_fetched": coverage.fork_pages_fetched[data["full_name"]],
                    "next_page": fork_state[data["full_name"]]["next_page"],
                    "reason": page.stop_reason or "listed_fewer_than_reported",
                    "forks_api": f"https://api.github.com/repos/{owner}/{repo}/forks",
                }

        self._discover_nested_forks(discovered, coverage, fork_state, fork_incomplete, seed_names)

        for query in seeds_doc.get("search_queries") or []:
            coverage.search_queries_attempted += 1
            try:
                page = self.client.paginate(
                    "/search/repositories",
                    {"q": query},
                    per_page=self.search_per_page,
                    search=True,
                )
            except RateLimitExceeded:
                coverage.stopped_for_rate_limit = True
                search_incomplete[query] = {"reason": "rate_limit", "pages_fetched": 0}
                coverage.notes.append("Stopped repository search because the GitHub rate limit was reached.")
                break
            coverage.search_pages_fetched[query] = page.pages_fetched
            coverage.search_total_count_reported[query] = int(page.total_count or 0)
            if not page.accessible:
                search_incomplete[query] = {
                    "pages_fetched": page.pages_fetched,
                    "reason": page.stop_reason or "inaccessible",
                }
                continue
            for item in page.items:
                coverage.search_items_retrieved += 1
                if not is_related_repository(item, seed_names=seed_names):
                    unrelated.append(item["full_name"])
                    continue
                discovered[item["full_name"]] = item
            if page.stop_reason == "github_search_cap" or (
                page.total_count is not None and page.total_count > len(page.items)
            ):
                record = {
                    "total_count": page.total_count,
                    "retrieved": len(page.items),
                    "pages_fetched": page.pages_fetched,
                    "reason": page.stop_reason or "retrieved_fewer_than_total_count",
                    "search_api": "https://api.github.com/search/repositories",
                }
                if page.stop_reason == "github_search_cap" or (page.total_count or 0) > 1000:
                    search_cap[query] = record
                else:
                    search_incomplete[query] = record

        if fork_incomplete:
            coverage.missing["fork_listings_incomplete"] = fork_incomplete
        elif any(not (fork_state.get(name) or {}).get("complete") for name in fork_state):
            coverage.missing["fork_listings_incomplete"] = {
                name: {
                    "forks_listed": len((fork_state.get(name) or {}).get("listed") or []),
                    "next_page": (fork_state.get(name) or {}).get("next_page"),
                    "pages_fetched": (fork_state.get(name) or {}).get("pages_fetched"),
                    "reason": "resume_required",
                    "forks_api": f"https://api.github.com/repos/{name}/forks",
                }
                for name in fork_state
                if not (fork_state.get(name) or {}).get("complete")
            }
        if search_incomplete:
            coverage.missing["search_queries_incomplete"] = search_incomplete
        if search_cap:
            coverage.missing["github_search_cap_hit"] = search_cap
        if unrelated:
            coverage.missing["unrelated_repositories_filtered"] = {
                "count": len(unrelated),
                "repositories": sorted(set(unrelated)),
                "note": "Search hits whose names and descriptions were not ARTEX or ScopeWeaver related were excluded.",
            }

    def _enumerate_versions(
        self,
        discovered: dict[str, dict],
        version_state: dict[str, Any],
        coverage: Coverage,
        incremental: bool,
    ) -> list[dict[str, Any]]:
        entries: list[dict[str, Any]] = []
        self._version_state_holder = version_state
        ordered = self._version_repo_order(discovered)
        if self.max_version_repos > 0:
            skipped = [name for name, _ in ordered[self.max_version_repos :]]
            ordered = ordered[: self.max_version_repos]
            if skipped:
                coverage.missing["repos_not_version_enumerated"] = {
                    "reason": "max_version_repos",
                    "count": len(skipped),
                    "repositories": skipped,
                }
        releases_incomplete: dict[str, Any] = {}
        tags_incomplete: dict[str, Any] = {}
        source_unchecked: dict[str, Any] = {}
        not_enumerated: list[str] = []

        for index, (full_name, meta) in enumerate(ordered):
            prior = version_state.get(full_name) or {}
            default_branch = meta.get("default_branch") or "main"
            try:
                if incremental and prior.get("complete") and prior.get("entries"):
                    if not self._releases_or_tags_changed(full_name, prior) and not self._default_branch_changed(full_name, meta, prior):
                        entries.extend(prior["entries"])
                        coverage.repos_releases_enumerated += 1
                        coverage.repos_tags_enumerated += 1
                        if prior.get("source_checked"):
                            coverage.repos_source_checked += 1
                        continue
                repo_entries, repo_record = self._versions_for_repo(full_name, meta, default_branch, coverage)
            except RateLimitExceeded:
                coverage.stopped_for_rate_limit = True
                partial = version_state.get(full_name) or {}
                if partial.get("entries"):
                    entries.extend(partial["entries"])
                    if partial.get("releases_complete"):
                        coverage.repos_releases_enumerated += 1
                    elif partial.get("releases_gap"):
                        releases_incomplete[full_name] = partial.get("releases_gap")
                    if partial.get("tags_complete"):
                        coverage.repos_tags_enumerated += 1
                    elif partial.get("tags_gap"):
                        tags_incomplete[full_name] = partial.get("tags_gap")
                    if partial.get("source_checked"):
                        coverage.repos_source_checked += 1
                    else:
                        source_unchecked[full_name] = partial.get("source_gap") or {"reason": "rate_limit"}
                    not_enumerated = [name for name, _ in ordered[index + 1 :]]
                else:
                    not_enumerated = [name for name, _ in ordered[index:]]
                coverage.notes.append("Stopped version enumeration because the GitHub rate limit was reached.")
                break
            except GitHubAuthError:
                raise
            except Exception as exc:  # noqa: BLE001
                coverage.repos_failed.append(f"{full_name} versions: {exc}")
                not_enumerated.append(full_name)
                continue
            entries.extend(repo_entries)
            version_state[full_name] = repo_record
            if repo_record.get("releases_complete"):
                coverage.repos_releases_enumerated += 1
            else:
                releases_incomplete[full_name] = repo_record.get("releases_gap")
            if repo_record.get("tags_complete"):
                coverage.repos_tags_enumerated += 1
            else:
                tags_incomplete[full_name] = repo_record.get("tags_gap")
            if repo_record.get("source_checked"):
                coverage.repos_source_checked += 1
            else:
                source_unchecked[full_name] = repo_record.get("source_gap")

        if releases_incomplete:
            coverage.missing["repos_releases_incomplete"] = releases_incomplete
        if tags_incomplete:
            coverage.missing["repos_tags_incomplete"] = tags_incomplete
        if source_unchecked:
            coverage.missing["repos_source_versions_unchecked"] = source_unchecked
        if not_enumerated:
            existing = coverage.missing.get("repos_not_version_enumerated") or {}
            repos = list(existing.get("repositories") or []) + not_enumerated
            coverage.missing["repos_not_version_enumerated"] = {
                "reason": "rate_limit" if coverage.stopped_for_rate_limit else existing.get("reason") or "incomplete",
                "count": len(repos),
                "repositories": repos,
            }
        return entries

    def _versions_for_repo(
        self,
        full_name: str,
        meta: dict,
        default_branch: str,
        coverage: Coverage,
    ) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        owner, repo = full_name.split("/", 1)
        entries: list[dict[str, Any]] = []
        releases = self.client.paginate(f"/repos/{owner}/{repo}/releases", per_page=100)
        tags = self.client.paginate(f"/repos/{owner}/{repo}/tags", per_page=100)
        record: dict[str, Any] = {
            "releases_complete": bool(releases.accessible and releases.complete),
            "tags_complete": bool(tags.accessible and tags.complete),
            "source_checked": False,
            "releases_gap": None,
            "tags_gap": None,
            "source_gap": None,
            "complete": False,
            "entries": [],
        }
        if not releases.accessible:
            record["releases_gap"] = {
                "pages_fetched": releases.pages_fetched,
                "reason": releases.stop_reason or "not_found",
                "api": github_releases_api(full_name),
            }
        elif not releases.complete:
            record["releases_gap"] = {
                "pages_fetched": releases.pages_fetched,
                "retrieved": len(releases.items),
                "next_page": releases.next_page,
                "reason": releases.stop_reason,
                "api": github_releases_api(full_name),
            }
        if not tags.accessible:
            record["tags_gap"] = {
                "pages_fetched": tags.pages_fetched,
                "reason": tags.stop_reason or "not_found",
                "api": github_tags_api(full_name),
            }
        elif not tags.complete:
            record["tags_gap"] = {
                "pages_fetched": tags.pages_fetched,
                "retrieved": len(tags.items),
                "next_page": tags.next_page,
                "reason": tags.stop_reason,
                "api": github_tags_api(full_name),
            }

        release_tags = set()
        if releases.accessible:
            for item in releases.items:
                tag = item.get("tag_name") or item.get("name")
                if not tag:
                    continue
                release_tags.add(tag)
                sha = None
                entries.append(
                    {
                        "repository": full_name,
                        "version": tag,
                        "commit": sha,
                        "release_date": item.get("published_at") or item.get("created_at"),
                        "kind": "github_release",
                        "availability": "available_on_github",
                        "prerelease": bool(item.get("prerelease")),
                        "draft": bool(item.get("draft")),
                        "source_link": item.get("html_url") or github_release_url(full_name, tag),
                        "github_api": github_releases_api(full_name),
                        "sources": ["github_releases"],
                        "observed_as": ["github_release"],
                        "fork": bool(meta.get("fork")),
                    }
                )

        tag_commits: dict[str, str] = {}
        if tags.accessible:
            for item in tags.items:
                tag = item.get("name")
                sha = ((item.get("commit") or {}).get("sha")) or None
                if not tag:
                    continue
                if sha:
                    tag_commits[tag] = sha
                entries.append(
                    {
                        "repository": full_name,
                        "version": tag,
                        "commit": sha,
                        "release_date": None,
                        "kind": "github_tag",
                        "availability": "available_on_github",
                        "source_link": github_commit_url(full_name, sha) if sha else github_tag_url(full_name, tag),
                        "github_tag_url": github_tag_url(full_name, tag),
                        "github_api": github_tags_api(full_name),
                        "sources": ["github_tags"],
                        "observed_as": ["github_tag"],
                        "fork": bool(meta.get("fork")),
                    }
                )

        for entry in entries:
            if entry["kind"] == "github_release" and entry["version"] in tag_commits:
                entry["commit"] = tag_commits[entry["version"]]
                if entry["commit"]:
                    entry["commit_link"] = github_commit_url(full_name, entry["commit"])

        source_files_read = []
        declared_found = []
        try:
            for path in VERSION_SOURCE_FILES:
                text = self.client.get_text_file(owner, repo, path, ref=default_branch)
                if text is None:
                    continue
                coverage.files_scanned += 1
                source_files_read.append(path)
                for declared in extract_declared_versions(text, path):
                    declared_found.append(declared)
                    version = declared["version"]
                    version_text = str(version)
                    if len(version_text) >= 2 and version_text[0] in {"v", "V"} and version_text[1].isdigit():
                        tag_guess = version_text
                    elif version_text[:1].isdigit():
                        tag_guess = f"v{version_text}"
                    else:
                        tag_guess = version_text
                    entries.append(
                        {
                            "repository": full_name,
                            "version": version,
                            "commit": tag_commits.get(tag_guess) or tag_commits.get(str(version)),
                            "release_date": declared.get("date"),
                            "kind": "source_declared",
                            "availability": "declared_in_source",
                            "source_link": github_file_url(full_name, path, default_branch),
                            "sources": ["source_file"],
                            "observed_as": ["source_declared"],
                            "source_file": path,
                            "fork": bool(meta.get("fork")),
                        }
                    )
            record["source_checked"] = True
        except RateLimitExceeded:
            record["source_checked"] = False
            record["source_gap"] = {
                "reason": "rate_limit",
                "files_read": source_files_read,
                "files_remaining": [p for p in VERSION_SOURCE_FILES if p not in source_files_read],
            }
            record["entries"] = entries
            record["complete"] = False
            version_state_holder = getattr(self, "_version_state_holder", None)
            if isinstance(version_state_holder, dict):
                version_state_holder[full_name] = record
            raise

        if not source_files_read:
            record["source_checked"] = True
            record["source_gap"] = None
        lists_read = bool(releases.accessible and tags.accessible and releases.complete and tags.complete)
        if not lists_read:
            coverage.missing.setdefault(
                "repository_lookup_failed",
                {
                    "reason": "Releases or tags could not be read. No placeholder version was added.",
                    "repositories": [],
                },
            )
            failed = coverage.missing["repository_lookup_failed"].setdefault("repositories", [])
            if full_name not in failed:
                failed.append(full_name)
        elif bool(meta.get("fork")) and not entries:
            coverage.missing.setdefault(
                "forks_without_version_entries",
                {
                    "reason": "The fork was read and had no releases, tags, or declared source version. No placeholder version was added.",
                    "repositories": [],
                },
            )
            bare = coverage.missing["forks_without_version_entries"].setdefault("repositories", [])
            if full_name not in bare:
                bare.append(full_name)
        record["entries"] = entries
        record["complete"] = bool(record["releases_complete"] and record["tags_complete"] and record["source_checked"])
        record["declared_versions"] = declared_found
        record["release_count"] = len(releases.items) if releases.accessible else 0
        record["tag_count"] = len(tags.items) if tags.accessible else 0
        record["release_names"] = sorted(
            str(item.get("tag_name") or item.get("name") or "")
            for item in (releases.items if releases.accessible else [])
            if item.get("tag_name") or item.get("name")
        )
        record["tag_signatures"] = sorted(
            f"{item.get('name')}@{(item.get('commit') or {}).get('sha') or ''}"
            for item in (tags.items if tags.accessible else [])
            if item.get("name")
        )
        try:
            head = self.client.get(f"/repos/{owner}/{repo}/commits/{default_branch}") or {}
            record["default_branch_sha"] = head.get("sha")
        except RateLimitExceeded:
            record["complete"] = False
            raise
        return entries, record

    def _releases_or_tags_changed(self, full_name: str, prior: dict[str, Any]) -> bool:
        owner, repo = full_name.split("/", 1)
        if "release_names" not in prior or "tag_signatures" not in prior:
            return True
        releases = self.client.paginate(f"/repos/{owner}/{repo}/releases", per_page=100)
        tags = self.client.paginate(f"/repos/{owner}/{repo}/tags", per_page=100)
        if not releases.accessible or not tags.accessible or not releases.complete or not tags.complete:
            return True
        release_names = sorted(
            str(item.get("tag_name") or item.get("name") or "")
            for item in releases.items
            if item.get("tag_name") or item.get("name")
        )
        tag_signatures = sorted(
            f"{item.get('name')}@{(item.get('commit') or {}).get('sha') or ''}"
            for item in tags.items
            if item.get("name")
        )
        return release_names != list(prior.get("release_names") or []) or tag_signatures != list(prior.get("tag_signatures") or [])

    def _default_branch_changed(self, full_name: str, meta: dict, prior: dict[str, Any]) -> bool:
        if not prior.get("default_branch_sha"):
            return True
        owner, repo = full_name.split("/", 1)
        default_branch = meta.get("default_branch") or "main"
        head = self.client.get(f"/repos/{owner}/{repo}/commits/{default_branch}") or {}
        return (head.get("sha") or "") != prior.get("default_branch_sha")

    def _discover_nested_forks(
        self,
        discovered: dict[str, dict],
        coverage: Coverage,
        fork_state: dict[str, Any],
        fork_incomplete: dict[str, Any],
        seed_names: set[str],
    ) -> None:
        """List forks of discovered forks. Direct seed forks are listed by the caller."""
        queue = [
            name
            for name, meta in discovered.items()
            if name not in seed_names and int(meta.get("forks_count") or 0) > 0
        ]
        visited: set[str] = set()
        while queue:
            full_name = queue.pop(0)
            if full_name in visited or "/" not in full_name:
                continue
            visited.add(full_name)
            meta = discovered.get(full_name) or {}
            forks_count = int(meta.get("forks_count") or 0)
            if forks_count <= 0:
                continue
            owner, repo = full_name.split("/", 1)
            prior = fork_state.get(full_name) or {}
            listed_names = list(prior.get("listed") or [])
            try:
                page = self.client.paginate(
                    f"/repos/{owner}/{repo}/forks",
                    {"sort": "newest"},
                    per_page=100,
                )
            except RateLimitExceeded:
                coverage.stopped_for_rate_limit = True
                fork_incomplete[full_name] = {
                    "forks_count_reported": forks_count,
                    "forks_listed": len(listed_names),
                    "reason": "rate_limit",
                    "forks_api": f"https://api.github.com/repos/{owner}/{repo}/forks",
                }
                coverage.notes.append("Stopped nested fork listing because the GitHub rate limit was reached.")
                return
            if not page.accessible:
                fork_incomplete[full_name] = {
                    "forks_count_reported": forks_count,
                    "forks_listed": len(listed_names),
                    "reason": page.stop_reason or "inaccessible",
                }
                continue
            fresh_names = []
            for fork in page.items:
                name = fork.get("full_name")
                if not name:
                    continue
                discovered[name] = fork
                fresh_names.append(name)
                if int(fork.get("forks_count") or 0) > 0:
                    queue.append(name)
            if page.complete:
                listed_names = list(dict.fromkeys(fresh_names))
            else:
                for name in fresh_names:
                    if name not in listed_names:
                        listed_names.append(name)
            complete = bool(page.complete)
            fork_state[full_name] = {
                "complete": complete,
                "next_page": None if complete else page.next_page,
                "listed": listed_names,
                "forks_count": forks_count,
                "pages_fetched": page.pages_fetched,
                "nested": True,
            }
            coverage.forks_listed += len(fresh_names)
            if not complete:
                fork_incomplete[full_name] = {
                    "forks_count_reported": forks_count,
                    "forks_listed": len(listed_names),
                    "reason": page.stop_reason or "incomplete",
                    "forks_api": f"https://api.github.com/repos/{owner}/{repo}/forks",
                }

    def _fill_missing_commit_dates(self, entries: list[dict[str, Any]], coverage: Coverage) -> list[dict[str, Any]]:
        """GitHub tag listings omit dates. Fill them from the tagged commit when quota allows."""
        cache: dict[tuple[str, str], str | None] = {}
        undated: list[dict[str, str]] = []
        filled: list[dict[str, Any]] = []
        for entry in entries:
            item = dict(entry)
            if item.get("release_date") or not item.get("commit") or not item.get("repository"):
                filled.append(item)
                continue
            if item.get("kind") not in {"github_tag", "source_declared", "github_release"}:
                filled.append(item)
                continue
            repo = str(item["repository"])
            sha = str(item["commit"])
            key = (repo, sha)
            if key not in cache:
                owner, name = repo.split("/", 1)
                try:
                    data = self.client.get(f"/repos/{owner}/{name}/commits", {"sha": sha, "per_page": 1})
                except RateLimitExceeded:
                    coverage.stopped_for_rate_limit = True
                    coverage.notes.append("Stopped filling tag dates because the GitHub rate limit was reached.")
                    cache[key] = None
                    undated.append({"repository": repo, "version": str(item.get("version") or ""), "commit": sha})
                    filled.append(item)
                    continue
                date = None
                if isinstance(data, list) and data:
                    date = ((data[0].get("commit") or {}).get("committer") or {}).get("date")
                elif isinstance(data, dict):
                    date = ((data.get("commit") or {}).get("committer") or {}).get("date")
                cache[key] = date
            if cache[key]:
                item["release_date"] = cache[key]
                item["release_date_source"] = "github_commit"
            else:
                undated.append({"repository": repo, "version": str(item.get("version") or ""), "commit": sha})
            filled.append(item)
        if undated:
            coverage.missing["version_dates_incomplete"] = {
                "count": len(undated),
                "note": "These version rows still have no GitHub release, changelog, or commit date.",
                "entries": undated[:50],
                "omitted": max(0, len(undated) - 50),
            }
        return filled

    def _version_repo_order(self, discovered: dict[str, dict]) -> list[tuple[str, dict]]:
        def score(item: tuple[str, dict]) -> tuple:
            name, meta = item
            seed_bonus = 2 if name in SEED_PRIORITY else 0
            return (seed_bonus, int(meta.get("stargazers_count") or 0), name)

        return sorted(discovered.items(), key=score, reverse=True)

    def _select_repos(self, discovered: dict[str, dict]) -> list[tuple[str, dict]]:
        def score(item: tuple[str, dict]) -> tuple:
            name, meta = item
            seed_bonus = 1 if name in SEED_PRIORITY else 0
            return (seed_bonus, int(meta.get("stargazers_count") or 0), name)

        ranked = sorted(discovered.items(), key=score, reverse=True)
        if self.max_repos <= 0:
            return ranked
        return ranked[: self.max_repos]

    def _fingerprint_repo(
        self,
        full_name: str,
        meta: dict,
        priority_files: list[str],
        prior: dict,
        incremental: bool,
        coverage: Coverage,
    ) -> tuple[list[Fingerprint], dict, bool]:
        owner, repo = full_name.split("/", 1)
        default_branch = meta.get("default_branch") or "main"
        commit_data = self.client.get(f"/repos/{owner}/{repo}/commits/{default_branch}")
        if not commit_data:
            raise RuntimeError("default branch commit not found")
        sha = commit_data.get("sha") or ""
        date = ((commit_data.get("commit") or {}).get("committer") or {}).get("date")
        if incremental and prior.get("sha") == sha and prior.get("fingerprints"):
            return [], prior, True

        tags_page = self.client.paginate(f"/repos/{owner}/{repo}/tags", per_page=100)
        tags = tags_page.items if tags_page.accessible else []
        tag = None
        for item in tags:
            if (item.get("commit") or {}).get("sha") == sha:
                tag = item.get("name")
                break
        if tag is None and tags:
            tag = tags[0].get("name")

        files = list(priority_files)
        tree = self.client.get(f"/repos/{owner}/{repo}/git/trees/{sha}", {"recursive": "1"})
        if tree and not tree.get("truncated"):
            for entry in tree.get("tree") or []:
                path = entry.get("path") or ""
                if entry.get("type") != "blob":
                    continue
                lower = path.lower()
                if any(token in lower for token in ("user_agent", "user-agent", "update_check", "enrich.go")):
                    if path not in files:
                        files.append(path)
                if len(files) >= 16:
                    break

        fingerprints: list[Fingerprint] = []
        scanned = []
        for path in files:
            text = self.client.get_text_file(owner, repo, path, ref=sha)
            if text is None:
                continue
            coverage.files_scanned += 1
            scanned.append(path)
            fingerprints.extend(
                extract_from_text(text, repo=full_name, commit=sha, tag=tag, file=path, date=date)
            )

        state = {
            "sha": sha,
            "tag": tag,
            "date": date,
            "files_scanned": scanned,
            "fingerprint_count": len(fingerprints),
            "fingerprints": [fp.to_dict() for fp in fingerprints],
            "fork": bool(meta.get("fork")),
            "stars": meta.get("stargazers_count"),
            "description": meta.get("description"),
        }
        return fingerprints, state, False

    def _fingerprints_from_state(self, prior: dict) -> list[Fingerprint]:
        out = []
        for item in prior.get("fingerprints") or []:
            out.append(Fingerprint(**item))
        version_row = prior.get("version_fingerprints") or {}
        for item in version_row.get("fingerprints") or []:
            out.append(Fingerprint(**item))
        return out

    def _fingerprint_tagged_versions(
        self,
        full_name: str,
        meta: dict,
        priority_files: list[str],
        prior: dict,
        incremental: bool,
        coverage: Coverage,
    ) -> tuple[list[Fingerprint], dict[str, Any]]:
        owner, repo = full_name.split("/", 1)
        prior_versions = (prior or {}).get("version_fingerprints") or {}
        tags_page = self.client.paginate(f"/repos/{owner}/{repo}/tags", per_page=100)
        tags = tags_page.items if tags_page.accessible else []
        if not tags:
            coverage.missing.setdefault("version_fingerprints_incomplete", {"repositories": []})
            return [], {"complete": True, "tags_fingerprinted": [], "fingerprints": []}
        done = set(prior_versions.get("tags_fingerprinted") or []) if incremental else set()
        fingerprints: list[Fingerprint] = []
        if incremental:
            for item in prior_versions.get("fingerprints") or []:
                fingerprints.append(Fingerprint(**item))
        scanned_tags = list(done)
        files = list(priority_files)[:8]
        for item in tags:
            tag = item.get("name")
            sha = ((item.get("commit") or {}).get("sha")) or ""
            if not tag or not sha or tag in done:
                continue
            date = None
            for path in files:
                text = self.client.get_text_file(owner, repo, path, ref=sha)
                if text is None:
                    continue
                coverage.files_scanned += 1
                fingerprints.extend(
                    extract_from_text(text, repo=full_name, commit=sha, tag=tag, file=path, date=date)
                )
            scanned_tags.append(tag)
            done.add(tag)
        complete = tags_page.complete and len(scanned_tags) >= len(tags)
        if not complete:
            coverage.missing.setdefault(
                "version_fingerprints_incomplete",
                {"reason": "not_all_tags_fingerprinted", "repositories": []},
            )
            repos = coverage.missing["version_fingerprints_incomplete"].setdefault("repositories", [])
            if full_name not in repos:
                repos.append(full_name)
        return fingerprints, {
            "complete": complete,
            "tags_fingerprinted": scanned_tags,
            "fingerprints": [fp.to_dict() for fp in fingerprints],
        }
