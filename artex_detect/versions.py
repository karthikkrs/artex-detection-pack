"""ARTEX version catalog helpers. GitHub metadata and source declarations only."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Iterable


CHANGELOG_HEADING = re.compile(
    r"^##\s*\[?v?(?P<version>\d+\.\d+(?:\.\d+)?(?:[-.][A-Za-z0-9.]+)?)\]?(?:\s*[-–·]\s*(?P<date>\d{4}-\d{2}-\d{2}))?",
    re.M,
)
PLAIN_VERSION = re.compile(r"^\s*v?(?P<version>\d+\.\d+(?:\.\d+)?(?:[-.][A-Za-z0-9.]+)?)\s*$")
PACKAGE_VERSION = re.compile(r'"version"\s*:\s*"(?P<version>[^"]+)"')

VERSION_SOURCE_FILES = (
    "CHANGELOG.md",
    "CHANGELOG",
    "VERSION",
    "version.txt",
    "web/package.json",
    "package.json",
)


def github_repo_url(full_name: str) -> str:
    return f"https://github.com/{full_name}"


def github_release_url(full_name: str, tag: str) -> str:
    return f"https://github.com/{full_name}/releases/tag/{tag}"


def github_tag_url(full_name: str, tag: str) -> str:
    return f"https://github.com/{full_name}/releases/tag/{tag}"


def github_commit_url(full_name: str, sha: str) -> str:
    return f"https://github.com/{full_name}/commit/{sha}"


def github_file_url(full_name: str, path: str, ref: str | None = None) -> str:
    ref = ref or "HEAD"
    return f"https://github.com/{full_name}/blob/{ref}/{path}"


def github_releases_api(full_name: str) -> str:
    return f"https://api.github.com/repos/{full_name}/releases"


def github_tags_api(full_name: str) -> str:
    return f"https://api.github.com/repos/{full_name}/tags"


KIND_PRIORITY = {
    "github_release": 0,
    "github_tag": 1,
    "historical_tag": 2,
    "source_declared": 3,
    "fork_head": 4,
}

RELATED_NAME = re.compile(r"(?i)(?:^|[^a-z0-9])(?:artex|scopeweaver)(?:[^a-z0-9]|$)")
UNRELATED_NAME = re.compile(r"(?i)(artexplorer|artexis)")


def normalize_version(value: str) -> str:
    """Strip a leading v only when a digit follows, so vulnhub-… stays intact."""
    text = str(value or "")
    if len(text) >= 2 and text[0] in {"v", "V"} and text[1].isdigit():
        return text[1:]
    return text


def version_key(entry: dict[str, Any]) -> str:
    repo = str(entry.get("repository") or "")
    version = normalize_version(str(entry.get("version") or ""))
    if version:
        return f"{repo}|{version}"
    commit = str(entry.get("commit") or "")
    kind = str(entry.get("kind") or "")
    return f"{repo}|commit|{commit}|{kind}"


def is_related_repository(meta: dict[str, Any] | str, *, seed_names: set[str] | None = None) -> bool:
    if isinstance(meta, str):
        full_name = meta
        description = ""
        topics: list[str] = []
        fork = False
    else:
        full_name = str(meta.get("full_name") or "")
        description = str(meta.get("description") or "")
        topics = [str(item) for item in (meta.get("topics") or [])]
        fork = bool(meta.get("fork"))
    seed_names = seed_names or set()
    if full_name in seed_names:
        return True
    blob = " ".join([full_name, description, " ".join(topics)])
    if UNRELATED_NAME.search(full_name) and not RELATED_NAME.search(description):
        return False
    if RELATED_NAME.search(blob):
        return True
    return fork and RELATED_NAME.search(full_name.split("/")[-1] if "/" in full_name else full_name) is not None


def extract_declared_versions(text: str, file: str) -> list[dict[str, str | None]]:
    found: dict[str, dict[str, str | None]] = {}
    lower = file.lower()
    if lower.endswith("changelog.md") or lower.endswith("changelog"):
        for match in CHANGELOG_HEADING.finditer(text):
            version = match.group("version")
            if version.lower() == "unreleased":
                continue
            found[version] = {"version": version, "date": match.group("date"), "file": file}
        return list(found.values())
    if lower.endswith("package.json"):
        match = PACKAGE_VERSION.search(text)
        if match:
            version = match.group("version")
            found[version] = {"version": version, "date": None, "file": file}
        return list(found.values())
    match = PLAIN_VERSION.search(text.strip().splitlines()[0] if text.strip() else "")
    if match:
        version = match.group("version")
        found[version] = {"version": version, "date": None, "file": file}
    return list(found.values())


def fingerprint_links_for(
    fingerprints: Iterable[dict[str, Any]],
    *,
    repository: str,
    commit: str | None,
    version: str | None,
) -> list[dict[str, str]]:
    links = []
    seen = set()
    for fp in fingerprints:
        if fp.get("repo") != repository:
            continue
        tag = fp.get("tag")
        fp_commit = fp.get("commit")
        matched = False
        if commit and fp_commit == commit:
            matched = True
        elif version and tag and normalize_version(tag) == normalize_version(version):
            matched = True
        elif not commit and not version:
            matched = True
        scope = "version"
        if not matched and tag is None and fp_commit:
            # Default-branch fingerprints belong to the repository. They help
            # defenders map a live copy, but they are not unique to one tag.
            matched = True
            scope = "repository_default_branch"
        if not matched:
            continue
        ident = f"{fp.get('kind')}|{fp.get('value')}|{fp.get('file')}"
        if ident in seen:
            continue
        seen.add(ident)
        links.append(
            {
                "kind": str(fp.get("kind") or ""),
                "value": str(fp.get("value") or ""),
                "file": str(fp.get("file") or ""),
                "commit": str(fp.get("commit") or ""),
                "catalog": "data/fingerprints.json",
                "scope": scope,
            }
        )
    return links


def _normalize_version(value: str) -> str:
    return normalize_version(value)


def _merge_lists(left: Any, right: Any) -> list[Any]:
    out = []
    for item in list(left or []) + list(right or []):
        if item not in out:
            out.append(item)
    return out


def _prefer_kind(left: str | None, right: str | None) -> str:
    left = left or ""
    right = right or ""
    if KIND_PRIORITY.get(right, 99) < KIND_PRIORITY.get(left, 99):
        return right
    return left or right


def merge_two_entries(prior: dict[str, Any], item: dict[str, Any]) -> dict[str, Any]:
    combined = dict(prior)
    for key, value in item.items():
        if key in {"sources", "observed_as", "fingerprint_links", "source_files"}:
            continue
        if value in (None, "", [], {}):
            continue
        if combined.get(key) in (None, "", [], {}):
            combined[key] = value
        elif key == "kind":
            combined[key] = _prefer_kind(str(combined.get("kind") or ""), str(value))
        elif key == "release_date" and combined.get("kind") != "github_release" and item.get("kind") == "github_release":
            combined[key] = value
        elif key == "source_link" and item.get("kind") == "github_release":
            combined[key] = value
        elif key not in combined or combined.get(key) in (None, "", [], {}):
            combined[key] = value
    combined["kind"] = _prefer_kind(str(prior.get("kind") or ""), str(item.get("kind") or ""))
    combined["sources"] = _merge_lists(prior.get("sources"), item.get("sources"))
    observed = _merge_lists(prior.get("observed_as"), item.get("observed_as"))
    for kind in (prior.get("kind"), item.get("kind")):
        if kind and kind not in observed:
            observed.append(kind)
    combined["observed_as"] = observed
    combined["fingerprint_links"] = _merge_lists(prior.get("fingerprint_links"), item.get("fingerprint_links"))
    if prior.get("source_file") or item.get("source_file"):
        combined["source_files"] = _merge_lists(
            prior.get("source_files") or ([prior["source_file"]] if prior.get("source_file") else []),
            item.get("source_files") or ([item["source_file"]] if item.get("source_file") else []),
        )
    if item.get("github_tag_url") and not combined.get("github_tag_url"):
        combined["github_tag_url"] = item.get("github_tag_url")
    if item.get("commit_link") and not combined.get("commit_link"):
        combined["commit_link"] = item.get("commit_link")
    if not combined.get("commit") and item.get("commit"):
        combined["commit"] = item.get("commit")
    return combined


def merge_entries(existing: list[dict[str, Any]], incoming: list[dict[str, Any]]) -> list[dict[str, Any]]:
    merged: dict[str, dict[str, Any]] = {}
    for item in list(existing) + list(incoming):
        key = version_key(item)
        prior = merged.get(key)
        merged[key] = dict(item) if prior is None else merge_two_entries(prior, item)
    return sorted(
        merged.values(),
        key=lambda row: (
            str(row.get("repository") or ""),
            str(row.get("release_date") or ""),
            str(row.get("version") or ""),
        ),
    )


def dedupe_entries(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return merge_entries([], entries)


def catalog_counts(entries: list[dict[str, Any]]) -> dict[str, int]:
    pairs = {(str(item.get("repository") or ""), _normalize_version(str(item.get("version") or item.get("commit") or ""))) for item in entries}
    repos = {str(item.get("repository") or "") for item in entries if item.get("repository")}
    versions = {_normalize_version(str(item.get("version") or "")) for item in entries if item.get("version")}
    return {
        "entries": len(entries),
        "unique_repository_version_pairs": len(pairs),
        "unique_repositories": len(repos),
        "unique_version_strings": len(versions),
    }


COVERAGE_COUNT_KEYS = (
    "repos_discovered",
    "repos_releases_enumerated",
    "repos_tags_enumerated",
    "repos_source_checked",
    "forks_listed",
    "forks_public_with_metadata",
    "forks_not_found",
    "forks_with_tags_or_releases",
    "forks_without_tags_or_releases",
    "discovered_unenumerated_checked",
    "search_items_retrieved",
    "catalog_entries",
    "catalog_repositories",
)


def merge_coverage(previous: dict[str, Any] | None, current: dict[str, Any] | None) -> dict[str, Any]:
    """Keep the broader recorded coverage. A short run must not shrink earlier counts."""
    previous = dict(previous or {})
    current = dict(current or {})
    merged = dict(previous)
    for key, value in current.items():
        if key == "missing":
            continue
        if key in COVERAGE_COUNT_KEYS and isinstance(value, (int, float)):
            prior = merged.get(key)
            merged[key] = max(int(prior or 0), int(value))
            continue
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            combined = dict(merged.get(key) or {})
            combined.update(value)
            merged[key] = combined
            continue
        if value not in (None, "", [], {}):
            merged[key] = value
    missing = dict(previous.get("missing") or {})
    for key, value in (current.get("missing") or {}).items():
        if key not in missing:
            missing[key] = value
            continue
        missing[key] = _prefer_missing_gap(missing[key], value)
    merged["missing"] = missing
    if "stopped_for_rate_limit" in current:
        merged["stopped_for_rate_limit"] = bool(current.get("stopped_for_rate_limit"))
    return merged


def _prefer_missing_gap(previous: Any, current: Any) -> Any:
    if not isinstance(previous, dict) or not isinstance(current, dict):
        return current if current not in (None, "", [], {}) else previous
    prev_count = previous.get("count")
    curr_count = current.get("count")
    if isinstance(prev_count, int) and isinstance(curr_count, int) and prev_count >= curr_count:
        return previous
    if isinstance(prev_count, int) and not isinstance(curr_count, int):
        return previous
    return current


def refresh_catalog_coverage(catalog: dict[str, Any]) -> dict[str, Any]:
    """Recompute catalog counts and keep the catalog marked incomplete while gaps remain."""
    versions = list(catalog.get("versions") or [])
    counts = catalog_counts(versions)
    coverage = dict(catalog.get("coverage") or {})
    coverage["catalog_entries"] = counts["entries"]
    coverage["catalog_repositories"] = counts["unique_repositories"]
    catalog["counts"] = counts
    catalog["coverage"] = coverage
    catalog["complete"] = bool(catalog.get("complete")) and completeness_from_coverage(coverage)
    if coverage.get("missing"):
        catalog["complete"] = False
    return catalog


def merge_catalog_documents(existing: dict[str, Any], incoming: dict[str, Any]) -> dict[str, Any]:
    """Merge two version catalogs without dropping either side's rows."""
    merged_versions = dedupe_entries(list(existing.get("versions") or []) + list(incoming.get("versions") or []))
    coverage = merge_coverage(existing.get("coverage") or {}, incoming.get("coverage") or {})
    cited = _merge_lists(existing.get("community_cited_repositories"), incoming.get("community_cited_repositories"))
    merged = {
        "generated_at": incoming.get("generated_at") or existing.get("generated_at"),
        "complete": bool(existing.get("complete")) and bool(incoming.get("complete")),
        "source": existing.get("source") or incoming.get("source"),
        "coverage": coverage,
        "community_cited_repositories": cited,
        "versions": merged_versions,
        "merge_note": "Catalogs were merged by repository and version. Rows from either input were kept.",
    }
    return refresh_catalog_coverage(merged)


def load_historical_versions(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    doc = json.loads(path.read_text(encoding="utf-8"))
    return list(doc.get("versions") or [])


COMMIT_DATE_SOURCES = {
    "github_commit",
    "github_commit_touching_source_file",
}


def fill_release_dates(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Copy a date only onto the same repository and version, or from that commit's own date."""
    release_dates = {}
    declared_dates = {}
    commit_dates = {}
    for entry in entries:
        repo = str(entry.get("repository") or "")
        version = normalize_version(str(entry.get("version") or ""))
        date = entry.get("release_date")
        commit = entry.get("commit")
        if date and entry.get("kind") == "github_release" and version:
            release_dates[(repo, version)] = date
        if date and entry.get("kind") in {"source_declared", "historical_tag"} and version:
            declared_dates[(repo, version)] = date
        if date and commit and entry.get("release_date_source") in COMMIT_DATE_SOURCES:
            commit_dates[(repo, str(commit))] = date

    filled = []
    for entry in entries:
        item = dict(entry)
        if not item.get("release_date"):
            repo = str(item.get("repository") or "")
            version = normalize_version(str(item.get("version") or ""))
            commit = item.get("commit")
            date = None
            source = None
            if version and (repo, version) in release_dates:
                date = release_dates[(repo, version)]
                source = "matched_github_release"
            elif version and (repo, version) in declared_dates:
                date = declared_dates[(repo, version)]
                source = "matched_changelog_or_historical_record"
            elif commit and (repo, str(commit)) in commit_dates:
                date = commit_dates[(repo, str(commit))]
                source = "github_commit"
            if date:
                item["release_date"] = date
                item["release_date_source"] = item.get("release_date_source") or source
        if item.get("release_date"):
            if item.get("release_date_source") != "github_commit_touching_source_file":
                item.pop("release_date_note", None)
        else:
            kind = item.get("kind")
            if kind == "source_declared":
                item["release_date_note"] = (
                    "No GitHub release, changelog, or source-file commit date was collected for this declared version."
                )
            elif kind == "github_tag":
                item["release_date_note"] = (
                    "GitHub tag listings do not include a date, and no matching release, changelog, or commit date was collected."
                )
            else:
                item["release_date_note"] = "date not collected"
        filled.append(item)
    return filled


def fingerprint_identity(item: dict[str, Any]) -> tuple[Any, ...]:
    return (
        item.get("kind"),
        str(item.get("value") or "").lower(),
        item.get("repo"),
        item.get("file"),
        item.get("tag"),
        item.get("commit"),
    )


def merge_fingerprint_lists(previous: list[dict[str, Any]], current: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Keep historical fingerprints and add newly extracted ones."""
    merged: dict[tuple[Any, ...], dict[str, Any]] = {}
    for item in list(previous or []) + list(current or []):
        if not isinstance(item, dict):
            continue
        merged[fingerprint_identity(item)] = item
    return [merged[key] for key in sorted(merged, key=lambda row: tuple(str(part or "") for part in row))]


def attach_fingerprints(entries: list[dict[str, Any]], fingerprints: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out = []
    for entry in entries:
        item = dict(entry)
        fresh = fingerprint_links_for(
            fingerprints,
            repository=str(entry.get("repository") or ""),
            commit=entry.get("commit"),
            version=entry.get("version"),
        )
        item["fingerprint_links"] = _merge_lists(entry.get("fingerprint_links"), fresh)
        out.append(item)
    return out


def search_versions(
    catalog: dict[str, Any],
    query: str = "",
    page: int = 1,
    page_size: int = 50,
) -> dict[str, Any]:
    rows = list(catalog.get("versions") or [])
    needle = str(query or "").strip().lower()
    if needle:
        rows = [
            row
            for row in rows
            if needle in str(row.get("repository") or "").lower()
            or needle in str(row.get("version") or "").lower()
            or needle in str(row.get("kind") or "").lower()
            or needle in str(row.get("commit") or "").lower()
        ]
    page_size = min(max(int(page_size or 50), 1), 100)
    page = max(int(page or 1), 1)
    total = len(rows)
    pages = max((total + page_size - 1) // page_size, 1)
    if page > pages:
        page = pages
    start = (page - 1) * page_size
    results = []
    for row in rows[start : start + page_size]:
        results.append(
            {
                "repository": row.get("repository"),
                "version": row.get("version") or row.get("commit"),
                "kind": row.get("kind"),
                "release_date": row.get("release_date"),
                "availability": row.get("availability"),
                "source_link": row.get("source_link"),
                "fingerprint_link_count": len(row.get("fingerprint_links") or []),
            }
        )
    counts = catalog.get("counts") or catalog_counts(catalog.get("versions") or [])
    return {
        "query": query,
        "page": page,
        "page_size": page_size,
        "total": total,
        "pages": pages,
        "complete": bool(catalog.get("complete")),
        "counts": counts,
        "results": results,
    }


def completeness_from_coverage(coverage: dict[str, Any]) -> bool:
    missing = coverage.get("missing") or {}
    if coverage.get("stopped_for_rate_limit"):
        return False
    if missing.get("original_repository_inaccessible"):
        return False
    for key in (
        "fork_listings_incomplete",
        "search_queries_incomplete",
        "repos_releases_incomplete",
        "repos_tags_incomplete",
        "repos_source_versions_unchecked",
        "repos_not_version_enumerated",
        "github_search_cap_hit",
    ):
        if missing.get(key):
            return False
    return True


def _summarize_missing(value: Any) -> Any:
    if not isinstance(value, dict):
        return value
    summarized = dict(value)
    repos = summarized.get("repositories")
    if isinstance(repos, list) and len(repos) > 25:
        summarized["repositories_shown"] = repos[:25]
        summarized["repositories_omitted_from_markdown"] = len(repos) - 25
        summarized["full_list"] = "data/versions.json"
        summarized.pop("repositories", None)
    starred = summarized.get("starred_forks_not_enumerated")
    if isinstance(starred, list) and len(starred) > 25:
        summarized["starred_forks_not_enumerated_shown"] = starred[:25]
        summarized["starred_forks_omitted_from_markdown"] = len(starred) - 25
        summarized.pop("starred_forks_not_enumerated", None)
    return summarized


def render_versions_markdown(catalog: dict[str, Any]) -> str:
    coverage = catalog.get("coverage") or {}
    missing = coverage.get("missing") or {}
    complete = bool(catalog.get("complete"))
    lines = [
        "# ARTEX version catalog",
        "",
        f"Generated: {catalog.get('generated_at')}",
        f"Complete GitHub census: {'yes' if complete else 'no'}",
        "",
        "This list is collected from GitHub releases, GitHub tags, and version strings declared in repository source files. Each live entry links to its GitHub source. Deleted original versions are included only when a public record still exists, and they are marked unavailable on GitHub.",
        "",
        "A partial run is not a complete list. Read the coverage gaps below before treating any count as final.",
        "",
        "## Coverage",
        "",
        f"- Repositories discovered: {coverage.get('repos_discovered', 0)}",
        f"- Repositories with releases enumerated: {coverage.get('repos_releases_enumerated') if coverage.get('repos_releases_enumerated') is not None else 'not fully recorded'}",
        f"- Repositories with tags enumerated: {coverage.get('repos_tags_enumerated') if coverage.get('repos_tags_enumerated') is not None else 'not fully recorded'}",
        f"- Repositories with source files checked: {coverage.get('repos_source_checked') if coverage.get('repos_source_checked') is not None else 'not fully recorded'}",
        f"- Forks listed: {coverage.get('forks_listed', 0)}",
        f"- Version entries: {len(catalog.get('versions') or [])}",
        f"- Unique repository and version pairs: {(catalog.get('counts') or catalog_counts(catalog.get('versions') or [])).get('unique_repository_version_pairs', 0)}",
        f"- Unique repositories in the catalog: {(catalog.get('counts') or catalog_counts(catalog.get('versions') or [])).get('unique_repositories', 0)}",
        f"- Unique version strings: {(catalog.get('counts') or catalog_counts(catalog.get('versions') or [])).get('unique_version_strings', 0)}",
        f"- Stopped for GitHub rate limit: {coverage.get('stopped_for_rate_limit', False)}",
        "",
    ]
    extra_coverage = [
        ("forks_public_with_metadata", "Public forks with metadata"),
        ("forks_not_found", "Forks that now return not found"),
        ("forks_with_tags_or_releases", "Public forks with tags or releases enumerated"),
        ("forks_without_tags_or_releases", "Public forks with no tags or releases"),
        ("discovered_unenumerated_checked", "Previously unenumerated discovered repositories checked"),
        ("collection", "Collection"),
    ]
    extras = [f"- {label}: {coverage.get(key)}" for key, label in extra_coverage if coverage.get(key) not in (None, "")]
    if extras:
        lines[-1:-1] = extras
    if coverage.get("coverage_note"):
        lines.insert(-1, f"- Coverage note: {coverage.get('coverage_note')}")
    cited = catalog.get("community_cited_repositories") or []
    if cited:
        lines.extend(
            [
                "## Community collection citations",
                "",
                "These repositories were named by dale-sapalonah/artex-threat-intel. Version citations are attached only where that collection's source text supports the match. Details are in `data/versions.json` and `data/community_intel.json`.",
                "",
            ]
        )
        for repo in cited:
            lines.append(f"- {repo}")
        lines.append("")
    lines.extend(
        [
            "## Missing coverage",
            "",
        ]
    )
    if complete:
        lines.append("No missing GitHub pages were recorded for this run.")
    else:
        lines.append("The following GitHub coverage is missing. This catalog is incomplete.")
        lines.append("")
        if not missing:
            lines.append("- Coverage details were not recorded.")
        for key, value in missing.items():
            lines.append(f"### {key}")
            lines.append("")
            lines.append("```json")
            lines.append(json.dumps(_summarize_missing(value), indent=2, sort_keys=True))
            lines.append("```")
            lines.append("")
            if isinstance(value, dict) and isinstance(value.get("repositories"), list) and len(value["repositories"]) > 25:
                lines.append("The full repository list is in `data/versions.json`.")
                lines.append("")
    lines.extend(
        [
            "## Versions",
            "",
            "| Repository | Version or commit | Kind | Observed as | Date | Availability | GitHub source | Fingerprints |",
            "| --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
    )
    for entry in catalog.get("versions") or []:
        version = entry.get("version") or entry.get("commit") or ""
        fps = entry.get("fingerprint_links") or []
        fp_text = ", ".join(f"{fp.get('kind')}={fp.get('value')}" for fp in fps[:4]) or "none recorded"
        source = entry.get("source_link") or ""
        lines.append(
            "| {repo} | {version} | {kind} | {observed} | {date} | {avail} | {source} | {fps} |".format(
                repo=entry.get("repository") or "",
                version=version,
                kind=entry.get("kind") or "",
                observed=", ".join(entry.get("observed_as") or [entry.get("kind") or ""]),
                date=entry.get("release_date") or entry.get("release_date_note") or "date not collected",
                avail=entry.get("availability") or "",
                source=source,
                fps=fp_text.replace("|", "/"),
            )
        )
    lines.append("")
    return "\n".join(lines)
