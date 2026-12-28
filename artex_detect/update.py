"""One update: community intel, public GitHub scan, merge, and last-good restore."""

from __future__ import annotations

import json
import shutil
import tempfile
from pathlib import Path
from typing import Any, Callable

from artex_detect.collector import Collector
from artex_detect.community_intel import COMMUNITY_REPO, COMMUNITY_URL, refresh_community_intel
from artex_detect.github_client import GitHubAuthError, GitHubClient, RateLimitExceeded
from artex_detect.offensive_agency import refresh_offensive_agency
from artex_detect.schedule import freshness, record_success
from artex_detect.token_store import scrub
from artex_detect.versions import render_versions_markdown


SNAPSHOT_FILES = (
    "data/community_intel.json",
    "data/versions.json",
    "data/fingerprints.json",
    "data/collector_report.json",
    "data/collector_state.json",
    "data/state.json",
    "data/offensive_agency.json",
    "data/offensive_agency_hosts.json",
    "data/offensive_agency_domains.json",
    "data/offensive_agency_sigma.json",
    "VERSIONS.md",
)
SNAPSHOT_DIRS = ("detections/community", "detections/offensive-agency")


def run_unified_update(
    root: Path,
    client: GitHubClient,
    *,
    incremental: bool = True,
    max_repos: int = 12,
    max_forks_per_seed: int = 0,
    max_version_repos: int = 0,
    progress: Callable[[dict[str, Any]], None] | None = None,
    offensive_fetcher: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    events: list[dict[str, Any]] = []

    def emit(stage: str, message: str, **extra: Any) -> None:
        event = {
            "stage": stage,
            "message": message,
            "authenticated": bool(client.stats.authenticated),
            "requests": client.stats.requests,
            "rate_limit": client.stats.rate_limit,
            "rate_remaining": client.stats.rate_remaining,
            "rate_reset": client.stats.rate_reset,
        }
        event.update(extra)
        events.append(event)
        if progress:
            progress(event)

    before = _catalog_snapshot(root)
    snapshot = _snapshot(root)
    try:
        emit("validate", "Checking the GitHub token and rate limit.")
        rate = client.validate()
        emit(
            "validate",
            "GitHub accepted the request." if client.token else "No token was supplied. Using the unauthenticated GitHub quota.",
            rate_limit=rate.get("rate_limit"),
            rate_remaining=rate.get("rate_remaining"),
            rate_reset=rate.get("rate_reset"),
        )

        emit("community", f"Fetching fingerprints and IOCs from {COMMUNITY_REPO}.")
        community = refresh_community_intel(client, root, incremental=incremental)
        if (community.get("refresh") or {}).get("status") == "failed_kept_previous":
            raise RuntimeError("Community collection refresh failed. The previous import was kept.")
        emit(
            "community",
            "Community collection import finished.",
            indicator_count=community.get("indicator_count") or len(community.get("indicators") or []),
            commit=community.get("commit"),
        )

        emit("catalog", "Scanning public GitHub repositories and forks for ARTEX versions and fingerprints.")
        collector = Collector(
            client,
            root,
            max_repos=max_repos,
            max_forks_per_seed=max_forks_per_seed,
            max_version_repos=max_version_repos,
        )
        report = collector.run(incremental=incremental, refresh_community=False)
        _reannotate_versions(root)
        after = _catalog_snapshot(root)
        if len(after["versions"]) < len(before["versions"]) or len(after["fingerprints"]) < len(before["fingerprints"]):
            raise RuntimeError("Update would drop catalog rows or fingerprints. The previous data was kept.")
        emit("merge", "Merged and deduplicated community indicators with the pack catalog.")

        emit("offensive_agency", "Downloading offensive.agency feeds and Sigma rules for local matching.")
        offensive = refresh_offensive_agency(root, fetcher=offensive_fetcher, incremental=incremental)
        if (offensive.get("refresh") or {}).get("status") == "failed_kept_previous":
            emit(
                "offensive_agency",
                "offensive.agency refresh failed. The previous offensive.agency data was kept.",
                error=(offensive.get("refresh") or {}).get("error"),
            )
        else:
            emit(
                "offensive_agency",
                "offensive.agency feeds and Sigma rules were imported for local matching.",
                hosts_total=offensive.get("hosts_total"),
                domains_total=offensive.get("domains_total"),
                sigma_count=offensive.get("sigma_count"),
            )
    except GitHubAuthError as exc:
        _restore(root, snapshot)
        emit("error", str(exc))
        raise
    except RateLimitExceeded as exc:
        _restore(root, snapshot)
        emit(
            "error",
            "GitHub rate limit stopped the update. The last good data was kept.",
            rate_remaining=exc.remaining,
            rate_reset=exc.reset_epoch,
        )
        raise
    except Exception:
        _restore(root, snapshot)
        raise
    finally:
        shutil.rmtree(snapshot, ignore_errors=True)

    summary = {
        "ok": True,
        "authenticated": bool(client.stats.authenticated),
        "community": {
            "repository": community.get("repository") or COMMUNITY_REPO,
            "source_url": community.get("source_url") or COMMUNITY_URL,
            "license": community.get("license"),
            "commit": community.get("commit"),
            "indicator_count": community.get("indicator_count") or len(community.get("indicators") or []),
            "duplicate_indicator_count": community.get("duplicate_indicator_count"),
            "refresh": community.get("refresh"),
            "attribution": community.get("attribution"),
        },
        "catalog": {
            "fingerprint_count": report.get("fingerprint_count"),
            "version_count": report.get("version_count"),
            "versions_complete": report.get("versions_complete"),
            "coverage": report.get("coverage"),
        },
        "offensive_agency": {
            "source": offensive.get("source") or "offensive.agency",
            "source_url": offensive.get("source_url") or "https://www.offensive.agency",
            "license": offensive.get("license") or "CC BY 4.0",
            "attribution": offensive.get("attribution") or "offensive.agency, data by ONYPHE",
            "ref_day": offensive.get("ref_day"),
            "hosts_total": offensive.get("hosts_total"),
            "domains_total": offensive.get("domains_total"),
            "sigma_count": offensive.get("sigma_count"),
            "sigma_counts": offensive.get("sigma_counts"),
            "refresh": offensive.get("refresh"),
            "lookup_used": False,
        },
        "github": {
            "authenticated": client.stats.authenticated,
            "requests": client.stats.requests,
            "rate_limit": client.stats.rate_limit,
            "rate_remaining": client.stats.rate_remaining,
            "rate_reset": client.stats.rate_reset,
        },
        "changes": _changes(before, root, report),
        "progress": events,
        "privacy": "The token was used only for GitHub HTTPS reads and is not included in this report.",
    }
    summary["freshness"] = record_success(summary)
    if not summary["freshness"].get("last_success_at"):
        summary["freshness"] = freshness()
    return scrub(summary, [client.token] if client.token else None)


def _catalog_snapshot(root: Path) -> dict[str, Any]:
    versions = _read_json(root / "data" / "versions.json", {"versions": []})
    fingerprints = _read_json(root / "data" / "fingerprints.json", {"fingerprints": []})
    state = _read_json(root / "data" / "collector_state.json", {"discovered": {}, "forks": {}})
    forks = set()
    for row in (state.get("forks") or {}).values():
        forks.update(row.get("listed") or [])
    return {
        "versions": {
            (item.get("repository"), item.get("version"))
            for item in versions.get("versions") or []
        },
        "forks": forks,
        "fingerprints": {
            (item.get("kind"), item.get("value"), item.get("repo"), item.get("commit"))
            for item in fingerprints.get("fingerprints") or []
        },
    }


def _changes(before: dict[str, Any], root: Path, report: dict[str, Any]) -> dict[str, Any]:
    after = _catalog_snapshot(root)
    added_versions = sorted(
        f"{repo} {version}"
        for repo, version in after["versions"] - before["versions"]
        if repo and version
    )
    added_forks = sorted(after["forks"] - before["forks"])
    delta = report.get("observable_changes") or {}
    return {
        "added_versions": added_versions,
        "added_forks": added_forks,
        "changed_fingerprints": {
            "added": delta.get("added_observable") or [],
            "removed": delta.get("removed_observable") or [],
            "changed": delta.get("changed_observable") or [],
        },
    }


def _read_json(path: Path, default: Any) -> Any:
    if not path.exists():
        return default
    return json.loads(path.read_text(encoding="utf-8"))


def _reannotate_versions(root: Path) -> None:
    versions_path = root / "data" / "versions.json"
    community_path = root / "data" / "community_intel.json"
    if not versions_path.exists() or not community_path.exists():
        return
    versions_doc = json.loads(versions_path.read_text(encoding="utf-8"))
    community = json.loads(community_path.read_text(encoding="utf-8"))
    from artex_detect.community_intel import _annotate_versions

    _annotate_versions(root, versions_doc, community.get("version_links") or [], community.get("repositories") or [])
    annotated = json.loads(versions_path.read_text(encoding="utf-8"))
    (root / "VERSIONS.md").write_text(render_versions_markdown(annotated), encoding="utf-8")


def _snapshot(root: Path) -> Path:
    dest = Path(tempfile.mkdtemp(prefix="artex-update-"))
    for relative in SNAPSHOT_FILES:
        source = root / relative
        if source.exists():
            target = dest / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, target)
    for relative in SNAPSHOT_DIRS:
        source = root / relative
        if source.exists():
            shutil.copytree(source, dest / relative)
    (dest / "manifest.json").write_text(
        json.dumps({"files": list(SNAPSHOT_FILES), "dirs": list(SNAPSHOT_DIRS)}),
        encoding="utf-8",
    )
    return dest


def _restore(root: Path, snapshot: Path) -> None:
    for relative in SNAPSHOT_FILES:
        source = snapshot / relative
        target = root / relative
        if source.exists():
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, target)
        elif target.exists():
            target.unlink()
    for relative in SNAPSHOT_DIRS:
        source = snapshot / relative
        target = root / relative
        if target.exists():
            shutil.rmtree(target)
        if source.exists():
            shutil.copytree(source, target)
