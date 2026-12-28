"""Import the community ARTEX threat-intel collection. Static GitHub reads only."""

from __future__ import annotations

import csv
import io
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from artex_detect.github_client import GitHubAuthError, GitHubClient, RateLimitExceeded


COMMUNITY_REPO = "dale-sapalonah/artex-threat-intel"
COMMUNITY_URL = f"https://github.com/{COMMUNITY_REPO}"
LICENSE_NAME = "CC BY 4.0"
LICENSE_URL = "https://creativecommons.org/licenses/by/4.0/"
RAW_BASE = f"https://raw.githubusercontent.com/{COMMUNITY_REPO}"

IMPORT_PATHS = (
    "LICENSE",
    "README.md",
    "iocs/iocs.csv",
    "iocs/sources.csv",
    "intel/tool-artifacts.md",
    "community/README.md",
    "detections/yara/artex.yar",
    "detections/suricata/artex.rules",
    "hunting/splunk/artex-hunts.spl",
    "hunting/kql/artex-hunts.kql",
    "hunting/sentinelone/artex-hunts.pq",
    "detections/sigma/upstream-sigmahq/NOTICE.md",
    "hunting/kql/upstream-microsoft-sentinel/NOTICE.md",
    "hunting/kql/upstream-artex-beta-detections/LICENSE",
    "hunting/kql/upstream-artex-beta-detections/NOTICE",
)

MATCH_TYPES = {
    "user-agent",
    "user-agent-pattern",
    "ipv4",
    "ipv6",
    "domain",
    "path",
    "uri-path",
    "filename",
    "filename-pattern",
    "string",
    "http-title",
    "http-header",
    "sha256",
    "md5",
    "sha1",
}

GENERIC_LOW_VALUES = {
    "curl/7.88.1",
    "python-requests/2.31.0",
    "python-requests/2.33.0",
    "python-requests/2.34.2",
    "python-urllib/3.12",
    "test@example.com",
    "evil.com",
    "systemd --user",
}

GITHUB_REPO_RE = re.compile(r"https://github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)")
VERSION_RE = re.compile(r"\bv?\d+\.\d+(?:\.\d+)?(?:[-.][A-Za-z0-9.]+)?\b")
COMMIT_RE = re.compile(r"\b[0-9a-f]{7,40}\b")


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def catalog_path(root: Path) -> Path:
    return root / "data" / "community_intel.json"


def load_community_intel(root: Path) -> dict[str, Any]:
    path = catalog_path(root)
    if not path.exists():
        return {"indicators": [], "version_links": [], "repositories": [], "rules": []}
    return json.loads(path.read_text(encoding="utf-8"))


def refresh_community_intel(
    client: GitHubClient,
    root: Path,
    *,
    incremental: bool = True,
) -> dict[str, Any]:
    previous = load_community_intel(root)
    report: dict[str, Any] = {
        "generated_at": utc_now(),
        "repository": COMMUNITY_REPO,
        "source_url": COMMUNITY_URL,
        "license": LICENSE_NAME,
        "license_url": LICENSE_URL,
        "complete": False,
        "missing": [],
        "files_imported": [],
        "files_failed": [],
    }
    try:
        meta = client.get(f"/repos/{COMMUNITY_REPO}")
        if not meta:
            report["missing"].append("Community repository was not found on GitHub.")
            return _write_failed(root, previous, report)
        default_branch = meta.get("default_branch") or "main"
        commit_data = client.get(f"/repos/{COMMUNITY_REPO}/commits/{default_branch}") or {}
        commit = commit_data.get("sha") or ""
        commit_date = ((commit_data.get("commit") or {}).get("committer") or {}).get("date")
        report["commit"] = commit
        report["commit_date"] = commit_date
        report["default_branch"] = default_branch
        if incremental and previous.get("commit") == commit and previous.get("indicators"):
            previous["refresh"] = {
                "status": "unchanged",
                "checked_at": report["generated_at"],
                "commit": commit,
            }
            catalog_path(root).write_text(json.dumps(previous, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            versions_doc = _load_json(root / "data" / "versions.json", {"versions": []})
            _annotate_versions(root, versions_doc, previous.get("version_links") or [], previous.get("repositories") or [])
            return previous

        tree = client.get(f"/repos/{COMMUNITY_REPO}/git/trees/{commit or default_branch}", {"recursive": "true"}) or {}
        paths = _wanted_paths(tree)
        files: dict[str, str] = {}
        for path in paths:
            text = _download_raw(client, commit or default_branch, path)
            if text is None:
                report["files_failed"].append(path)
                continue
            files[path] = text
            report["files_imported"].append(path)
    except RateLimitExceeded:
        report["missing"].append("GitHub rate limit stopped the community collection refresh.")
        return _write_failed(root, previous, report)
    except GitHubAuthError:
        report["missing"].append("GitHub rejected the token. The previous community import was kept.")
        _write_failed(root, previous, report)
        raise

    if "iocs/iocs.csv" not in files:
        report["missing"].append("iocs/iocs.csv was not imported.")
        return _write_failed(root, previous, report)
    if report["files_failed"]:
        report["missing"].append("One or more required community files failed to download.")
        return _write_failed(root, previous, report)

    for path, text in files.items():
        _write_rule_file(root, path, text, commit)

    indicators = parse_iocs(files["iocs/iocs.csv"], commit)
    fingerprints = _load_json(root / "data" / "fingerprints.json", {"fingerprints": []}).get("fingerprints") or []
    versions_doc = _load_json(root / "data" / "versions.json", {"versions": []})
    versions = list(versions_doc.get("versions") or [])
    indicators = dedupe_indicators(indicators, fingerprints)
    artifacts = files.get("intel/tool-artifacts.md") or ""
    version_links = link_indicators_to_versions(indicators, artifacts, versions, commit)
    repositories = parse_repositories(files.get("community/README.md") or "", artifacts, commit)
    rules = summarize_rules(report["files_imported"], commit)
    sources = parse_sources(files.get("iocs/sources.csv") or "")

    catalog = {
        "generated_at": report["generated_at"],
        "repository": COMMUNITY_REPO,
        "source_url": COMMUNITY_URL,
        "commit": commit,
        "commit_date": commit_date,
        "commit_url": f"{COMMUNITY_URL}/commit/{commit}" if commit else COMMUNITY_URL,
        "license": LICENSE_NAME,
        "license_url": LICENSE_URL,
        "attribution": (
            "Indicators and detection rules imported from dale-sapalonah/artex-threat-intel, "
            "licensed under CC BY 4.0. Changes: stored in this pack with attribution headers, "
            "deduplicated against pack fingerprints, and linked to versions only where the "
            "community source text supports the match."
        ),
        "complete": not report["files_failed"] and not report["missing"],
        "missing": report["missing"],
        "files_imported": report["files_imported"],
        "files_failed": report["files_failed"],
        "indicator_count": len(indicators),
        "duplicate_indicator_count": sum(1 for item in indicators if item.get("duplicate_of_pack")),
        "indicators": indicators,
        "version_links": version_links,
        "repositories": repositories,
        "rules": rules,
        "sources": sources,
        "refresh": {"status": "updated", "checked_at": report["generated_at"], "commit": commit},
    }
    catalog_path(root).write_text(json.dumps(catalog, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    _annotate_versions(root, versions_doc, version_links, repositories)
    _write_rules_index(root, catalog)
    return catalog


def parse_iocs(text: str, commit: str) -> list[dict[str, Any]]:
    rows = list(csv.DictReader(io.StringIO(text)))
    indicators = []
    seen = set()
    for row in rows:
        value = (row.get("indicator") or "").strip()
        kind = (row.get("type") or "").strip()
        if not value or not kind:
            continue
        key = f"{kind}|{value.lower()}"
        if key in seen:
            continue
        seen.add(key)
        indicators.append(
            {
                "value": value,
                "type": kind,
                "actor": row.get("actor") or "",
                "context": row.get("context") or "",
                "confidence": (row.get("confidence") or "").lower(),
                "sources": [part for part in (row.get("sources") or "").split(";") if part],
                "first_seen": row.get("first_seen") or "",
                "source_repo": COMMUNITY_REPO,
                "source_file": "iocs/iocs.csv",
                "source_link": f"{COMMUNITY_URL}/blob/{commit or 'main'}/iocs/iocs.csv",
                "license": LICENSE_NAME,
                "duplicate_of_pack": False,
                "pack_fingerprint_refs": [],
            }
        )
    return indicators


def dedupe_indicators(indicators: list[dict[str, Any]], fingerprints: list[dict[str, Any]]) -> list[dict[str, Any]]:
    by_value: dict[str, list[dict[str, Any]]] = {}
    for fp in fingerprints:
        by_value.setdefault(str(fp.get("value") or "").lower(), []).append(fp)
    out = []
    for item in indicators:
        refs = []
        value = item["value"].lower().rstrip("/")
        for fp_value, rows in by_value.items():
            if not fp_value:
                continue
            if value == fp_value.rstrip("/"):
                for fp in rows:
                    refs.append(
                        {
                            "kind": fp.get("kind"),
                            "value": fp.get("value"),
                            "repo": fp.get("repo"),
                            "file": fp.get("file"),
                            "commit": fp.get("commit"),
                        }
                    )
        item = dict(item)
        item["pack_fingerprint_refs"] = refs[:8]
        item["duplicate_of_pack"] = bool(refs)
        out.append(item)
    return out


def link_indicators_to_versions(
    indicators: list[dict[str, Any]],
    artifacts_text: str,
    versions: list[dict[str, Any]],
    commit: str,
) -> list[dict[str, Any]]:
    """Link an indicator to a version only when the community source text supports it."""
    links = []
    sections = _markdown_sections(artifacts_text)
    known = {(str(v.get("repository") or ""), _norm_version(str(v.get("version") or ""))) for v in versions}
    for section_title, body in sections:
        section = f"{section_title}\n{body}"
        for indicator in indicators:
            value = indicator["value"]
            if len(value) < 6 or indicator.get("type") == "port" or value.endswith("/tcp"):
                continue
            haystack = section.lower()
            needles = {value.lower(), value.rstrip("/").lower(), value.replace("*", "").lower()}
            if not any(needle and needle in haystack for needle in needles):
                continue
            line = _line_containing(section, value) or _line_containing(section, value.replace("*", ""))
            for claim in _version_claims(section_title, body, value, line):
                catalogued = (claim["repository"], _norm_version(claim["version"])) in known if claim.get("version") else False
                links.append(
                    {
                        "indicator": value,
                        "indicator_type": indicator["type"],
                        "repository": claim["repository"],
                        "version": claim.get("version"),
                        "commit": claim.get("commit"),
                        "confidence": claim["confidence"],
                        "evidence": claim["evidence"],
                        "catalogued_in_pack": catalogued,
                        "source_file": "intel/tool-artifacts.md",
                        "source_link": f"{COMMUNITY_URL}/blob/{commit or 'main'}/intel/tool-artifacts.md",
                        "limitations": claim["limitations"],
                    }
                )
    # Deduplicate identical links.
    unique = []
    seen = set()
    for link in links:
        key = (link["indicator"].lower(), link["repository"], link.get("version"), link.get("commit"))
        if key in seen:
            continue
        seen.add(key)
        unique.append(link)
    return unique


def match_community_indicators(root: Path, events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    catalog = load_community_intel(root)
    indicators = catalog.get("indicators") or []
    links_by_value: dict[str, list[dict[str, Any]]] = {}
    for link in catalog.get("version_links") or []:
        links_by_value.setdefault(str(link.get("indicator") or "").lower(), []).append(link)

    findings = []
    seen: dict[str, dict[str, Any]] = {}
    active = [indicator for indicator in indicators if _should_match(indicator)]
    ip_indicators: dict[str, dict[str, Any]] = {}
    for indicator in active:
        if indicator.get("type") in {"ipv4", "ipv6"}:
            ip_indicators.setdefault(str(indicator.get("value") or ""), indicator)
    other_indicators = [indicator for indicator in active if indicator.get("type") not in {"ipv4", "ipv6"}]
    for event in events:
        blob = _event_blob(event)
        source_ip = str(event.get("source_ip") or "")
        ua = str(event.get("user_agent") or "")
        matched = []
        ip_indicator = ip_indicators.get(source_ip)
        if ip_indicator is not None:
            matched.append(ip_indicator)
        for indicator in other_indicators:
            if _indicator_hits(indicator, blob, source_ip, ua, event):
                matched.append(indicator)
        for indicator in matched:
            key = f"{indicator['type']}|{indicator['value'].lower()}"
            existing = seen.get(key)
            if existing is not None:
                existing["match_count"] = int(existing.get("match_count") or 1) + 1
                if source_ip and source_ip not in existing["source_ips"]:
                    existing["source_ips"].append(source_ip)
                continue
            version_links = links_by_value.get(indicator["value"].lower()) or []
            finding = {
                "value": indicator["value"],
                "type": indicator["type"],
                "confidence": indicator["confidence"],
                "context": indicator["context"],
                "first_seen": event.get("ts"),
                "source_ip": source_ip or None,
                "source_ips": [source_ip] if source_ip else [],
                "match_count": 1,
                "community_collection": COMMUNITY_REPO,
                "source_link": indicator.get("source_link"),
                "license": LICENSE_NAME,
                "duplicate_of_pack": indicator.get("duplicate_of_pack"),
                "hunt_only": indicator.get("confidence") == "low" or indicator.get("type") == "domain-dualuse",
                "version_links": version_links,
                "sources": indicator.get("sources") or [],
            }
            seen[key] = finding
            findings.append(finding)
    findings.sort(key=lambda row: ({"high": 0, "medium": 1, "low": 2}.get(row.get("confidence") or "low", 9), row["value"]))
    return findings[:200]


def _should_match(indicator: dict[str, Any]) -> bool:
    kind = indicator.get("type") or ""
    value = str(indicator.get("value") or "")
    confidence = indicator.get("confidence") or ""
    if kind not in MATCH_TYPES and kind != "domain-dualuse":
        return False
    if value.lower() in GENERIC_LOW_VALUES:
        return False
    if confidence == "low" and kind in {"user-agent", "string", "filename", "domain-dualuse"}:
        return False
    if kind == "string" and len(value) < 8:
        return False
    if kind == "domain-dualuse":
        return False
    return True


def _indicator_hits(indicator: dict[str, Any], blob: str, source_ip: str, ua: str, event: dict[str, Any]) -> bool:
    value = str(indicator.get("value") or "")
    kind = indicator.get("type") or ""
    lower_blob = blob.lower()
    lower_value = value.lower()
    if kind in {"ipv4", "ipv6"}:
        return bool(source_ip) and source_ip == value
    if kind == "user-agent":
        return _user_agent_hits(value, ua)
    if kind == "user-agent-pattern":
        return _user_agent_pattern_hits(value, str(indicator.get("context") or ""), ua)
    if kind in {"sha256", "md5", "sha1"}:
        hashes = " ".join(str(event.get(k) or "") for k in ("sha256", "md5", "sha1", "hash", "file_hash")).lower()
        return _bounded_contains(lower_value, hashes) or _bounded_contains(lower_value, lower_blob)
    if kind == "filename-pattern":
        pattern = re.escape(value).replace("\\*", ".*")
        try:
            return re.search(pattern, blob, re.I) is not None
        except re.error:
            return lower_value.replace("*", "") in lower_blob
    return _bounded_contains(lower_value, lower_blob)


def _event_blob(event: dict[str, Any]) -> str:
    keys = (
        "path",
        "command",
        "user_agent",
        "ssh_banner",
        "container_name",
        "file_path",
        "user",
        "host",
        "query",
        "domain",
        "url",
    )
    return " ".join(str(event.get(k) or "") for k in keys)


def parse_repositories(community_readme: str, artifacts: str, commit: str) -> list[dict[str, Any]]:
    repos = []
    seen = set()
    for source_file, text, role in (
        ("community/README.md", community_readme, "community_defensive_project"),
        ("intel/tool-artifacts.md", artifacts, "cited_artex_source"),
    ):
        for match in GITHUB_REPO_RE.finditer(text):
            name = match.group(1).rstrip(").,")
            if name.lower() in seen or name.lower() == COMMUNITY_REPO.lower():
                continue
            seen.add(name.lower())
            repos.append(
                {
                    "repository": name,
                    "role": role,
                    "source_file": source_file,
                    "source_link": f"{COMMUNITY_URL}/blob/{commit or 'main'}/{source_file}",
                    "github_url": f"https://github.com/{name}",
                }
            )
    return repos


def parse_sources(text: str) -> list[dict[str, str]]:
    if not text.strip():
        return []
    return list(csv.DictReader(io.StringIO(text)))


def summarize_rules(paths: list[str], commit: str) -> list[dict[str, str]]:
    rules = []
    for path in paths:
        if not path.startswith(("detections/", "hunting/")):
            continue
        if path.endswith(("NOTICE.md", "NOTICE", "LICENSE", "README.md")):
            continue
        rules.append(
            {
                "path": path,
                "pack_path": f"detections/community/{path}",
                "source_link": f"{COMMUNITY_URL}/blob/{commit or 'main'}/{path}",
                "license": _license_for_path(path),
            }
        )
    return rules


def _wanted_paths(tree: dict[str, Any]) -> list[str]:
    paths = []
    for item in tree.get("tree") or []:
        if item.get("type") != "blob":
            continue
        path = item.get("path") or ""
        if path in IMPORT_PATHS:
            paths.append(path)
            continue
        if path.startswith("detections/sigma/") and path.endswith(".yml") and _relevant_sigma(path):
            paths.append(path)
        elif path.startswith("hunting/kql/upstream-microsoft-sentinel/") and path.endswith(".yaml") and _relevant_sentinel(path):
            paths.append(path)
        elif path.startswith("hunting/kql/upstream-artex-beta-detections/") and path.endswith((".yaml", ".yml")):
            paths.append(path)
    return sorted(set(paths))


def _download_raw(client: GitHubClient, ref: str, path: str) -> str | None:
    url = f"{RAW_BASE}/{ref}/{path}"
    return client._download_text(url)


def _write_rule_file(root: Path, path: str, text: str, commit: str) -> None:
    keep = path.startswith(("detections/", "hunting/")) or path in {
        "LICENSE",
        "detections/sigma/upstream-sigmahq/NOTICE.md",
        "hunting/kql/upstream-microsoft-sentinel/NOTICE.md",
        "hunting/kql/upstream-artex-beta-detections/LICENSE",
        "hunting/kql/upstream-artex-beta-detections/NOTICE",
    }
    if not keep:
        return
    dest = root / "detections" / "community" / path
    dest.parent.mkdir(parents=True, exist_ok=True)
    if path == "LICENSE" or path.endswith("/LICENSE") or path.endswith("/NOTICE") or path.endswith("NOTICE.md"):
        dest.write_text(text, encoding="utf-8")
        return
    header = _attribution_header(path, commit)
    if text.startswith(("# Imported from", "// Imported from", "/*\nImported from", "```\nImported from")):
        dest.write_text(text, encoding="utf-8")
        return
    dest.write_text(header + text, encoding="utf-8")


def _attribution_header(path: str, commit: str) -> str:
    license_name = _license_for_path(path)
    lines = [
        f"Imported from {COMMUNITY_REPO}",
        f"Source: {COMMUNITY_URL}/blob/{commit or 'main'}/{path}",
        f"Collection license: {LICENSE_NAME} {LICENSE_URL}",
        f"File license: {license_name}",
        "Changes: attribution header added; detection content otherwise unchanged.",
        "",
    ]
    if path.endswith(".yar"):
        body = "\n".join(lines).rstrip()
        return f"/*\n{body}\n*/\n"
    if path.endswith((".kql", ".pq")):
        return "".join(f"// {line}\n" if line else "//\n" for line in lines)
    if path.endswith(".spl"):
        body = " ".join(line for line in lines if line)
        return f"``` {body} ```\n"
    return "".join(f"# {line}\n" if line else "#\n" for line in lines)


def _relevant_sigma(path: str) -> bool:
    name = path.rsplit("/", 1)[-1].lower()
    if "upstream-sigmahq/" in path:
        return True
    return name.startswith("artex_") or "artex" in name or name in {
        "nemesiis_exploit_markers.yml",
        "server_egress_webhook_llm_oob.yml",
    }


def _relevant_sentinel(path: str) -> bool:
    name = path.rsplit("/", 1)[-1].lower()
    return "artex" in name or "agentic" in name or name == "notice.md"


def _user_agent_hits(value: str, ua: str) -> bool:
    needle = str(value or "").lower()
    haystack = str(ua or "").lower()
    if not needle or not haystack:
        return False
    return _bounded_contains(needle, haystack)


def _bounded_contains(needle: str, haystack: str) -> bool:
    if not needle or needle not in haystack:
        return False
    start = 0
    while True:
        index = haystack.find(needle, start)
        if index < 0:
            return False
        before = haystack[index - 1] if index else ""
        after_index = index + len(needle)
        after = haystack[after_index] if after_index < len(haystack) else ""
        before_ok = not before or not before.isalnum()
        if needle[-1] in {"/", "-", "_", "."}:
            after_ok = True
        else:
            after_ok = not after or not after.isalnum()
        if before_ok and after_ok:
            return True
        start = index + 1


def _user_agent_pattern_hits(value: str, context: str, ua: str) -> bool:
    regex_match = re.search(r"regex\s+(\S+)", context, re.I)
    pattern = regex_match.group(1) if regex_match else re.escape(value).replace(r"\<N\>", r"[0-9]+").replace("<N>", "[0-9]+")
    try:
        return re.search(pattern, ua) is not None
    except re.error:
        return _bounded_contains(value.lower().replace("<n>", ""), ua.lower())


def _license_for_path(path: str) -> str:
    if "upstream-sigmahq/" in path:
        return "Detection Rule License 1.1"
    if "upstream-microsoft-sentinel/" in path:
        return "MIT"
    if "upstream-artex-beta-detections/" in path:
        return "Apache-2.0"
    return LICENSE_NAME


def _write_rules_index(root: Path, catalog: dict[str, Any]) -> None:
    lines = [
        "# Community detection rules",
        "",
        f"Imported from [{COMMUNITY_REPO}]({COMMUNITY_URL}) at commit `{catalog.get('commit')}`.",
        f"Collection license: [{LICENSE_NAME}]({LICENSE_URL}).",
        "",
        "These files keep their upstream detection content. This pack added an attribution header.",
        "The files are packaged for defenders to load in their own tools. The local analyzer does not execute them. It matches imported indicators only.",
        "SigmaHQ rules remain under DRL 1.1. Microsoft Sentinel community queries remain under MIT.",
        "noodlemctwoodle/artex-beta-detections rules remain under Apache-2.0.",
        "",
        "| Pack path | Source | License |",
        "| --- | --- | --- |",
    ]
    for rule in catalog.get("rules") or []:
        lines.append(f"| `{rule['pack_path']}` | {rule['source_link']} | {rule['license']} |")
    lines.append("")
    dest = root / "detections" / "community" / "README.md"
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text("\n".join(lines), encoding="utf-8")


def _annotate_versions(
    root: Path,
    versions_doc: dict[str, Any],
    version_links: list[dict[str, Any]],
    repositories: list[dict[str, Any]],
) -> None:
    versions = list(versions_doc.get("versions") or [])
    if not versions:
        return
    citations: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for link in version_links:
        if not link.get("version"):
            continue
        citations.setdefault((link["repository"], _norm_version(str(link["version"]))), []).append(
            {
                "indicator": link["indicator"],
                "evidence": link["evidence"],
                "source_link": link["source_link"],
                "confidence": link["confidence"],
            }
        )
    changed = False
    for entry in versions:
        key = (str(entry.get("repository") or ""), _norm_version(str(entry.get("version") or "")))
        if key in citations:
            entry["community_citations"] = citations[key]
            changed = True
    cited_repos = {item["repository"] for item in repositories if item.get("role") == "cited_artex_source"}
    versions_doc["community_cited_repositories"] = sorted(cited_repos)
    if changed or cited_repos:
        versions_doc["versions"] = versions
        (root / "data" / "versions.json").write_text(json.dumps(versions_doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _markdown_sections(text: str) -> list[tuple[str, str]]:
    sections = []
    current = "intro"
    buf: list[str] = []
    for line in text.splitlines():
        if line.startswith("## "):
            sections.append((current, "\n".join(buf)))
            current = line[3:].strip()
            buf = []
        else:
            buf.append(line)
    sections.append((current, "\n".join(buf)))
    return sections


def _line_containing(section: str, value: str) -> str:
    needle = value.lower()
    short = value.rstrip("/").lower()
    for line in section.splitlines():
        lower = line.lower()
        if needle in lower or short in lower:
            return line
    return ""


def _version_claims(title: str, body: str, value: str, line: str) -> list[dict[str, Any]]:
    claims = []
    title_l = title.lower()
    line_l = line.lower()
    value_l = value.lower()
    section_l = f"{title}\n{body}".lower()
    if "v0.7.2" in title_l and "addition" in title_l:
        claims.append(
            {
                "repository": "BaaRai/ARTEX",
                "version": "v0.7.2",
                "commit": "1418228f" if "1418228f" in section_l else None,
                "confidence": "medium",
                "evidence": "Community tool-artifacts notes list this indicator under BaaRai/ARTEX v0.7.2 additions.",
                "limitations": [
                    "A version link is not proof that this exact build was used.",
                    "Forks can copy the same indicator.",
                ],
            }
        )
    if "headlesschrome/159.0.8154.6" in value_l and "v0.7.2" in line_l:
        claims.append(
            {
                "repository": "BaaRai/ARTEX",
                "version": "v0.7.2",
                "commit": "19adbb1e" if "19adbb1e" in line_l else None,
                "confidence": "low",
                "evidence": "Community notes say Chromium 159.0.8154.6 shipped in v0.7.2; earlier builds used Chromium 155 and 156.",
                "limitations": [
                    "Any Playwright build on the same Chromium version can send this User-Agent.",
                    "The community collection rates this indicator low.",
                ],
            }
        )
    if "not yet in v0.7.2" in line_l or ("unreleased" in line_l and "v0.7.2" in line_l):
        claims.append(
            {
                "repository": "BaaRai/ARTEX",
                "version": None,
                "commit": None,
                "confidence": "low",
                "evidence": "Community notes describe this indicator as unreleased on main and not yet in v0.7.2.",
                "limitations": ["No released version is claimed."],
            }
        )
    if "scopeweaver" in title_l:
        claims.append(
            {
                "repository": "cskwork/scopeweaver",
                "version": "v0.9.6" if "v0.9.6" in section_l else None,
                "commit": "798e39f6" if "798e39f6" in section_l else None,
                "confidence": "medium",
                "evidence": "Community notes read these ScopeWeaver artifacts from cskwork/scopeweaver at the cited commit and latest tag.",
                "limitations": [
                    "This names the ScopeWeaver fork family, not an original ARTEX release.",
                    "The artifact can be changed by an operator.",
                ],
            }
        )
    return claims


def _norm_version(value: str) -> str:
    from artex_detect.versions import normalize_version

    return normalize_version(value)


def _load_json(path: Path, default: Any) -> Any:
    if not path.exists():
        return default
    return json.loads(path.read_text(encoding="utf-8"))


def _write_failed(root: Path, previous: dict[str, Any], report: dict[str, Any]) -> dict[str, Any]:
    if previous.get("indicators"):
        previous = dict(previous)
        previous["refresh"] = {
            "status": "failed_kept_previous",
            "checked_at": report["generated_at"],
            "missing": report.get("missing") or [],
        }
        catalog_path(root).write_text(json.dumps(previous, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        return previous
    report["indicators"] = []
    report["version_links"] = []
    report["repositories"] = []
    report["rules"] = []
    catalog_path(root).write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return report
