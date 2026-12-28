"""Local log analysis: detections, version hints, coverage gaps, containment."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

from artex_detect.community_intel import match_community_indicators
from artex_detect.correlate import correlate_events
from artex_detect.engine import ARTEX_MARKER, ARTEX_UA, INTENT_ID, DetectionEngine
from artex_detect.offensive_agency import match_infrastructure
from artex_detect.sigma_exec import execute_sigma
from artex_detect.evaluate import load_decoys
from artex_detect.log_intake import limits_payload
from artex_detect.log_parse import parse_upload
from artex_detect.log_sources import LOG_SOURCES, RULE_REQUIREMENTS, UNAVAILABLE_WITHOUT_REMOVED_LOGS, instructions_payload


SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def analyze_uploads(
    root: Path,
    uploads: list[dict[str, Any]],
    decoy_watchlist: dict | None = None,
    *,
    restrict_user_uploads: bool = False,
    trust_forwarded_client: bool = False,
) -> dict[str, Any]:
    parsed_files = []
    events: list[dict[str, Any]] = []
    rejected_files: list[dict[str, str]] = []
    unparsed_lines: list[dict[str, Any]] = []
    if restrict_user_uploads:
        from artex_detect.log_intake import prepare_user_uploads

        accepted, rejected_files = prepare_user_uploads(uploads, trust_forwarded_client=trust_forwarded_client)
        for parsed in accepted:
            parsed_files.append({key: parsed[key] for key in parsed if key != "events"})
            events.extend(parsed["events"])
            unparsed_lines.extend(parsed.get("unparsed_lines") or [])
    else:
        for upload in uploads:
            parsed = parse_upload(
                str(upload.get("filename") or "upload"),
                str(upload.get("text") or ""),
                upload.get("log_type"),
            )
            parsed_files.append({k: parsed[k] for k in parsed if k != "events"})
            events.extend(parsed["events"])
    return analyze_events(
        root,
        events,
        parsed_files,
        rejected_files,
        decoy_watchlist=decoy_watchlist,
        trust_forwarded_client=trust_forwarded_client,
        unparsed_lines=unparsed_lines,
    )


def analyze_investigation(
    root: Path,
    investigation_id: str,
    *,
    trust_forwarded_client: bool | None = None,
) -> dict[str, Any]:
    from artex_detect.log_store import (
        investigation_summary,
        load_investigation_events,
        open_store,
        reparse_investigation,
        save_result,
    )

    conn = open_store()
    try:
        summary = investigation_summary(conn, investigation_id)
        if summary is None:
            raise KeyError(investigation_id)
        if trust_forwarded_client is not None:
            conn.execute(
                "UPDATE investigations SET trust_forwarded_client = ? WHERE id = ?",
                (1 if trust_forwarded_client else 0, investigation_id),
            )
            conn.commit()
        reparse_investigation(conn, investigation_id)
        events, files, rejected, skipped, stored_duplicates = load_investigation_events(conn, investigation_id)
        stored = conn.execute(
            "SELECT trust_forwarded_client FROM investigations WHERE id = ?",
            (investigation_id,),
        ).fetchone()
        trusted = bool(stored["trust_forwarded_client"]) if stored else False
        result = analyze_events(
            root,
            events,
            files,
            rejected,
            trust_forwarded_client=trusted,
            unparsed_lines=skipped,
            investigation=investigation_summary(conn, investigation_id),
        )
        result["duplicate_events_dropped"] = int(result.get("duplicate_events_dropped") or 0) + stored_duplicates
        save_result(conn, investigation_id, result)
        result["investigation"] = investigation_summary(conn, investigation_id)
        save_result(conn, investigation_id, result)
        return result
    finally:
        conn.close()


def analyze_events(
    root: Path,
    events: list[dict[str, Any]],
    parsed_files: list[dict[str, Any]],
    rejected_files: list[dict[str, str]],
    decoy_watchlist: dict | None = None,
    *,
    trust_forwarded_client: bool = False,
    unparsed_lines: list[dict[str, Any]] | None = None,
    investigation: dict[str, Any] | None = None,
) -> dict[str, Any]:
    unparsed_lines = list(unparsed_lines or [])
    events = sorted(events, key=_event_time)
    events, duplicate_events = _dedupe_events(events)

    events, correlation = correlate_events(events)
    unparsed_files = [
        {
            "filename": item.get("filename"),
            "detected_format": item.get("detected_format"),
            "reason": item.get("unparsed_reason") or "No events were parsed from this file.",
        }
        for item in parsed_files
        if item.get("unparsed")
    ]

    present_types = {str(e.get("event_type") or "") for e in events}
    present_sources = sorted({str(e.get("log_source") or "") for e in events if e.get("log_source")})
    checks = coverage_for_events(present_types, events)
    runnable = [rule_id for rule_id, info in checks.items() if info["ran"]]
    skipped = [rule_id for rule_id, info in checks.items() if not info["ran"]]

    engine = DetectionEngine(root, decoy_watchlist if decoy_watchlist is not None else load_decoys(root))
    sample = {"id": "uploaded-logs", "events": events}
    alerts = [a.to_dict() for a in engine.evaluate_sample(sample)]
    alerts = [a for a in alerts if a["rule_id"] in runnable]
    alerts.sort(key=lambda a: (SEVERITY_ORDER.get(a.get("severity") or "low", 9), a.get("rule_id") or ""))

    version_matches = match_versions(root, events, alerts)
    community_findings = match_community_indicators(root, events)
    infrastructure = match_infrastructure(root, events)
    sigma_results = execute_sigma(root, events)
    version_matches = _merge_community_version_links(version_matches, community_findings)
    likelihood = assess_likelihood(
        alerts,
        version_matches,
        present_types,
        community_findings,
        sigma_findings=sigma_results.get("artex_findings") or [],
        event_count=len(events),
        unparsed_files=unparsed_files,
        rejected_files=rejected_files,
        skipped_checks=skipped,
        correlation=correlation,
        unparsed_lines=unparsed_lines,
    )
    contain_first = containment_order(alerts)

    missing_logs = []
    for rule_id in skipped:
        req = RULE_REQUIREMENTS[rule_id]
        missing_logs.append(
            {
                "rule_id": rule_id,
                "check": req["label"],
                "reason": checks[rule_id]["reason"],
                "upload_these": suggested_sources(req),
            }
        )

    return {
        "privacy": "Analyzed locally. Uploaded logs were not sent to any external service.",
        "combined": True,
        "partial": bool(rejected_files) or bool(unparsed_files) or bool(unparsed_lines),
        "incomplete_analysis": bool(unparsed_files) or bool(unparsed_lines) or bool(rejected_files),
        "rejected_files": rejected_files,
        "duplicate_events_dropped": duplicate_events,
        "trust_forwarded_client": bool(trust_forwarded_client),
        "timeline": _timeline(events[:2000]),
        "timeline_truncated": len(events) > 2000,
        "timeline_event_count": len(events),
        "investigation": investigation,
        "unparsed_lines": unparsed_lines[:200],
        "unparsed_line_count": len(unparsed_lines),
        "limits": limits_payload(),
        "unavailable_without_removed_logs": UNAVAILABLE_WITHOUT_REMOVED_LOGS,
        "files": parsed_files,
        "unparsed_files": unparsed_files,
        "event_count": len(events),
        "event_types_present": sorted(t for t in present_types if t),
        "log_sources_present": present_sources,
        "correlation": correlation,
        "artex_likely": likelihood["label"],
        "artex_likely_label": likelihood["display"],
        "likelihood": likelihood,
        "version_matches": version_matches,
        "community_findings": community_findings,
        "infrastructure_enrichment": infrastructure,
        "sigma_execution": sigma_results,
        "community_collection": {
            "name": "ARTEX Threat Intel for Defenders",
            "repository": "dale-sapalonah/artex-threat-intel",
            "source_url": "https://github.com/dale-sapalonah/artex-threat-intel",
            "license": "CC BY 4.0",
            "note": "These findings came from the imported community collection. A match is a lead, not proof of one ARTEX build.",
        },
        "alerts": alerts,
        "evidence": collect_evidence(alerts, events),
        "contain_first": contain_first,
        "checks": checks,
        "checks_not_run": missing_logs,
        "additional_logs_that_would_help": additional_logs(present_types),
        "instructions": instructions_payload(),
        "limitations": [
            "This tool uses the pack's local Python engine. It does not run Microsoft Sentinel or Splunk queries.",
            "Imported community rule files are packaged for separate use. This analyzer matches community indicators and does not execute those rule files.",
            "Imported offensive.agency Sigma rules are executed locally against the uploaded logs. Unsupported, disabled, and adjusted rules are listed in the result.",
            "offensive.agency console IP and domain matches are contextual enrichment only. They can be a researcher, an authorized red team, or an attacker, and they do not raise the ARTEX verdict by themselves.",
            "CDN addresses are not treated as infrastructure matches. The analyzer matches the domain or vhost instead, and compares the log time with first and last seen.",
            "Other AI attack frameworks such as CyberStrike AI and HexStrike AI are reported separately and are not attributed to ARTEX.",
            "A marker can be copied. Behavioral sequences are stronger than a product name.",
            "Version matching is limited by the current GitHub catalog and by markers shared across versions.",
            "Absence of an alert does not prove ARTEX was not used, especially if key log types were not uploaded.",
            "An inconclusive result means the uploaded files were empty, rejected, unparsed, unknown, or only a partial set of log types, and no alert was found.",
            "User uploads are limited to nginx or Apache combined or common access logs, Linux auth.log or secure text, Windows Security 4624/4625 CSV, Linux auditd EXECVE text, and Sysmon Event ID 1 or Security 4688 CSV.",
            "A shared proxy or loopback address such as 127.0.0.1 is not treated as one client. Forwarded or trailing client addresses are used only when forwarded-client trust is explicitly enabled.",
            "Each accepted file reports parsed lines, skipped irrelevant system messages, and unrecognized lines.",
            "Lines that cannot be parsed are recorded with the file name and line number. The rest of the investigation is still analyzed, and the result is marked incomplete.",
            "Uploaded logs are stored in a local investigation database and read back in batches. Investigations stay separate.",
            "An account name or path that merely contains artex is not treated as an ARTEX marker.",
            "Linux auth.log lines do not include a year. December logs analyzed in January are assigned the previous year. A log from the same month in an earlier year cannot be distinguished.",
            "Authorized assessments can match the same rules. Confirm scope before containment.",
            "Community collection matches are labeled separately and keep their original confidence and source links.",
        ],
    }


def _event_time(event: dict[str, Any]) -> str:
    return str(event.get("ts") or "9999")


def _dedupe_events(events: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], int]:
    seen: set[tuple[Any, ...]] = set()
    kept: list[dict[str, Any]] = []
    dropped = 0
    for event in events:
        key = (
            event.get("source_file"),
            event.get("ts"),
            event.get("event_type"),
            event.get("source_ip"),
            event.get("peer_ip"),
            event.get("path"),
            event.get("status"),
            event.get("user_agent"),
            event.get("command"),
            event.get("user"),
            event.get("action"),
            event.get("process"),
            event.get("raw"),
        )
        if key in seen:
            dropped += 1
            continue
        seen.add(key)
        kept.append(event)
    return kept, dropped


def _timeline(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows = []
    for event in events:
        rows.append(
            {
                "ts": event.get("ts"),
                "source_file": event.get("source_file"),
                "event_type": event.get("event_type"),
                "summary": event.get("path") or event.get("command") or event.get("action") or event.get("user") or "",
            }
        )
    return rows


def coverage_for_events(present_types: set[str], events: list[dict[str, Any]]) -> dict[str, Any]:
    has_auth_or_cloud = bool(present_types & {"auth", "cloud"})
    has_persist = any(
        (e.get("action") in {
            "scheduled_task_create",
            "service_create",
            "user_create",
            "authorized_key_add",
            "container_create",
            "runner_register",
            "role_assign",
            "access_key_create",
            "startup_write",
        })
        or e.get("event_type") in {"process", "docker", "cloud"}
        for e in events
    )
    checks = {}
    for rule_id, req in RULE_REQUIREMENTS.items():
        needs_any = set(req["needs_any"])
        ran = bool(present_types & needs_any) if needs_any else True
        reason = "Required log type was uploaded."
        if not ran:
            reason = "None of the log types needed for this check were uploaded."
        if ran and "auth_or_cloud" in req["needs_all"] and not has_auth_or_cloud:
            ran = False
            reason = "This sequence needs authentication or cloud identity logs."
        if ran and "persist" in req["needs_all"] and not has_persist:
            ran = False
            reason = "This sequence needs process logs that can show persistence, or another supported log that records a persistence action."
        checks[rule_id] = {
            "ran": ran,
            "reason": reason,
            "label": req["label"],
            "needs_any": req["needs_any"],
        }
    return checks


def suggested_sources(req: dict[str, Any]) -> list[str]:
    wanted = set(req["needs_any"])
    if "auth_or_cloud" in req["needs_all"]:
        wanted.update({"auth", "cloud"})
    if "persist" in req["needs_all"]:
        wanted.update({"process", "docker", "cloud"})
    names = []
    for source in LOG_SOURCES:
        if set(source["event_types"]) & wanted:
            names.append(source["name"])
    return names


def additional_logs(present_types: set[str]) -> list[dict[str, str]]:
    help_items = []
    for source in LOG_SOURCES:
        if not (set(source["event_types"]) & present_types):
            help_items.append(
                {
                    "log_source": source["name"],
                    "why": source["why"],
                    "enables": ", ".join(source["enables"]),
                }
            )
    return help_items


def match_versions(root: Path, events: list[dict[str, Any]], alerts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    versions_path = root / "data" / "versions.json"
    fingerprints_path = root / "data" / "fingerprints.json"
    versions = []
    fingerprints = []
    catalog_complete = False
    if versions_path.exists():
        doc = json.loads(versions_path.read_text(encoding="utf-8"))
        versions = list(doc.get("versions") or [])
        catalog_complete = bool(doc.get("complete"))
    if fingerprints_path.exists():
        fingerprints = list(json.loads(fingerprints_path.read_text(encoding="utf-8")).get("fingerprints") or [])

    observed = observed_markers(events)
    matches = []
    if not observed:
        return [
            {
                "version": None,
                "repository": None,
                "confidence": "none",
                "reason": "No ARTEX product markers were observed. Behavioral alerts can still fire for renamed copies.",
                "limitations": [
                    "Version matching needs a marker or fingerprint in the uploaded logs.",
                    "Catalog complete: " + ("yes" if catalog_complete else "no"),
                ],
            }
        ]

    fp_by_value: dict[str, list[dict[str, Any]]] = {}
    for fp in fingerprints:
        fp_by_value.setdefault(str(fp.get("value") or "").lower(), []).append(fp)

    versions_by_repo: dict[str, list[str]] = {}
    preferred_kinds = {"github_tag", "github_release", "historical_tag"}
    for entry in versions:
        if entry.get("kind") not in preferred_kinds:
            continue
        repo = str(entry.get("repository") or "")
        version = str(entry.get("version") or "")
        if repo and version and version not in versions_by_repo.setdefault(repo, []):
            versions_by_repo[repo].append(version)

    scored: dict[str, dict[str, Any]] = {}
    for marker in observed:
        marker_l = marker.lower()
        matched_fps = list(fp_by_value.get(marker_l, []))
        if not matched_fps:
            for value, rows in fp_by_value.items():
                if marker_l in value or value in marker_l:
                    matched_fps.extend(rows)
        for fp in matched_fps:
            repo = str(fp.get("repo") or "")
            tag = fp.get("tag")
            key = repo or marker_l
            item = scored.setdefault(
                key,
                {
                    "repository": repo or None,
                    "version": tag,
                    "commit": fp.get("commit"),
                    "confidence": "medium",
                    "matched_markers": [],
                    "catalogued_versions": versions_by_repo.get(repo, [])[:12],
                    "source_link": f"https://github.com/{repo}" if repo else None,
                    "limitations": [],
                },
            )
            if marker not in item["matched_markers"]:
                item["matched_markers"].append(marker)
            observed_note = f"{marker} observed"
            if observed_note in item["matched_markers"] and marker in item["matched_markers"]:
                item["matched_markers"] = [m for m in item["matched_markers"] if m != observed_note]
            if tag and not item.get("version"):
                item["version"] = tag
            item["limitations"] = [
                "The same marker can appear in more than one version or fork.",
                "Fingerprint catalog rows come from default-branch snapshots unless a tag was recorded.",
                "A marker match names a repository family. It does not prove one exact build.",
                "Catalog complete: " + ("yes" if catalog_complete else "no"),
            ]

    ua_blob = " ".join(observed).lower()
    family_hits = []
    if "scopeweaver" in ua_blob:
        family_hits.append(("scopeweaver", "ScopeWeaver User-Agent family observed"))
    if "artex-update-check" in ua_blob:
        family_hits.append(("baarai/artex", "artex-update-check observed"))
    for needle, reason in family_hits:
        for repo, catalogued in versions_by_repo.items():
            if needle not in repo.lower():
                continue
            item = scored.setdefault(
                repo,
                {
                    "repository": repo,
                    "version": None,
                    "commit": None,
                    "confidence": "medium",
                    "matched_markers": [],
                    "catalogued_versions": catalogued[:12],
                    "source_link": f"https://github.com/{repo}",
                    "limitations": [
                        "This is a family match, not a unique build identifier.",
                        "Catalog complete: " + ("yes" if catalog_complete else "no"),
                    ],
                },
            )
            marker_token = reason.split()[0]
            already = any(marker_token.lower() in str(m).lower() for m in item["matched_markers"])
            if reason not in item["matched_markers"] and not already:
                item["matched_markers"].append(reason)

    matches = sorted(scored.values(), key=lambda row: (row.get("confidence") != "medium", str(row.get("repository") or ""), str(row.get("version") or "")))
    if not matches:
        matches.append(
            {
                "version": None,
                "repository": None,
                "confidence": "low",
                "matched_markers": observed,
                "reason": "Markers were observed, but they did not uniquely match a catalogued version.",
                "limitations": [
                    "Update the GitHub catalog with collect, then re-run analysis.",
                    "Catalog complete: " + ("yes" if catalog_complete else "no"),
                ],
            }
        )
    return matches[:25]


def observed_markers(events: list[dict[str, Any]]) -> list[str]:
    found = []
    for event in events:
        ua = str(event.get("user_agent") or "")
        blob = " ".join(str(event.get(k) or "") for k in ("path", "command", "ssh_banner", "container_name", "file_path", "user", "user_agent", "process", "parent_process"))
        for pattern in (ARTEX_UA, ARTEX_MARKER, INTENT_ID):
            match = pattern.search(ua) or pattern.search(blob)
            if match:
                value = match.group(0)
                if value not in found:
                    found.append(value)
        from artex_detect.engine import ARTEX_COMMAND, ARTEX_PROCESS

        for field in ("process", "parent_process"):
            name = str(event.get(field) or "")
            if name and ARTEX_PROCESS.search(name.replace("\\", "/")) and name not in found:
                found.append(name)
        command = str(event.get("command") or "")
        match = ARTEX_COMMAND.search(command)
        if match and match.group(0).strip() not in found:
            found.append(match.group(0).strip())
    return found


def assess_likelihood(
    alerts: list[dict[str, Any]],
    version_matches: list[dict[str, Any]],
    present_types: set[str],
    community_findings: list[dict[str, Any]] | None = None,
    *,
    sigma_findings: list[dict[str, Any]] | None = None,
    event_count: int = 0,
    unparsed_files: list[dict[str, Any]] | None = None,
    rejected_files: list[dict[str, Any]] | None = None,
    skipped_checks: list[str] | None = None,
    correlation: dict[str, Any] | None = None,
    unparsed_lines: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    rule_ids = {a["rule_id"] for a in alerts}
    community_findings = community_findings or []
    unparsed_files = unparsed_files or []
    rejected_files = rejected_files or []
    skipped_checks = skipped_checks or []
    correlation = correlation or {}
    community_marker = any(
        (item.get("confidence") in {"high", "medium"}) and not item.get("hunt_only")
        for item in community_findings
    )
    sigma_findings = sigma_findings or []
    sigma_marker = any(item.get("raises_verdict") for item in sigma_findings)
    marker = bool(rule_ids & {"ARTEX-M01", "ARTEX-M02", "ARTEX-M03"}) or community_marker or sigma_marker
    behavior = bool(rule_ids & {"ARTEX-B01", "ARTEX-B02", "ARTEX-B03", "ARTEX-B04", "ARTEX-B05", "ARTEX-B06", "ARTEX-B07", "ARTEX-B09"})
    decoy = bool(rule_ids & {"ARTEX-D01", "ARTEX-D02"})
    unparsed_lines = unparsed_lines or []
    incomplete = event_count == 0 or bool(unparsed_files) or bool(rejected_files) or bool(skipped_checks) or bool(unparsed_lines)
    if decoy or (behavior and marker) or "ARTEX-B02" in rule_ids:
        label = "likely"
        confidence = "high" if decoy or "ARTEX-B02" in rule_ids else "medium"
    elif behavior or marker:
        label = "possible"
        confidence = "medium" if marker else "low"
    elif incomplete:
        label = "inconclusive"
        confidence = "low"
    else:
        label = "unlikely_from_uploaded_logs"
        confidence = "low"
    display = {
        "likely": "likely",
        "possible": "possible",
        "inconclusive": "inconclusive",
        "unlikely_from_uploaded_logs": "unlikely from the uploaded logs",
    }[label]
    reasons = []
    if event_count == 0:
        reasons.append("No events were parsed from the uploaded files.")
    if unparsed_files:
        names = ", ".join(str(item.get("filename") or "upload") for item in unparsed_files)
        reasons.append(f"Unparsed files: {names}.")
    if unparsed_lines:
        reasons.append(f"{len(unparsed_lines)} line(s) could not be parsed. The analysis is incomplete.")
    if rejected_files:
        names = ", ".join(str(item.get("filename") or "upload") for item in rejected_files)
        reasons.append(f"Rejected files: {names}. The combined result is partial.")
    if skipped_checks and not alerts:
        reasons.append("Some checks could not run because required log types were missing.")
    if correlation and not correlation.get("correlated") and event_count:
        reasons.extend(correlation.get("notes") or [])
    caveat = "Absence of an alert does not prove ARTEX was not used, especially if key log types were not uploaded."
    if reasons:
        caveat = " ".join(reasons) + " " + caveat
    return {
        "label": label,
        "display": display,
        "caveat": caveat,
        "confidence": confidence,
        "marker_alerts": marker,
        "behavioral_alerts": behavior,
        "decoy_alerts": decoy,
        "log_types_used": sorted(t for t in present_types if t),
        "version_match_count": len([m for m in version_matches if m.get("repository")]),
        "community_finding_count": len(community_findings),
        "sigma_finding_count": len(sigma_findings),
        "infrastructure_raises_verdict": False,
        "incomplete_assessment": incomplete,
        "unparsed_file_count": len(unparsed_files),
    }


def _merge_community_version_links(
    version_matches: list[dict[str, Any]],
    community_findings: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    matches = list(version_matches)
    for finding in community_findings:
        for link in finding.get("version_links") or []:
            if not link.get("repository"):
                continue
            matches.append(
                {
                    "repository": link.get("repository"),
                    "version": link.get("version"),
                    "commit": link.get("commit"),
                    "confidence": link.get("confidence") or "low",
                    "matched_markers": [finding.get("value")],
                    "reason": "Community collection version link",
                    "source_link": link.get("source_link"),
                    "limitations": list(link.get("limitations") or [])
                    + [
                        "This version link comes from the community collection and is shown only because the source text supports it.",
                        link.get("evidence") or "",
                    ],
                    "community_collection": "dale-sapalonah/artex-threat-intel",
                }
            )
    return matches


def containment_order(alerts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    ordered = []
    seen = set()
    priority = ["ARTEX-D01", "ARTEX-D02", "ARTEX-B02", "ARTEX-B04", "ARTEX-B05", "ARTEX-B07", "ARTEX-B01", "ARTEX-B06", "ARTEX-M01", "ARTEX-M02", "ARTEX-B03", "ARTEX-B09", "ARTEX-B08", "ARTEX-M03"]
    by_id = {a["rule_id"]: a for a in alerts}
    for rule_id in priority:
        alert = by_id.get(rule_id)
        if not alert or rule_id in seen:
            continue
        seen.add(rule_id)
        ordered.append(
            {
                "rule_id": rule_id,
                "title": alert.get("title"),
                "severity": alert.get("severity"),
                "first_actions": (alert.get("containment") or [])[:3],
                "authorized_testing": alert.get("authorized_testing"),
            }
        )
    return ordered


def collect_evidence(alerts: list[dict[str, Any]], events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    evidence = []
    for alert in alerts:
        evidence.append(
            {
                "rule_id": alert["rule_id"],
                "source": alert.get("source"),
                "first_seen": alert.get("first_seen"),
                "last_seen": alert.get("last_seen"),
                "details": alert.get("evidence") or [],
            }
        )
    counts = Counter(str(e.get("event_type") or "unknown") for e in events)
    evidence.append({"rule_id": "summary", "details": [f"{k}={v}" for k, v in sorted(counts.items())]})
    return evidence
