"""Import offensive.agency feeds and match them locally. Never calls /lookup."""

from __future__ import annotations

import json
import shutil
import tempfile
import zipfile
from datetime import datetime, timedelta, timezone
from io import BytesIO
from pathlib import Path
from typing import Any, Callable
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen

from artex_detect.sigma_exec import build_inventory, inventory_path, sigma_dir


SOURCE_NAME = "offensive.agency"
SOURCE_URL = "https://www.offensive.agency"
API_BASE = "https://www.offensive.agency/api/v1"
RULES_URL = "https://www.offensive.agency/rules/offensive-agency-rules.zip"
LICENSE_NAME = "CC BY 4.0"
LICENSE_URL = "https://creativecommons.org/licenses/by/4.0/"
ATTRIBUTION = "offensive.agency, data by ONYPHE"
ALLOWED_HOSTS = {"www.offensive.agency", "offensive.agency"}
USER_AGENT = "artex-detection-pack/0.1 (local defensive import; no log upload)"
TIME_GRACE_DAYS = 7

FetchResult = tuple[int, dict[str, str], bytes]
Fetcher = Callable[[str, dict[str, str]], FetchResult]


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def catalog_path(root: Path) -> Path:
    return root / "data" / "offensive_agency.json"


def hosts_path(root: Path) -> Path:
    return root / "data" / "offensive_agency_hosts.json"


def domains_path(root: Path) -> Path:
    return root / "data" / "offensive_agency_domains.json"


def _read_json(path: Path, default: Any) -> Any:
    if not path.exists():
        return default
    return json.loads(path.read_text(encoding="utf-8"))


def default_fetcher(url: str, headers: dict[str, str]) -> FetchResult:
    parsed = urlparse(url)
    if parsed.scheme != "https" or parsed.hostname not in ALLOWED_HOSTS:
        raise RuntimeError(f"Refusing to download from {url}")
    if "/lookup" in parsed.path:
        raise RuntimeError("The pack never calls the offensive.agency lookup endpoint.")
    request = Request(url, headers={"User-Agent": USER_AGENT, **headers}, method="GET")
    try:
        with urlopen(request, timeout=120) as response:
            body = response.read()
            header_map = {key.lower(): value for key, value in response.headers.items()}
            return int(response.status), header_map, body
    except HTTPError as exc:
        body = exc.read() if exc.fp else b""
        header_map = {key.lower(): value for key, value in (exc.headers.items() if exc.headers else [])}
        if exc.code == 304:
            return 304, header_map, body
        raise RuntimeError(f"offensive.agency download failed for {url}: HTTP {exc.code}") from exc
    except URLError as exc:
        raise RuntimeError(f"offensive.agency download failed for {url}: {exc.reason}") from exc


def _download(fetcher: Fetcher, url: str, etag: str | None) -> tuple[str, dict[str, str], bytes]:
    headers = {}
    if etag:
        headers["If-None-Match"] = etag
    status, response_headers, body = fetcher(url, headers)
    if status == 304:
        return "unchanged", response_headers, b""
    if status != 200 or not body:
        raise RuntimeError(f"offensive.agency download returned HTTP {status} for {url}")
    return "downloaded", response_headers, body


def _agent_rows(raw: Any, names: dict[str, str]) -> list[dict[str, str]]:
    rows = []
    if isinstance(raw, dict):
        items = [{"slug": slug, "level": level} for slug, level in raw.items()]
    elif isinstance(raw, list):
        items = raw
    else:
        items = []
    for item in items:
        if not isinstance(item, dict):
            continue
        slug = str(item.get("slug") or "")
        if not slug:
            continue
        name = str(item.get("name") or names.get(slug) or slug)
        names.setdefault(slug, name)
        rows.append({"slug": slug, "name": name, "level": str(item.get("level") or "probable")})
    return rows


def compact_hosts(ndjson: str) -> tuple[dict[str, Any], dict[str, str]]:
    hosts: dict[str, Any] = {}
    names: dict[str, str] = {}
    for line in ndjson.splitlines():
        line = line.strip()
        if not line:
            continue
        row = json.loads(line)
        ip = str(row.get("ip") or "")
        if not ip:
            continue
        network = row.get("network") or {}
        hosts[ip] = {
            "agents": _agent_rows(row.get("agents"), names),
            "first_seen": row.get("first_seen"),
            "last_seen": row.get("last_seen"),
            "kind": network.get("kind"),
            "active": bool(row.get("active")),
            "domains": list(row.get("domains") or []),
            "warninglists": [
                item.get("name") if isinstance(item, dict) else str(item)
                for item in (row.get("warninglists") or [])
            ],
        }
    return hosts, names


def compact_domains(payload: dict[str, Any], names: dict[str, str]) -> dict[str, Any]:
    domains: dict[str, Any] = {}
    for row in payload.get("data") or []:
        name = str(row.get("name") or "").lower().rstrip(".")
        if not name:
            continue
        domains[name] = {
            "agents": _agent_rows(row.get("agents"), names),
            "behind_cdn": bool(row.get("behind_cdn")),
            "first_seen": row.get("first_seen"),
            "last_seen": row.get("last_seen"),
            "active": bool(row.get("active")),
            "ips": list(row.get("ips") or []),
        }
    return domains


def _safe_extract_sigma(blob: bytes, dest: Path) -> int:
    dest.mkdir(parents=True, exist_ok=True)
    count = 0
    with zipfile.ZipFile(BytesIO(blob)) as archive:
        for info in archive.infolist():
            name = info.filename.replace("\\", "/")
            if name.endswith("/") or not name.endswith(".yml"):
                continue
            if "/sigma/" not in f"/{name}" and not name.startswith("sigma/"):
                continue
            filename = Path(name).name
            if not filename or filename != Path(filename).name or ".." in name:
                raise RuntimeError(f"Unsafe path in rules zip: {name}")
            target = dest / filename
            target.write_bytes(archive.read(info))
            count += 1
    if count < 1:
        raise RuntimeError("The offensive.agency rules zip contained no Sigma YAML files.")
    return count


def _write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _previous(root: Path) -> dict[str, Any]:
    return _read_json(catalog_path(root), {})


def refresh_offensive_agency(
    root: Path,
    *,
    fetcher: Fetcher | None = None,
    incremental: bool = True,
) -> dict[str, Any]:
    """Download feeds and rules, then replace local copies only after validation."""
    fetcher = fetcher or default_fetcher
    previous = _previous(root)
    etags = dict(previous.get("etags") or {}) if incremental else {}
    staging = Path(tempfile.mkdtemp(prefix="oa-import-"))
    try:
        status_state, status_headers, status_body = _download(fetcher, f"{API_BASE}/status", None)
        status_doc = json.loads(status_body.decode("utf-8"))
        names: dict[str, str] = {}

        hosts_state, hosts_headers, hosts_body = _download(
            fetcher,
            f"{API_BASE}/feeds/hosts.ndjson?scope=all",
            etags.get("hosts") if incremental else None,
        )
        if hosts_state == "unchanged" and hosts_path(root).exists():
            hosts = _read_json(hosts_path(root), {}).get("hosts") or {}
            for row in hosts.values():
                for agent in row.get("agents") or []:
                    if agent.get("slug") and agent.get("name"):
                        names[agent["slug"]] = agent["name"]
        else:
            hosts, names = compact_hosts(hosts_body.decode("utf-8"))
            if len(hosts) < 1:
                raise RuntimeError("The offensive.agency host feed was empty.")

        domains_state, domains_headers, domains_body = _download(
            fetcher,
            f"{API_BASE}/domains?scope=all&limit=10000",
            etags.get("domains") if incremental else None,
        )
        if domains_state == "unchanged" and domains_path(root).exists():
            domains = _read_json(domains_path(root), {}).get("domains") or {}
        else:
            domains_doc = json.loads(domains_body.decode("utf-8"))
            domains = compact_domains(domains_doc, names)
            next_url = ((domains_doc.get("meta") or {}).get("next"))
            while next_url:
                if next_url.startswith("/"):
                    next_url = "https://www.offensive.agency" + next_url
                _, _, page_body = _download(fetcher, next_url, None)
                page = json.loads(page_body.decode("utf-8"))
                domains.update(compact_domains(page, names))
                next_url = (page.get("meta") or {}).get("next")
            if len(domains) < 1:
                raise RuntimeError("The offensive.agency domain list was empty.")

        rules_state, rules_headers, rules_body = _download(
            fetcher,
            RULES_URL,
            etags.get("rules") if incremental else None,
        )
        staged_sigma = staging / "sigma"
        if rules_state == "unchanged" and sigma_dir(root).exists() and any(sigma_dir(root).glob("*.yml")):
            shutil.copytree(sigma_dir(root), staged_sigma)
            rule_count = len(list(staged_sigma.glob("*.yml")))
        else:
            rule_count = _safe_extract_sigma(rules_body, staged_sigma)
        previous_count = int((previous.get("sigma_count") or 0))
        if previous_count and rule_count < max(1, previous_count // 2):
            raise RuntimeError("The offensive.agency rules download looked partial. Previous rules were kept.")

        staged_root = staging / "pack"
        (staged_root / "detections" / "offensive-agency" / "sigma").mkdir(parents=True)
        for path in staged_sigma.glob("*.yml"):
            shutil.copy2(path, staged_root / "detections" / "offensive-agency" / "sigma" / path.name)
        inventory = build_inventory(staged_root)
        meta = status_doc.get("meta") or {}
        data = status_doc.get("data") or {}
        catalog = {
            "source": SOURCE_NAME,
            "source_url": SOURCE_URL,
            "api": "https://www.offensive.agency/api",
            "license": LICENSE_NAME,
            "license_url": LICENSE_URL,
            "attribution": ATTRIBUTION,
            "credit": meta.get("attribution") or "Data by ONYPHE (https://www.onyphe.io), published by offensive.agency.",
            "imported_at": utc_now(),
            "ref_day": data.get("ref_day") or meta.get("ref_day"),
            "last_collection": data.get("last_collection"),
            "hosts_total": len(hosts),
            "domains_total": len(domains),
            "sigma_count": rule_count,
            "sigma_counts": inventory.get("counts"),
            "etags": {
                "status": status_headers.get("etag"),
                "hosts": hosts_headers.get("etag") or etags.get("hosts"),
                "domains": domains_headers.get("etag") or etags.get("domains"),
                "rules": rules_headers.get("etag") or etags.get("rules"),
            },
            "refresh": {
                "status": "updated",
                "hosts": hosts_state,
                "domains": domains_state,
                "rules": rules_state,
            },
            "privacy": "Feeds are downloaded and matched locally. Log IPs and domains are never sent to offensive.agency.",
            "lookup_used": False,
            "note": (
                "A listed IP or domain is exposed agent infrastructure. It can belong to a researcher, "
                "an authorized red team, or an attacker. A match is context, not proof of an attack."
            ),
        }
        _write_json(staging / "offensive_agency.json", catalog)
        _write_json(staging / "offensive_agency_hosts.json", {"hosts": hosts})
        _write_json(staging / "offensive_agency_domains.json", {"domains": domains})
        _write_json(staging / "offensive_agency_sigma.json", inventory)
        (staging / "ATTRIBUTION.md").write_text(
            "\n".join(
                [
                    "# offensive.agency attribution",
                    "",
                    f"Source: {SOURCE_URL}",
                    f"API: https://www.offensive.agency/api",
                    f"Rules: {RULES_URL}",
                    f"License: {LICENSE_NAME} ({LICENSE_URL})",
                    f"Credit: {ATTRIBUTION}",
                    "",
                    "Host and domain lists are exposed-console observations derived from ONYPHE and published by offensive.agency.",
                    "Sigma rules are copied unchanged from the published rules zip.",
                    "The tracker source code is AGPL-3.0-or-later and is not copied into this pack.",
                    "Athar console fingerprints are not imported. They identify exposed consoles, not log markers.",
                    "",
                ]
            ),
            encoding="utf-8",
        )

        # Swap only after every artifact validated.
        data_dir = root / "data"
        data_dir.mkdir(parents=True, exist_ok=True)
        target_sigma = sigma_dir(root)
        if target_sigma.exists():
            shutil.rmtree(target_sigma)
        target_sigma.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(staged_root / "detections" / "offensive-agency" / "sigma", target_sigma)
        shutil.copy2(staging / "ATTRIBUTION.md", target_sigma.parent / "ATTRIBUTION.md")
        shutil.copy2(staging / "offensive_agency.json", catalog_path(root))
        shutil.copy2(staging / "offensive_agency_hosts.json", hosts_path(root))
        shutil.copy2(staging / "offensive_agency_domains.json", domains_path(root))
        shutil.copy2(staging / "offensive_agency_sigma.json", inventory_path(root))
        return catalog
    except Exception as exc:
        kept = _previous(root)
        if kept:
            kept = dict(kept)
            kept["refresh"] = {"status": "failed_kept_previous", "error": str(exc)}
            return kept
        return {
            "source": SOURCE_NAME,
            "refresh": {"status": "failed_kept_previous", "error": str(exc)},
            "hosts_total": 0,
            "domains_total": 0,
            "sigma_count": 0,
        }
    finally:
        shutil.rmtree(staging, ignore_errors=True)


def _parse_day(value: Any) -> datetime | None:
    text = str(value or "")
    if not text:
        return None
    try:
        if "T" in text:
            return datetime.fromisoformat(text.replace("Z", "+00:00"))
        return datetime.fromisoformat(text).replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _time_status(event_ts: Any, first_seen: Any, last_seen: Any) -> dict[str, Any]:
    event_time = _parse_day(event_ts)
    first = _parse_day(first_seen)
    last = _parse_day(last_seen)
    if event_time is None or first is None or last is None:
        return {
            "time_consistent": None,
            "time_note": "The log time or the observation dates were missing, so the time window could not be checked.",
        }
    event_day = event_time.date()
    last_grace = last.date() + timedelta(days=TIME_GRACE_DAYS)
    if event_day < first.date():
        return {
            "time_consistent": False,
            "time_note": (
                f"The log date {event_day.isoformat()} is before first seen {first.date().isoformat()}. "
                "The address may have had a different owner then."
            ),
        }
    if event_day > last_grace:
        return {
            "time_consistent": False,
            "time_note": (
                f"The log date {event_day.isoformat()} is more than {TIME_GRACE_DAYS} days after last seen "
                f"{last.date().isoformat()}. The host may have changed owner. Scans are about weekly, so a short grace is allowed."
            ),
        }
    return {
        "time_consistent": True,
        "time_note": (
            f"The log date {event_day.isoformat()} falls within first seen {first.date().isoformat()} "
            f"and last seen {last.date().isoformat()}, with a {TIME_GRACE_DAYS}-day grace after last seen."
        ),
    }


def _framework_label(agents: list[dict[str, str]]) -> tuple[str, str, str]:
    if not agents:
        return "unknown agent", "probable", "other"
    names = []
    levels = []
    family = "other"
    for agent in agents:
        names.append(agent.get("name") or agent.get("slug") or "unknown")
        levels.append(agent.get("level") or "probable")
        if (agent.get("slug") or "").lower() == "artex" or (agent.get("name") or "").upper() == "ARTEX":
            family = "artex"
    confidence = "confirmed" if "confirmed" in levels else "probable"
    return ", ".join(names), confidence, family


def _headline(family: str, framework: str) -> str:
    if family == "artex":
        return "ARTEX-associated infrastructure seen"
    return f"{framework}-associated infrastructure seen"


def _event_ips(event: dict[str, Any]) -> list[str]:
    values = []
    for key in ("source_ip", "peer_ip", "forwarded_client"):
        value = str(event.get(key) or "").strip()
        if value and value not in values:
            values.append(value)
    return values


def _event_domains(event: dict[str, Any]) -> list[str]:
    values = []
    for key in ("vhost", "host", "cs-host"):
        value = str(event.get(key) or "").strip().lower().rstrip(".")
        if value and value not in values and not value.replace(".", "").isdigit():
            values.append(value)
    return values


def _domain_record(domains: dict[str, Any], name: str) -> tuple[str, dict[str, Any]] | None:
    if name in domains:
        return name, domains[name]
    parts = name.split(".")
    for index in range(1, len(parts) - 1):
        candidate = ".".join(parts[index:])
        if candidate in domains:
            return candidate, domains[candidate]
    return None


def match_infrastructure(root: Path, events: list[dict[str, Any]]) -> dict[str, Any]:
    hosts = (_read_json(hosts_path(root), {}).get("hosts") or {})
    domains = (_read_json(domains_path(root), {}).get("domains") or {})
    catalog = _read_json(catalog_path(root), {})
    grouped: dict[tuple[str, str], dict[str, Any]] = {}
    skipped_cdn = []

    def add(kind: str, value: str, record: dict[str, Any], event: dict[str, Any], extra: dict[str, Any]) -> None:
        key = (kind, value)
        framework, confidence, family = _framework_label(record.get("agents") or [])
        item = grouped.get(key)
        if item is None:
            item = {
                "headline": _headline(family, framework),
                "match_type": kind,
                "value": value,
                "framework": framework,
                "family": family,
                "confidence": confidence,
                "first_seen": record.get("first_seen"),
                "last_seen": record.get("last_seen"),
                "network_kind": record.get("kind"),
                "behind_cdn": record.get("behind_cdn"),
                "active": record.get("active"),
                "event_count": 0,
                "log_first_seen": event.get("ts"),
                "log_last_seen": event.get("ts"),
                "raises_verdict": False,
                "caveat": (
                    "This host or domain was seen exposing an agent console. It could be a researcher, "
                    "an authorized red team, or an attacker. An infrastructure match alone does not raise the ARTEX verdict."
                ),
                "attribution": ATTRIBUTION,
                "license": LICENSE_NAME,
            }
            item.update(extra)
            grouped[key] = item
        item["event_count"] += 1
        item["log_last_seen"] = event.get("ts") or item.get("log_last_seen")
        timing = _time_status(event.get("ts"), record.get("first_seen"), record.get("last_seen"))
        if item.get("time_consistent") is not False:
            item.update(timing)

    for event in events:
        for ip in _event_ips(event):
            record = hosts.get(ip)
            if not record:
                continue
            if str(record.get("kind") or "") == "cdn":
                if ip not in skipped_cdn:
                    skipped_cdn.append(ip)
                continue
            extra = {}
            if str(record.get("kind") or "") == "cloud":
                extra["ownership_note"] = "Cloud addresses can change owner quickly. Compare the log time with first and last seen."
            add("ip", ip, record, event, extra)
        for domain in _event_domains(event):
            found = _domain_record(domains, domain)
            if not found:
                continue
            matched, record = found
            extra = {"observed_name": domain}
            if record.get("behind_cdn"):
                extra["cdn_note"] = "This domain is behind a CDN. The domain match is used because a CDN address is shared."
            add("domain", matched, record, event, extra)

    findings = sorted(grouped.values(), key=lambda item: (item.get("family") != "artex", item.get("match_type") or "", item.get("value") or ""))
    return {
        "source": SOURCE_NAME,
        "source_url": SOURCE_URL,
        "license": catalog.get("license") or LICENSE_NAME,
        "attribution": catalog.get("attribution") or ATTRIBUTION,
        "ref_day": catalog.get("ref_day"),
        "findings": findings,
        "artex_findings": [item for item in findings if item.get("family") == "artex"],
        "other_framework_findings": [item for item in findings if item.get("family") != "artex"],
        "cdn_ips_skipped": skipped_cdn,
        "raises_verdict": False,
        "note": (
            "Console IP and domain matches are contextual enrichment only. CDN addresses are not treated as a match; "
            "the domain is used instead. Log IPs are matched locally and are not sent to a lookup service."
        ),
    }
