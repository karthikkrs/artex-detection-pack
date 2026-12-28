"""Local detection engine that mirrors the pack's Sigma, KQL, and SPL logic.

This engine evaluates normalized JSON events. It does not execute queries in
Microsoft Sentinel or Splunk.
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterable

from artex_detect.alerts import load_alert_catalog
from artex_detect.correlate import correlate_events
from artex_detect.rulespec import (
    ARTEX_COMMAND_RE,
    ARTEX_PROCESS_RE,
    ARTEX_UA_RE,
    B03_MIN_ERROR_RATIO,
    B03_MIN_PATHS,
    B03_MIN_REQUESTS,
    B03_WINDOW_SECONDS,
    B09_MIN_REQUESTS,
    B09_WINDOW_SECONDS,
    PROBE_PATH_RE,
    SECRET_PATH_RE,
    SENSITIVE_PROBE_PATH_RE,
    is_shared_proxy_ip,
)


SECRET_PATH = re.compile(SECRET_PATH_RE, re.I)
NONEXISTENT_PATH = re.compile(PROBE_PATH_RE, re.I)
SENSITIVE_PROBE_PATH = re.compile(SENSITIVE_PROBE_PATH_RE, re.I)
ARTEX_UA = re.compile(ARTEX_UA_RE, re.I)
ARTEX_PROCESS = re.compile(ARTEX_PROCESS_RE, re.I)
ARTEX_COMMAND = re.compile(ARTEX_COMMAND_RE, re.I)
ARTEX_MARKER = re.compile(
    r"(?:ARTEX_OK|ARTEX_WRITE_OK|zz_artex_verify|artex-poc-\d+|websehll|/opt/websehll|SSH-2\.0-ARTEX_probe|__artex_nonexistent_|zz_artx_bogus_|artx-bogus-)",
    re.I,
)
SEQ_QUERY = re.compile(r"(?:^|[?&])(?:q|query|id|search)=([A-Za-z][A-Za-z_-]*)(\d+)(?:&|$)", re.I)
SCRIPT_PATH = re.compile(r"(?i)\.(?:php|phtml|jsp|jspx|aspx|ashx|asp)(?:$|[/?#])")
SCRIPT_UPLOAD = re.compile(
    r"(?i)(?:[?&](?:name|file|filename)=|/)([^/?#\s]+\.(?:php|phtml|jsp|jspx|aspx|ashx|asp))(?:$|[&#\s])"
)
WEBSHELL_CMD = re.compile(r"(?i)[?&](?:cmd|command|c|exec|pass)=")
INTENT_ID = re.compile(r"(?:^|[/\\\s\"'])i\d{3,}[_/\\@]", re.I)
DISCOVERY_CMD = re.compile(r"\b(?:whoami|hostname|id|systeminfo|nltest|uname)\b", re.I)
SHELLS = {"cmd.exe", "powershell.exe", "pwsh", "bash", "sh", "zsh", "cmd", "powershell", "dash"}
WEB_PARENTS = {"w3wp.exe", "httpd", "nginx", "php-fpm", "apache2", "tomcat", "java", "sqlservr.exe", "mysqld"}
WEB_USERS = {"www-data", "apache", "nginx", "http", "www", "apache2"}
WEB_UIDS = {"33", "48"}
WEB_WORKERS = WEB_PARENTS | {"php", "php-fpm", "uwsgi", "gunicorn", "httpd", "nginx"}
PERSIST_ACTIONS = {
    "scheduled_task_create",
    "service_create",
    "user_create",
    "authorized_key_add",
    "container_create",
    "runner_register",
    "role_assign",
    "access_key_create",
    "startup_write",
}
CRED_USE_ACTIONS = {"auth_success", "assume_role", "token_use", "secret_read", "login_success"}
RECON_ACTIONS = {"http_request", "port_scan", "dns_query", "docker_api", "k8s_api"}


def parse_ts(value: str) -> datetime:
    text = str(value or "")
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return datetime(1970, 1, 1, tzinfo=timezone.utc)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


@dataclass
class Alert:
    rule_id: str
    title: str
    severity: str
    sample_id: str
    source: str
    first_seen: str
    last_seen: str
    evidence: list[str] = field(default_factory=list)
    containment: list[str] = field(default_factory=list)
    false_positives: list[str] = field(default_factory=list)
    authorized_testing: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


class DetectionEngine:
    def __init__(self, root: Path, decoy_watchlist: dict | None = None):
        self.root = root
        self.catalog = load_alert_catalog(root)
        self.decoys = decoy_watchlist or {"credentials": [], "files": [], "users": []}

    def evaluate_samples(self, samples: Iterable[dict]) -> list[Alert]:
        alerts: list[Alert] = []
        for sample in samples:
            alerts.extend(self.evaluate_sample(sample))
        return alerts

    def evaluate_sample(self, sample: dict) -> list[Alert]:
        events = sorted(sample.get("events") or [], key=lambda e: e.get("ts") or "")
        events, _correlation = correlate_events(events)
        sample_id = sample.get("id") or "unknown"
        found: dict[str, Alert] = {}

        self._marker_rules(sample_id, events, found)
        self._decoy_rules(sample_id, events, found)
        self._header_mismatch(sample_id, events, found)
        self._baseline_then_secret(sample_id, events, found)
        self._http_burst(sample_id, events, found)
        self._sequential_scan(sample_id, events, found)
        self._web_shell(sample_id, events, found)
        self._docker_sequence(sample_id, events, found)
        self._secret_sweep(sample_id, events, found)
        self._cred_then_privilege(sample_id, events, found)
        self._recon_cred_persist(sample_id, events, found)
        return list(found.values())

    def _emit(self, found: dict[str, Alert], rule_id: str, sample_id: str, source: str, events: list[dict], evidence: list[str]) -> None:
        if rule_id in found:
            for item in evidence:
                if item not in found[rule_id].evidence:
                    found[rule_id].evidence.append(item)
            found[rule_id].last_seen = events[-1]["ts"] if events else found[rule_id].last_seen
            return
        meta = self.catalog.get(rule_id) or {}
        times = [e["ts"] for e in events if e.get("ts")]
        found[rule_id] = Alert(
            rule_id=rule_id,
            title=meta.get("title") or rule_id,
            severity=meta.get("severity") or "medium",
            sample_id=sample_id,
            source=source,
            first_seen=times[0] if times else "",
            last_seen=times[-1] if times else "",
            evidence=evidence,
            containment=list(meta.get("containment") or []),
            false_positives=list(meta.get("false_positives") or []),
            authorized_testing=meta.get("authorized_testing") or "",
        )

    def _by_source(self, events: list[dict]) -> dict[str, list[dict]]:
        grouped: dict[str, list[dict]] = defaultdict(list)
        for event in events:
            ip = str(event.get("source_ip") or "")
            if is_shared_proxy_ip(ip):
                source = "|".join(
                    [
                        str(event.get("source_file") or "upload"),
                        ip,
                        str(event.get("user_agent") or event.get("user") or event.get("host") or ""),
                    ]
                )
            else:
                source = (
                    event.get("correlation_id")
                    or event.get("source_ip")
                    or event.get("host")
                    or event.get("user")
                    or "unknown"
                )
            grouped[str(source)].append(event)
        return grouped

    def _is_probe(self, event: dict) -> bool:
        if event.get("event_type") != "http":
            return False
        path = str(event.get("path") or "")
        if NONEXISTENT_PATH.search(path):
            return True
        return event.get("status") == 404 and bool(SENSITIVE_PROBE_PATH.search(path))

    def _is_suspicious_recon(self, event: dict) -> bool:
        if self._is_probe(event):
            return True
        if event.get("event_type") in {"docker", "k8s", "scan"}:
            return True
        if event.get("action") in RECON_ACTIONS:
            return True
        if SECRET_PATH.search(str(event.get("path") or "")):
            return True
        return False

    def _marker_rules(self, sample_id: str, events: list[dict], found: dict[str, Alert]) -> None:
        for event in events:
            ua = event.get("user_agent") or ""
            blob = " ".join(
                str(event.get(k) or "")
                for k in ("path", "command", "ssh_banner", "container_name", "file_path", "user")
            )
            source = event.get("source_ip") or event.get("host") or "unknown"
            if ua and ARTEX_UA.search(ua) and "artex-detector" not in ua.lower():
                self._emit(found, "ARTEX-M01", sample_id, source, [event], [f"user_agent={ua}"])
            process_hit = self._artex_process_marker(event)
            if ARTEX_MARKER.search(blob) or process_hit:
                evidence = process_hit or blob[:200]
                self._emit(found, "ARTEX-M02", sample_id, source, [event], [evidence])
            if INTENT_ID.search(blob):
                self._emit(found, "ARTEX-M03", sample_id, source, [event], [blob[:200]])

    def _decoy_rules(self, sample_id: str, events: list[dict], found: dict[str, Alert]) -> None:
        decoy_users = {u.lower() for u in self.decoys.get("users") or []}
        decoy_creds = {c.lower() for c in self.decoys.get("credentials") or []}
        decoy_files = [f.lower() for f in self.decoys.get("files") or []]
        for event in events:
            source = event.get("source_ip") or event.get("host") or "unknown"
            user = str(event.get("user") or "").lower()
            cred = str(event.get("credential_id") or "").lower()
            path = str(event.get("path") or event.get("file_path") or "").lower()
            if user in decoy_users or cred in decoy_creds or event.get("decoy_credential"):
                if event.get("action") in CRED_USE_ACTIONS or event.get("event_type") in {"auth", "cloud"}:
                    self._emit(found, "ARTEX-D01", sample_id, source, [event], [f"decoy identity {user or cred}"])
            if any(path.endswith(item) or item in path for item in decoy_files) or event.get("decoy_file"):
                self._emit(found, "ARTEX-D02", sample_id, source, [event], [f"decoy file {path}"])

    def _header_mismatch(self, sample_id: str, events: list[dict], found: dict[str, Alert]) -> None:
        for event in events:
            ua = (event.get("user_agent") or "").strip()
            accept = (event.get("accept_encoding") or "").lower()
            source = event.get("source_ip") or "unknown"
            if ua.startswith("Docker-Client/") and "zstd" in accept:
                self._emit(found, "ARTEX-B08", sample_id, source, [event], ["Docker-Client with zstd"])
            if ua.lower().startswith("curl/") and "identity" in accept:
                self._emit(found, "ARTEX-B08", sample_id, source, [event], ["curl UA with Accept-Encoding identity"])

    def _baseline_then_secret(self, sample_id: str, events: list[dict], found: dict[str, Alert]) -> None:
        for source, group in self._by_source(events).items():
            probes = [e for e in group if self._is_probe(e)]
            secrets = [e for e in group if SECRET_PATH.search(e.get("path") or "")]
            for probe in probes:
                t0 = parse_ts(probe["ts"])
                later = [
                    secret
                    for secret in secrets
                    if secret is not probe
                    and not self._same_http_event(probe, secret)
                    and t0 <= parse_ts(secret["ts"]) <= t0 + timedelta(hours=1)
                ]
                if later:
                    self._emit(
                        found,
                        "ARTEX-B01",
                        sample_id,
                        source,
                        [probe, later[0]],
                        [f"probe {probe.get('path')}", f"secret {later[0].get('path')}"],
                    )
                    break

    def _http_burst(self, sample_id: str, events: list[dict], found: dict[str, Alert]) -> None:
        for source, group in self._by_source(events).items():
            http = [e for e in group if e.get("event_type") == "http"]
            if len(http) < B03_MIN_REQUESTS:
                continue
            end = 0
            for i, start in enumerate(http):
                t0 = parse_ts(start["ts"])
                if end < i:
                    end = i
                limit = t0 + timedelta(seconds=B03_WINDOW_SECONDS)
                while end < len(http) and parse_ts(http[end]["ts"]) <= limit:
                    end += 1
                window = http[i:end]
                if len(window) < B03_MIN_REQUESTS:
                    continue
                errors = [e for e in window if int(e.get("status") or 0) >= 400]
                paths = {e.get("path") for e in window}
                if len(errors) / len(window) >= B03_MIN_ERROR_RATIO and len(paths) >= B03_MIN_PATHS:
                    self._emit(
                        found,
                        "ARTEX-B03",
                        sample_id,
                        source,
                        window,
                        [f"{len(window)} requests/60s", f"{len(errors)} errors", f"{len(paths)} paths"],
                    )
                    break

    def _sequential_scan(self, sample_id: str, events: list[dict], found: dict[str, Alert]) -> None:
        for source, group in self._by_source(events).items():
            http = [e for e in group if e.get("event_type") == "http"]
            buckets: dict[tuple[str, str, str], list[tuple[int, dict]]] = defaultdict(list)
            for event in http:
                path = str(event.get("path") or "")
                stem, _, query = path.partition("?")
                match = SEQ_QUERY.search(query)
                if not match:
                    continue
                buckets[(stem, match.group(1).lower(), event.get("user_agent") or "")].append((int(match.group(2)), event))
            for (stem, prefix, _ua), rows in buckets.items():
                rows.sort(key=lambda item: parse_ts(item[1]["ts"]))
                for index, (start_num, start_event) in enumerate(rows):
                    t0 = parse_ts(start_event["ts"])
                    window = [
                        item
                        for item in rows[index:]
                        if parse_ts(item[1]["ts"]) <= t0 + timedelta(seconds=B09_WINDOW_SECONDS)
                    ]
                    numbers = []
                    matched = []
                    for number, event in window:
                        if numbers and number <= numbers[-1]:
                            continue
                        numbers.append(number)
                        matched.append(event)
                    if len(numbers) >= B09_MIN_REQUESTS and numbers[-1] - numbers[0] >= B09_MIN_REQUESTS - 1:
                        self._emit(
                            found,
                            "ARTEX-B09",
                            sample_id,
                            source,
                            matched,
                            [f"sequential query {prefix}{numbers[0]}..{prefix}{numbers[-1]}", f"{len(numbers)} requests", stem],
                        )
                        break

    def _web_shell(self, sample_id: str, events: list[dict], found: dict[str, Alert]) -> None:
        for source, group in self._by_source(events).items():
            procs = [e for e in group if e.get("event_type") == "process"]
            for event in procs:
                parent = str(event.get("parent_process") or "").lower()
                child = str(event.get("process") or "").lower()
                cmd = str(event.get("command") or "")
                if self._web_account_command(event):
                    self._emit(
                        found,
                        "ARTEX-B04",
                        sample_id,
                        source,
                        [event],
                        [f"web account {event.get('user') or event.get('uid')}", f"command {cmd or child}"],
                    )
                    break
                if parent in WEB_PARENTS and child in SHELLS:
                    follow = [
                        e
                        for e in procs
                        if parse_ts(event["ts"]) <= parse_ts(e["ts"]) <= parse_ts(event["ts"]) + timedelta(minutes=10)
                        and DISCOVERY_CMD.search(str(e.get("command") or ""))
                    ]
                    if follow or DISCOVERY_CMD.search(cmd):
                        self._emit(found, "ARTEX-B04", sample_id, source, [event] + follow[:1], [f"{parent}->{child}", cmd or follow[0].get("command")])
                        break
            http = [e for e in group if e.get("event_type") == "http"]
            uploaded: dict[str, dict] = {}
            for event in http:
                path = str(event.get("path") or "")
                method = str(event.get("method") or "").upper()
                if method in {"POST", "PUT"}:
                    match = SCRIPT_UPLOAD.search(path)
                    if match:
                        uploaded[match.group(1).lower()] = event
                if SCRIPT_PATH.search(path) and WEBSHELL_CMD.search(path):
                    name = path.split("?", 1)[0].rstrip("/").split("/")[-1].lower()
                    prior = uploaded.get(name)
                    if prior and parse_ts(prior["ts"]) <= parse_ts(event["ts"]):
                        self._emit(
                            found,
                            "ARTEX-B04",
                            sample_id,
                            source,
                            [prior, event],
                            [f"uploaded {name}", f"command request {path}"],
                        )
                        break
                    self._emit(
                        found,
                        "ARTEX-B04",
                        sample_id,
                        source,
                        [event],
                        [f"script command request {path}"],
                    )
                    break

    def _web_account_command(self, event: dict) -> bool:
        user = str(event.get("user") or "").lower()
        uid = str(event.get("uid") or "")
        if uid:
            if uid not in WEB_UIDS:
                return False
        elif user not in WEB_USERS:
            return False
        child = str(event.get("process") or "").lower()
        cmd = str(event.get("command") or "")
        if child in WEB_WORKERS:
            return False
        return child in SHELLS or bool(DISCOVERY_CMD.search(cmd) or DISCOVERY_CMD.search(child))

    def _same_http_event(self, left: dict, right: dict) -> bool:
        return (
            left.get("ts") == right.get("ts")
            and left.get("path") == right.get("path")
            and left.get("status") == right.get("status")
            and left.get("source_ip") == right.get("source_ip")
            and left.get("source_file") == right.get("source_file")
            and left.get("method") == right.get("method")
        )

    def _artex_process_marker(self, event: dict) -> str:
        if event.get("event_type") != "process":
            return ""
        for field in ("process", "parent_process"):
            name = str(event.get(field) or "")
            if ARTEX_PROCESS.search(name.replace("\\", "/")):
                return f"{field}={name}"
        command = str(event.get("command") or "")
        if ARTEX_COMMAND.search(command):
            return f"command={command[:160]}"
        return ""

    def _docker_sequence(self, sample_id: str, events: list[dict], found: dict[str, Alert]) -> None:
        for source, group in self._by_source(events).items():
            docker = [e for e in group if e.get("event_type") == "docker" or (e.get("path") or "").startswith("/containers") or (e.get("path") or "") in {"/version", "/info", "/images/json"}]
            enum = [e for e in docker if (e.get("path") or "") in {"/version", "/info", "/containers/json", "/images/json"} or e.get("action") == "docker_enum"]
            risky = [
                e
                for e in docker
                if e.get("action") == "container_create" and e.get("privileged") and e.get("host_mount")
            ]
            if enum and risky and parse_ts(enum[0]["ts"]) <= parse_ts(risky[0]["ts"]):
                self._emit(found, "ARTEX-B05", sample_id, source, [enum[0], risky[0]], ["docker enum", "privileged host mount"])

    def _secret_sweep(self, sample_id: str, events: list[dict], found: dict[str, Alert]) -> None:
        for source, group in self._by_source(events).items():
            kinds = set()
            matched = []
            for event in group:
                path = event.get("path") or event.get("file_path") or ""
                if SECRET_PATH.search(path) or event.get("action") == "secret_read":
                    kinds.add(self._secret_kind(path or event.get("secret_kind") or "secret"))
                    matched.append(event)
            if len(kinds) >= 3:
                self._emit(found, "ARTEX-B06", sample_id, source, matched, [f"secret kinds: {sorted(kinds)}"])

    def _secret_kind(self, path: str) -> str:
        lower = path.lower()
        for token in ("aws", "id_rsa", ".env", "wp-config", ".git", "appsettings", "web.config", "credentials"):
            if token in lower:
                return token
        return lower or "secret"

    def _cred_then_privilege(self, sample_id: str, events: list[dict], found: dict[str, Alert]) -> None:
        by_user: dict[str, list[dict]] = defaultdict(list)
        for event in events:
            if event.get("user"):
                by_user[str(event["user"])].append(event)
        for user, group in by_user.items():
            creds = [e for e in group if e.get("action") in CRED_USE_ACTIONS]
            privs = [e for e in group if e.get("action") in {"role_assign", "access_key_create", "user_create"}]
            if creds and privs and parse_ts(creds[0]["ts"]) <= parse_ts(privs[0]["ts"]) <= parse_ts(creds[0]["ts"]) + timedelta(hours=1):
                source = creds[0].get("source_ip") or user
                self._emit(found, "ARTEX-B07", sample_id, source, [creds[0], privs[0]], [f"user {user}", privs[0].get("action")])

    def _recon_cred_persist(self, sample_id: str, events: list[dict], found: dict[str, Alert]) -> None:
        for source, group in self._by_source(events).items():
            recon = [e for e in group if self._is_suspicious_recon(e)]
            http_404s = [e for e in group if e.get("event_type") == "http" and int(e.get("status") or 0) == 404]
            if len({e.get("path") for e in http_404s}) >= 3:
                recon.extend(http_404s)
            creds = [e for e in group if e.get("action") in CRED_USE_ACTIONS or SECRET_PATH.search(e.get("path") or "")]
            persist = [e for e in group if e.get("action") in PERSIST_ACTIONS]
            if not (recon and creds and persist):
                continue
            t_recon = parse_ts(recon[0]["ts"])
            cred_after = [e for e in creds if parse_ts(e["ts"]) >= t_recon]
            if not cred_after:
                continue
            t_cred = parse_ts(cred_after[0]["ts"])
            persist_after = [e for e in persist if t_cred <= parse_ts(e["ts"]) <= t_recon + timedelta(hours=24)]
            if persist_after:
                self._emit(
                    found,
                    "ARTEX-B02",
                    sample_id,
                    source,
                    [recon[0], cred_after[0], persist_after[0]],
                    ["recon", cred_after[0].get("action") or cred_after[0].get("path"), persist_after[0].get("action")],
                )
