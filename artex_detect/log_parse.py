"""Parse uploaded defender logs into the local engine event schema. Local only."""

from __future__ import annotations

import csv
import io
import json
import re
from datetime import datetime, timezone
from typing import Any
from urllib.parse import unquote


COMBINED = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] "(?P<method>\S+) (?P<path>\S+)(?: \S+)?" (?P<status>\d{3}) \S+ "(?P<referer>[^"]*)" "(?P<ua>[^"]*)"(?: "(?P<extra>[^"]*)")?'
)
COMMON = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] "(?P<method>\S+) (?P<path>\S+)(?: \S+)?" (?P<status>\d{3}) \S+'
)
AUTH_STAMP = (
    r"(?:(?P<mon>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})"
    r"|(?P<iso>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?))"
)
AUTH_ACCEPTED = re.compile(
    rf"^{AUTH_STAMP}\s+(?P<host>\S+)\s+sshd(?:-session)?\[\d+\]:\s+Accepted \S+ for (?P<user>\S+) from (?P<ip>\S+)",
    re.I,
)
AUTH_FAILED = re.compile(
    rf"^{AUTH_STAMP}\s+(?P<host>\S+)\s+sshd(?:-session)?\[\d+\]:\s+Failed \S+ for (?:invalid user\s+)?(?P<user>\S+) from (?P<ip>\S+)",
    re.I,
)
AUTH_INVALID_USER = re.compile(
    rf"^{AUTH_STAMP}\s+(?P<host>\S+)\s+sshd(?:-session)?\[\d+\]:\s+Invalid user\s+(?P<user>\S+)\s+from (?P<ip>\S+)",
    re.I,
)
AUTH_PAM_FAILURE = re.compile(
    rf"^{AUTH_STAMP}\s+(?P<host>\S+)\s+sshd(?:-session)?\(pam_unix\)\[\d+\]:\s+authentication failure;(?P<rest>.*)$",
    re.I,
)
PAM_RHOST = re.compile(r"\brhost=(?P<rhost>\S*)", re.I)
PAM_USER = re.compile(r"\buser=(?P<user>\S+)", re.I)
SYSLOG_LINE = re.compile(
    rf"^{AUTH_STAMP}\s+(?P<host>\S+)\s+\S+"
)
CLIENT_IP = re.compile(r"^(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]+)$")
WINDOWS_EVENT_IDS = {"4624": "auth_success", "4625": "auth_failure"}
SSH_BANNER = re.compile(r"(SSH-2\.0-[^\s]+)")
SYSLOG_HOST = re.compile(
    rf"^{AUTH_STAMP}\s+(?P<host>\S+)\s+"
)
FROM_IP = re.compile(r"from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})")
AUDIT_TS = re.compile(r"msg=audit\((?P<epoch>\d+)(?:\.\d+)?:")
AUDIT_CMD = re.compile(r'exe="(?P<exe>[^"]+)".*?(?:cmd|cmdline)=(?P<cmd>"[^"]*"|\S+)|cmd=(?P<cmd2>"[^"]*"|\S+)')
MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}


def parse_upload(
    filename: str,
    text: str,
    declared_type: str | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    name = filename or "upload"
    stripped = text.lstrip()
    events: list[dict[str, Any]] = []
    detected = declared_type or detect_format(name, stripped)
    errors: list[str] = []
    unparsed = False
    unparsed_reason = ""

    if detected == "empty" or not stripped.strip():
        unparsed = True
        unparsed_reason = "The file is empty, so no events could be assessed."
        detected = "empty"
        errors.append(unparsed_reason)
    elif detected == "unsupported_evtx" or name.lower().endswith(".evtx"):
        unparsed = True
        unparsed_reason = "EVTX binary files are not supported. Export Windows Security events to CSV or JSON first."
        detected = "unsupported_evtx"
        errors.append(unparsed_reason)
    else:
        try:
            if detected in {"jsonl", "normalized_jsonl"}:
                events = parse_jsonl(stripped)
            elif detected in {"json", "cloudtrail"}:
                events = parse_json_document(stripped)
            elif detected == "csv":
                events = parse_csv(stripped)
            elif detected == "w3c":
                events = parse_w3c(stripped)
            elif detected == "authlog":
                events = parse_authlog(stripped, now=now)
            elif detected == "auditd":
                events = parse_auditd(stripped)
            elif detected in {"combined", "common", "access"}:
                events = parse_access_log(stripped)
            else:
                for candidate, parser in (
                    ("jsonl", parse_jsonl),
                    ("json", parse_json_document),
                    ("csv", parse_csv),
                    ("w3c", parse_w3c),
                    ("authlog", lambda value: parse_authlog(value, now=now)),
                    ("auditd", parse_auditd),
                    ("combined", parse_access_log),
                ):
                    try:
                        parsed_events = parser(stripped)
                    except Exception:
                        parsed_events = []
                    if parsed_events:
                        events = parsed_events
                        detected = candidate
                        break
        except Exception as exc:  # noqa: BLE001 - report parse failures to the defender
            errors.append(str(exc))
            if not events:
                try:
                    events = parse_access_log(stripped) or parse_authlog(stripped, now=now)
                except Exception:
                    events = []
        if not events:
            unparsed = True
            unparsed_reason = (
                "No events were parsed. The format is unknown or the file does not match a supported log type."
            )
            if detected in {None, "", "unknown"}:
                detected = "unknown"
            errors.append(unparsed_reason)

    for event in events:
        event.setdefault("source_file", name)
        if declared_type and declared_type not in {"auto", "normalized_jsonl"}:
            event.setdefault("log_source", declared_type)
        else:
            event.setdefault("log_source", infer_log_source(event, detected))
    return {
        "filename": name,
        "detected_format": detected,
        "declared_type": declared_type,
        "event_count": len(events),
        "events": events,
        "errors": errors,
        "unparsed": unparsed,
        "unparsed_reason": unparsed_reason,
        "event_types": sorted({str(e.get("event_type") or "unknown") for e in events}),
    }


def detect_format(filename: str, text: str) -> str:
    lower = filename.lower()
    if not text.strip():
        return "empty"
    if lower.endswith(".evtx") or text.startswith("ElfFile"):
        return "unsupported_evtx"
    if lower.endswith(".jsonl") or lower.endswith(".ndjson"):
        return "jsonl"
    if lower.endswith(".json"):
        return "json"
    if lower.endswith(".csv"):
        return "csv"
    if looks_like_json(text):
        return "json" if text.lstrip().startswith("{") or "\n" not in text.strip() else "jsonl"
    first = next((line for line in text.splitlines() if line.strip() and not line.strip().startswith("#")), "")
    if not first:
        first = next((line for line in text.splitlines() if line.strip()), "")
    if first.startswith("#Fields:") or first.startswith("#Software:") or first.startswith("#Version:"):
        return "w3c"
    if (
        "sshd[" in first
        or "sshd-session[" in first
        or "sshd(pam_unix)" in first
        or "Accepted " in first
        or "Failed password" in first
        or "Invalid user" in first
    ):
        return "authlog"
    if "type=EXECVE" in text[:500] or "msg=audit(" in first:
        return "auditd"
    if COMBINED.match(first) or COMMON.match(first):
        return "combined"
    return "unknown"


def parse_jsonl(text: str) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    parsed_any = False
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if not (line.startswith("{") or line.startswith("[")):
            return []
        row = json.loads(line)
        parsed_any = True
        events.extend(normalize_row(row))
    return events if parsed_any else []


def parse_json_document(text: str) -> list[dict[str, Any]]:
    data = json.loads(text)
    if isinstance(data, dict) and "Records" in data:
        events = []
        for row in data.get("Records") or []:
            events.extend(normalize_cloudtrail(row))
        return events
    if isinstance(data, dict) and "events" in data:
        return [normalize_event(item) for item in data.get("events") or []]
    if isinstance(data, dict) and "samples" in data:
        events = []
        for sample in data.get("samples") or []:
            events.extend(normalize_row(sample))
        return events
    if isinstance(data, list):
        events = []
        for row in data:
            events.extend(normalize_row(row))
        return events
    if isinstance(data, dict):
        return normalize_row(data)
    return []


def parse_csv(text: str) -> list[dict[str, Any]]:
    lines = [line for line in text.splitlines() if line.strip() and not line.strip().startswith("#")]
    if not lines or "," not in lines[0]:
        return []
    reader = csv.DictReader(io.StringIO("\n".join(lines)))
    fieldnames = [name.strip().lower() for name in (reader.fieldnames or []) if name]
    known = {
        "ts",
        "timestamp",
        "time",
        "timecreated",
        "event_type",
        "eventid",
        "event_id",
        "path",
        "user_agent",
        "source_ip",
        "ipaddress",
        "user",
        "targetusername",
        "action",
        "command",
        "status",
    }
    if not (set(fieldnames) & known):
        return []
    events = []
    for row in reader:
        events.extend(normalize_row({k.strip(): v for k, v in row.items() if k}))
    return events


def parse_access_log(text: str) -> list[dict[str, Any]]:
    events = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        match = COMBINED.match(line) or COMMON.match(line)
        if not match:
            banner = SSH_BANNER.search(line)
            if banner:
                events.append(
                    {
                        "ts": utc_now(),
                        "event_type": "ssh",
                        "ssh_banner": banner.group(1),
                        "raw": line[:300],
                    }
                )
            continue
        groups = match.groupdict()
        extra = (groups.get("extra") or "").strip()
        event = {
            "ts": parse_access_time(groups["time"]),
            "event_type": "http",
            "source_ip": groups["ip"],
            "peer_ip": groups["ip"],
            "method": groups.get("method"),
            "path": unquote(groups["path"]),
            "status": int(groups["status"]),
            "user_agent": groups.get("ua") or "",
            "referer": groups.get("referer") or "",
        }
        if extra and extra != "-" and looks_like_client_ip(extra.split(",")[0].strip()):
            event["forwarded_client"] = extra.split(",")[0].strip()
        vhost_match = re.search(r'\bvhost="([^"]+)"', line)
        if vhost_match:
            event["vhost"] = vhost_match.group(1)
            event["host"] = vhost_match.group(1)
        events.append(event)
    return events


def apply_forwarded_client(events: list[dict[str, Any]], trust_forwarded: bool) -> list[dict[str, Any]]:
    if not trust_forwarded:
        return events
    trusted = []
    for event in events:
        item = dict(event)
        forwarded = str(item.get("forwarded_client") or "").strip()
        if forwarded and looks_like_client_ip(forwarded):
            item["source_ip"] = forwarded
            item["forwarded_trusted"] = True
        trusted.append(item)
    return trusted


def looks_like_client_ip(value: str) -> bool:
    text = str(value or "").strip()
    if not text or not CLIENT_IP.match(text):
        return False
    if "." in text and ":" not in text:
        parts = text.split(".")
        return len(parts) == 4 and all(part.isdigit() and 0 <= int(part) <= 255 for part in parts)
    return ":" in text


def looks_like_json(text: str) -> bool:
    stripped = text.lstrip()
    if stripped.startswith("{"):
        return True
    if not stripped.startswith("["):
        return False
    rest = stripped[1:].lstrip()
    if not rest or rest[0] in '{["]-0123456789' or rest.startswith(("true", "false", "null", "]")):
        return True
    return False


def parse_w3c(text: str) -> list[dict[str, Any]]:
    fields: list[str] = []
    events = []
    for line in text.splitlines():
        if line.startswith("#Fields:"):
            fields = line.split(":", 1)[1].split()
            continue
        if not line or line.startswith("#"):
            continue
        if not fields:
            continue
        parts = line.split()
        if len(parts) < len(fields):
            continue
        row = dict(zip(fields, parts))
        date = row.get("date") or ""
        time = row.get("time") or "00:00:00"
        ts = f"{date}T{time}Z" if date else utc_now()
        path = row.get("cs-uri-stem") or row.get("cs-uri") or ""
        query = row.get("cs-uri-query")
        if query and query != "-":
            path = f"{path}?{query}"
        events.append(
            {
                "ts": ts,
                "event_type": "http",
                "source_ip": none_dash(row.get("c-ip")),
                "method": none_dash(row.get("cs-method")),
                "path": unquote(path),
                "status": int(row.get("sc-status") or 0),
                "user_agent": unquote(none_dash(row.get("cs(User-Agent)")) or "").replace("+", " "),
                "host": none_dash(row.get("cs-host")),
            }
        )
    return events


def parse_authlog(text: str, now: datetime | None = None) -> list[dict[str, Any]]:
    events = []
    now = now or datetime.now(timezone.utc)
    for line in text.splitlines():
        banner = SSH_BANNER.search(line)
        accepted = AUTH_ACCEPTED.search(line)
        failed = AUTH_FAILED.search(line)
        invalid = AUTH_INVALID_USER.search(line)
        pam = AUTH_PAM_FAILURE.search(line)
        match = accepted or failed or invalid
        host = match.group("host") if match else None
        if accepted:
            events.append(
                {
                    "ts": auth_event_ts(accepted, now),
                    "event_type": "auth",
                    "source_ip": accepted.group("ip"),
                    "host": accepted.group("host"),
                    "user": accepted.group("user"),
                    "action": "auth_success",
                    "raw": line[:300],
                }
            )
        elif failed:
            events.append(
                {
                    "ts": auth_event_ts(failed, now),
                    "event_type": "auth",
                    "source_ip": failed.group("ip"),
                    "host": failed.group("host"),
                    "user": failed.group("user"),
                    "action": "auth_failure",
                    "raw": line[:300],
                }
            )
        elif invalid:
            events.append(
                {
                    "ts": auth_event_ts(invalid, now),
                    "event_type": "auth",
                    "source_ip": invalid.group("ip"),
                    "host": invalid.group("host"),
                    "user": invalid.group("user"),
                    "action": "auth_failure",
                    "raw": line[:300],
                }
            )
        elif pam:
            rest = pam.group("rest") or ""
            rhost_match = PAM_RHOST.search(rest)
            user_match = PAM_USER.search(rest)
            rhost = (rhost_match.group("rhost") if rhost_match else "") or ""
            source_ip = rhost if looks_like_client_ip(rhost) else ""
            events.append(
                {
                    "ts": auth_event_ts(pam, now),
                    "event_type": "auth",
                    "source_ip": source_ip,
                    "host": pam.group("host"),
                    "user": user_match.group("user") if user_match else "",
                    "action": "auth_failure",
                    "rhost": rhost,
                    "raw": line[:300],
                }
            )
            host = pam.group("host")
        if banner:
            prefix = SYSLOG_HOST.search(line)
            banner_host = prefix.group("host") if prefix else host
            ip_match = FROM_IP.search(line)
            events.append(
                {
                    "ts": auth_event_ts(prefix, now) if prefix else (events[-1]["ts"] if events else utc_now()),
                    "event_type": "ssh",
                    "ssh_banner": banner.group(1),
                    "source_ip": match.group("ip") if match else (ip_match.group("ip") if ip_match else None),
                    "host": banner_host,
                    "raw": line[:300],
                }
            )
    return events


def auth_line_is_parsed(line: str) -> bool:
    return bool(
        AUTH_ACCEPTED.search(line)
        or AUTH_FAILED.search(line)
        or AUTH_INVALID_USER.search(line)
        or AUTH_PAM_FAILURE.search(line)
        or SSH_BANNER.search(line)
    )


def classify_log_lines(text: str, kind: str) -> dict[str, int]:
    parsed = 0
    irrelevant = 0
    unrecognized = 0
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if kind == "http_access":
            if COMBINED.match(line) or COMMON.match(line):
                parsed += 1
            else:
                unrecognized += 1
            continue
        if kind == "auth_linux":
            if auth_line_is_parsed(line):
                parsed += 1
            elif SYSLOG_LINE.match(line):
                irrelevant += 1
            else:
                unrecognized += 1
            continue
        if kind in {"auth_windows_csv", "process_windows_csv"}:
            parsed += 1
            continue
        if kind == "process_auditd":
            if "type=EXECVE" in line or "type=SYSCALL" in line:
                parsed += 1
            elif "msg=audit(" in line or line.startswith("type="):
                irrelevant += 1
            else:
                unrecognized += 1
            continue
        unrecognized += 1
    return {
        "parsed_lines": parsed,
        "skipped_irrelevant": irrelevant,
        "skipped_unrecognized": unrecognized,
        "skipped_lines": irrelevant + unrecognized,
    }


def infer_process_action(command: str, process: str = "") -> str:
    blob = f"{process} {command}".lower()
    if "schtasks" in blob and "/create" in blob:
        return "scheduled_task_create"
    if re.search(r"\bsc(?:\.exe)?\s+create\b", blob) or "new-service" in blob:
        return "service_create"
    if re.search(r"\b(?:useradd|adduser)\b", blob) or re.search(r"\bnet(?:\.exe)?\s+user\b.+\s/add\b", blob):
        return "user_create"
    if "authorized_keys" in blob:
        return "authorized_key_add"
    return "process_create"


def parse_auditd(text: str) -> list[dict[str, Any]]:
    events = []
    for line in text.splitlines():
        ts_match = AUDIT_TS.search(line)
        ts = datetime.fromtimestamp(int(ts_match.group("epoch")), timezone.utc).isoformat() if ts_match else utc_now()
        if "type=EXECVE" in line:
            args = []
            for index in range(0, 32):
                match = re.search(rf'\ba{index}="([^"]*)"', line)
                if not match:
                    if index == 0:
                        continue
                    break
                args.append(match.group(1))
            exe = re.search(r'exe="([^"]+)"', line)
            cmd = re.search(r'cmd="([^"]+)"', line)
            command = " ".join(args) if args else (cmd.group(1) if cmd else line[:200])
            process = exe.group(1).split("/")[-1] if exe else (args[0].split("/")[-1] if args else "")
            node = re.search(r"\bnode=(\S+)", line)
            events.append(
                {
                    "ts": ts,
                    "event_type": "process",
                    "process": process,
                    "command": command,
                    "action": infer_process_action(command, process),
                    "host": node.group(1) if node else "",
                    "raw": line[:300],
                }
            )
        elif "type=SYSCALL" in line:
            exe = re.search(r'exe="([^"]+)"', line)
            cmd = re.search(r'cmd="([^"]+)"', line) or re.search(r"proctitle=([0-9A-Fa-f]+)", line)
            command = cmd.group(1) if cmd else line[:200]
            process = (exe.group(1).split("/")[-1] if exe else "")
            events.append(
                {
                    "ts": ts,
                    "event_type": "process",
                    "process": process,
                    "command": command,
                    "action": infer_process_action(command, process),
                    "raw": line[:300],
                }
            )
        path = re.search(r'name="([^"]+)"', line)
        if path and ("type=PATH" in line or "nametype=" in line):
            events.append(
                {
                    "ts": ts,
                    "event_type": "file",
                    "path": path.group(1),
                    "action": "file_read",
                    "raw": line[:300],
                }
            )
    return events


def normalize_row(row: Any) -> list[dict[str, Any]]:
    if not isinstance(row, dict):
        return []
    if "events" in row and isinstance(row["events"], list):
        return [normalize_event(item) for item in row["events"]]
    if "Records" in row:
        events = []
        for item in row.get("Records") or []:
            events.extend(normalize_cloudtrail(item))
        return events
    return [normalize_event(row)]


def normalize_event(row: dict[str, Any]) -> dict[str, Any]:
    lower = {str(k).strip().lower().replace(" ", "_"): v for k, v in row.items()}
    event_id = str(first(lower, "eventid", "event_id", "id") or "")
    event_type = str(lower.get("event_type") or lower.get("type") or infer_type_from_fields(lower))
    if event_id in WINDOWS_EVENT_IDS:
        event_type = "auth"
    ts = (
        lower.get("ts")
        or lower.get("timestamp")
        or lower.get("timecreated")
        or lower.get("time")
        or lower.get("@timestamp")
        or lower.get("datetime")
        or utc_now()
    )
    action = first(lower, "action", "event_action", "activity")
    if event_id in WINDOWS_EVENT_IDS:
        action = WINDOWS_EVENT_IDS[event_id]
    event = {
        "ts": str(ts),
        "event_type": event_type,
        "source_ip": first(lower, "source_ip", "src_ip", "client_ip", "c-ip", "ipaddress", "ip", "source"),
        "host": first(lower, "host", "hostname", "computer", "device", "machinename"),
        "user": first(lower, "user", "username", "account", "user_name", "targetusername", "target_user_name"),
        "action": action,
        "path": first(lower, "path", "uri", "url", "cs-uri-stem", "file_path", "request"),
        "status": to_int(first(lower, "status", "status_code", "sc-status", "http_status")),
        "user_agent": first(lower, "user_agent", "useragent", "ua", "cs(user-agent)"),
        "accept_encoding": first(lower, "accept_encoding", "accept-encoding"),
        "parent_process": first(lower, "parent_process", "parent", "parent_image", "parentprocessname"),
        "process": first(lower, "process", "image", "process_name", "new_process"),
        "command": first(lower, "command", "command_line", "cmdline", "cmd"),
        "ssh_banner": first(lower, "ssh_banner", "banner", "client_banner"),
        "container_name": first(lower, "container_name", "container"),
        "file_path": first(lower, "file_path", "filepath", "target_filename"),
        "credential_id": first(lower, "credential_id", "access_key", "key_id"),
        "privileged": to_bool(first(lower, "privileged")),
        "host_mount": to_bool(first(lower, "host_mount", "hostmount")),
        "decoy_credential": to_bool(first(lower, "decoy_credential")),
        "decoy_file": to_bool(first(lower, "decoy_file")),
        "secret_kind": first(lower, "secret_kind"),
        "event_id": event_id or None,
        "workstation": first(lower, "workstationname", "workstation_name", "workstation"),
    }
    return {k: v for k, v in event.items() if v not in (None, "")}


def normalize_cloudtrail(row: dict[str, Any]) -> list[dict[str, Any]]:
    name = str(row.get("eventName") or "")
    action = "auth_success" if name in {"ConsoleLogin", "AssumeRole"} else None
    if name in {"AttachUserPolicy", "AttachRolePolicy", "PutUserPolicy", "AddUserToGroup"}:
        action = "role_assign"
    elif name in {"CreateAccessKey"}:
        action = "access_key_create"
    elif name in {"CreateUser"}:
        action = "user_create"
    user = ((row.get("userIdentity") or {}).get("userName")) or ((row.get("userIdentity") or {}).get("arn"))
    return [
        {
            "ts": row.get("eventTime") or utc_now(),
            "event_type": "cloud",
            "source_ip": row.get("sourceIPAddress"),
            "user": user,
            "action": action or name,
            "path": name,
        }
    ]


def infer_type_from_fields(lower: dict[str, Any]) -> str:
    if lower.get("user_agent") or lower.get("status") or lower.get("cs-uri-stem"):
        return "http"
    if lower.get("parent_process") or lower.get("command") or lower.get("command_line"):
        return "process"
    if lower.get("ssh_banner"):
        return "ssh"
    if lower.get("container_name") or lower.get("privileged") is not None:
        return "docker"
    if lower.get("user") and lower.get("action"):
        return "auth"
    if lower.get("path") or lower.get("file_path"):
        return "file"
    return "unknown"


def infer_log_source(event: dict[str, Any], detected: str) -> str:
    mapping = {
        "http": "http_access",
        "auth": "auth",
        "process": "process",
        "docker": "docker",
        "file": "file",
        "ssh": "ssh",
        "cloud": "cloud",
    }
    if detected == "normalized_jsonl":
        return "normalized_jsonl"
    return mapping.get(str(event.get("event_type") or ""), detected or "unknown")


def parse_access_time(value: str) -> str:
    try:
        dt = datetime.strptime(value, "%d/%b/%Y:%H:%M:%S %z")
        return dt.astimezone(timezone.utc).isoformat()
    except ValueError:
        return ""


def infer_syslog_year(mon: str, now: datetime) -> int:
    month = MONTHS.get(mon, 1)
    if month > now.month:
        return now.year - 1
    return now.year


def syslog_ts(mon: str, day: str, time: str, year: int) -> str:
    month = MONTHS.get(mon, 1)
    return f"{year:04d}-{month:02d}-{int(day):02d}T{time}Z"


def auth_event_ts(match: re.Match[str], now: datetime) -> str:
    iso = match.groupdict().get("iso")
    if iso:
        text = iso.replace(" ", "T")
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError:
            return text
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc).isoformat()
    year = infer_syslog_year(match.group("mon"), now)
    return syslog_ts(match.group("mon"), match.group("day"), match.group("time"), year)


def first(row: dict[str, Any], *keys: str) -> Any:
    for key in keys:
        if key in row and row[key] not in (None, ""):
            return row[key]
    return None


def to_int(value: Any) -> int | None:
    if value in (None, ""):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def to_bool(value: Any) -> bool | None:
    if value in (None, ""):
        return None
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in {"1", "true", "yes", "y"}


def none_dash(value: str | None) -> str | None:
    if value in (None, "-"):
        return None
    return value


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()
