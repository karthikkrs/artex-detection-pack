"""Validate user log uploads. Content is checked, not just the file extension."""

from __future__ import annotations

import base64
import csv
import io
import re
import zipfile
from datetime import datetime, timezone
from pathlib import PurePosixPath, PureWindowsPath
from typing import Any

from artex_detect.log_parse import (
    COMBINED,
    COMMON,
    apply_forwarded_client,
    classify_log_lines,
    infer_process_action,
    looks_like_json,
    parse_access_log,
    parse_authlog,
)


MAX_FILES = 20
MAX_FILE_BYTES = 64 * 1024 * 1024
MAX_TOTAL_BYTES = 128 * 1024 * 1024
MAX_ZIP_ENTRIES = 20
MAX_ZIP_UNCOMPRESSED = 128 * 1024 * 1024
MAX_ZIP_RATIO = 100
MAX_BODY_BYTES = 96 * 1024 * 1024
MAX_LINE_BYTES = 1 * 1024 * 1024
CHUNK_BYTES = 1 * 1024 * 1024
MAX_INVESTIGATION_FILES = 40

UPLOAD_INSTEAD = (
    "Upload nginx or Apache combined or common access logs, Linux auth.log or secure text, "
    "Windows Security 4624/4625 CSV, Linux auditd EXECVE text, or Sysmon Event ID 1 or Security 4688 CSV."
)

AUTH_CSV_COLUMNS = ("timecreated", "eventid", "targetusername", "ipaddress")
SYSMON_CSV_COLUMNS = ("eventid", "image", "commandline", "parentimage")
SECURITY_4688_COLUMNS = ("timecreated", "eventid", "newprocessname", "commandline", "parentprocessname")
APACHE_ERROR = re.compile(
    r"^\[[A-Z][a-z]{2} [A-Z][a-z]{2} [ \d]\d \d{2}:\d{2}:\d{2}(?:\.\d+)? \d{4}\] \[[^\]]+\]"
)


def limits_payload() -> dict[str, Any]:
    return {
        "max_files": MAX_FILES,
        "max_file_bytes": MAX_FILE_BYTES,
        "max_total_bytes": MAX_TOTAL_BYTES,
        "max_zip_entries": MAX_ZIP_ENTRIES,
        "max_zip_uncompressed_bytes": MAX_ZIP_UNCOMPRESSED,
        "max_request_bytes": MAX_BODY_BYTES,
        "max_line_bytes": MAX_LINE_BYTES,
        "chunk_bytes": CHUNK_BYTES,
        "max_investigation_files": MAX_INVESTIGATION_FILES,
        "one_zip_or_several_files": True,
    }


def prepare_user_uploads(
    uploads: list[dict[str, Any]],
    *,
    trust_forwarded_client: bool = False,
) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    expanded: list[dict[str, Any]] = []
    rejected: list[dict[str, str]] = []
    zip_uploads = 0
    plain_uploads = 0
    for upload in uploads:
        filename = str(upload.get("filename") or "upload")
        raw = _raw_bytes(upload)
        if raw is None:
            rejected.append(_reject(filename, f"{filename} could not be read as text or as a ZIP archive. {UPLOAD_INSTEAD}"))
            continue
        if _looks_like_zip(filename, raw):
            zip_uploads += 1
            members, zip_rejected = _extract_zip(filename, raw)
            rejected.extend(zip_rejected)
            expanded.extend(members)
            continue
        plain_uploads += 1
        expanded.append({"filename": filename, "raw": raw})

    if zip_uploads and plain_uploads:
        return [], [_reject("upload batch", "Upload several log files, or one ZIP of those files, not both in the same request.")]
    if zip_uploads > 1:
        return [], [_reject("upload batch", "Upload one ZIP at a time.")]

    if len(expanded) > MAX_FILES:
        excluded = expanded[MAX_FILES:]
        names = ", ".join(item["filename"] for item in excluded)
        rejected.append(
            _reject(
                "upload batch",
                f"This batch has {len(expanded)} files. Upload at most {MAX_FILES} log files. Excluded files: {names}.",
            )
        )
        for item in excluded:
            rejected.append(
                _reject(
                    item["filename"],
                    f"{item['filename']} was excluded because this batch exceeds the {MAX_FILES}-file limit.",
                )
            )
        expanded = expanded[:MAX_FILES]

    accepted: list[dict[str, Any]] = []
    seen_names: dict[str, bytes] = {}
    total = 0
    for item in expanded:
        filename = item["filename"]
        raw = item["raw"]
        if filename in seen_names:
            if seen_names[filename] == raw:
                rejected.append(_reject(filename, f"{filename} was uploaded more than once. Identical events from the duplicate copy were not counted again."))
            else:
                rejected.append(_reject(filename, f"{filename} was uploaded more than once with different content. The later copy was excluded."))
            continue
        seen_names[filename] = raw
        if len(raw) > MAX_FILE_BYTES:
            rejected.append(_reject(filename, f"{filename} is larger than {MAX_FILE_BYTES // (1024 * 1024)} MB. {UPLOAD_INSTEAD}"))
            continue
        total += len(raw)
        if total > MAX_TOTAL_BYTES:
            rejected.append(_reject(filename, f"{filename} was rejected because the combined upload is larger than {MAX_TOTAL_BYTES // (1024 * 1024)} MB."))
            continue
        parsed, reason = classify_and_parse(filename, raw, trust_forwarded_client=trust_forwarded_client)
        if reason:
            rejected.append(_reject(filename, reason))
            continue
        accepted.append(parsed)
    return accepted, rejected


def classify_and_parse(
    filename: str,
    raw: bytes,
    *,
    trust_forwarded_client: bool = False,
) -> tuple[dict[str, Any] | None, str | None]:
    if not raw or not raw.strip():
        return None, f"{filename} is empty. {UPLOAD_INSTEAD}"
    if b"\x00" in raw[:8192] or raw.startswith(b"ElfFile") or filename.lower().endswith(".evtx"):
        return None, f"{filename} is binary or an EVTX file. {UPLOAD_INSTEAD}"
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return None, f"{filename} is not UTF-8 text. {UPLOAD_INSTEAD}"
    unparsed_lines = overlong_lines(filename, text)
    text, _dropped = drop_overlong_lines(text)
    stripped = text.lstrip()
    if looks_like_json(stripped):
        return None, f"{filename} is JSON or JSONL, which this analyzer does not accept as a user upload. {UPLOAD_INSTEAD}"
    if stripped.startswith("#Fields:") or stripped.startswith("#Software:") or stripped.startswith("#Version:"):
        return None, f"{filename} is an IIS W3C log, which this analyzer does not accept as a user upload. {UPLOAD_INSTEAD}"
    if _looks_like_apache_error(text):
        return None, f"{filename} is an Apache error log, not an access log. {UPLOAD_INSTEAD}"

    kind = detect_supported_kind(text)
    if kind == "http_access":
        events = [event for event in parse_access_log(text) if event.get("event_type") == "http"]
        events = apply_forwarded_client(events, trust_forwarded_client)
        log_source = "http_access"
    elif kind == "auth_linux":
        events = parse_authlog(text)
        log_source = "auth"
    elif kind == "auth_windows_csv":
        events = parse_windows_auth_csv(text)
        log_source = "auth"
    elif kind == "process_auditd":
        events = parse_auditd_execve(text)
        log_source = "process"
    elif kind == "process_windows_csv":
        events = parse_windows_process_csv(text)
        log_source = "process"
    else:
        return None, f"{filename} is not a supported web, authentication, or process log. {UPLOAD_INSTEAD}"
    counts = classify_log_lines(text, kind or "")
    if kind in {"auth_windows_csv", "process_windows_csv"}:
        data_lines = [line for line in text.splitlines() if line.strip()]
        counts["parsed_lines"] = len(events)
        counts["skipped_irrelevant"] = max(0, len(data_lines) - 1 - len(events))
        counts["skipped_unrecognized"] = 0
        counts["skipped_lines"] = counts["skipped_irrelevant"]
    if unparsed_lines:
        counts["skipped_unrecognized"] = counts.get("skipped_unrecognized", 0) + len(unparsed_lines)
        counts["skipped_lines"] = counts.get("skipped_lines", 0) + len(unparsed_lines)
    if not events:
        return None, f"{filename} matched a supported log type but produced no events. {UPLOAD_INSTEAD}"
    for event in events:
        event["source_file"] = filename
        event["log_source"] = log_source
    return {
        "filename": filename,
        "detected_format": kind,
        "declared_type": kind,
        "event_count": len(events),
        "events": events,
        "errors": [],
        "unparsed": False,
        "unparsed_reason": "",
        "unparsed_lines": unparsed_lines,
        "event_types": sorted({str(event.get("event_type") or "unknown") for event in events}),
        "parsed_lines": counts["parsed_lines"],
        "skipped_lines": counts["skipped_lines"],
        "skipped_irrelevant": counts["skipped_irrelevant"],
        "skipped_unrecognized": counts["skipped_unrecognized"],
        "trust_forwarded_client": bool(trust_forwarded_client),
    }, None


def detect_supported_kind(text: str) -> str | None:
    lines = [line.strip() for line in text.splitlines() if line.strip() and not line.strip().startswith("#")]
    if not lines:
        return None
    csv_kind = _csv_kind(text)
    if csv_kind:
        return csv_kind
    access_hits = sum(1 for line in lines if COMBINED.match(line) or COMMON.match(line))
    if access_hits and access_hits >= max(1, (len(lines) + 1) // 2):
        return "http_access"
    if "type=EXECVE" in text:
        return "process_auditd"
    if parse_authlog(text) and any(_looks_like_auth_line(line) or "SSH-2.0-" in line for line in lines):
        return "auth_linux"
    return None


def _looks_like_apache_error(text: str) -> bool:
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if not lines:
        return False
    hits = sum(1 for line in lines if APACHE_ERROR.match(line))
    return hits >= max(1, (len(lines) + 1) // 2)


def parse_windows_auth_csv(text: str) -> list[dict[str, Any]]:
    rows = _csv_rows(text)
    events = []
    for row in rows:
        event_id = str(row.get("eventid") or "").strip()
        if event_id not in {"4624", "4625"}:
            continue
        source_ip = row.get("ipaddress") or ""
        if source_ip in {"-", "::1"}:
            source_ip = "" if source_ip == "-" else source_ip
        events.append(
            {
                "ts": row.get("timecreated") or "",
                "event_type": "auth",
                "action": "auth_success" if event_id == "4624" else "auth_failure",
                "user": row.get("targetusername") or "",
                "source_ip": source_ip,
                "host": row.get("computer") or row.get("workstationname") or "",
            }
        )
    return events


def parse_windows_process_csv(text: str) -> list[dict[str, Any]]:
    rows = _csv_rows(text)
    events = []
    for row in rows:
        event_id = str(row.get("eventid") or "").strip()
        if event_id == "1":
            process = row.get("image") or ""
            parent = row.get("parentimage") or ""
            command = row.get("commandline") or process
            ts = row.get("utctime") or row.get("timecreated") or ""
            user = row.get("user") or ""
        elif event_id == "4688":
            process = row.get("newprocessname") or ""
            parent = row.get("parentprocessname") or ""
            command = row.get("commandline") or process
            ts = row.get("timecreated") or ""
            user = row.get("subjectusername") or row.get("user") or ""
        else:
            continue
        process_name = _basename(process)
        events.append(
            {
                "ts": ts,
                "event_type": "process",
                "action": infer_process_action(command, process_name),
                "process": process_name,
                "parent_process": _basename(parent),
                "command": command,
                "host": row.get("computer") or "",
                "user": user,
            }
        )
    return events


WEB_UID_USERS = {"33": "www-data", "48": "apache"}


def parse_auditd_execve(text: str) -> list[dict[str, Any]]:
    return parse_auditd_lines(text.splitlines())


def parse_auditd_lines(lines: Any) -> list[dict[str, Any]]:
    syscall_by_id: dict[str, dict[str, str]] = {}
    pid_comm: dict[str, str] = {}
    exec_lines: list[str] = []
    for line in lines:
        if "type=EXECVE" in line:
            exec_lines.append(line)
            continue
        if "type=SYSCALL" not in line:
            continue
        audit_id = _audit_id(line)
        if not audit_id:
            continue
        exe = _quoted_field(line, "exe")
        comm = _quoted_field(line, "comm")
        node = _bare_field(line, "node") or _quoted_field(line, "hostname")
        pid = _bare_field(line, "pid")
        ppid = _bare_field(line, "ppid")
        uid = _bare_field(line, "uid")
        euid = _bare_field(line, "euid")
        key = _quoted_field(line, "key")
        syscall_by_id[audit_id] = {
            "exe": exe,
            "comm": comm,
            "node": node,
            "pid": pid,
            "ppid": ppid,
            "uid": uid,
            "euid": euid,
            "key": key,
        }
        if pid and (comm or exe):
            pid_comm[pid] = comm or _basename(exe)
    return _audit_events_from_execve(exec_lines, syscall_by_id, pid_comm)


def _audit_events_from_execve(
    exec_lines: list[str],
    syscall_by_id: dict[str, dict[str, str]],
    pid_comm: dict[str, str],
) -> list[dict[str, Any]]:
    events = []
    for line in exec_lines:
        args = _execve_args(line)
        command = " ".join(args) if args else line[:200]
        process = _basename(args[0]) if args else ""
        audit_id = _audit_id(line)
        extra = syscall_by_id.get(audit_id or "", {})
        if extra.get("exe"):
            process = _basename(extra["exe"]) or process
        elif extra.get("comm"):
            process = extra["comm"] or process
        host = extra.get("node") or _bare_field(line, "node")
        uid = extra.get("uid") or extra.get("euid") or ""
        parent = pid_comm.get(extra.get("ppid") or "", "")
        event = {
            "ts": _audit_ts(line),
            "event_type": "process",
            "action": infer_process_action(command, process),
            "process": process,
            "command": command,
            "host": host,
            "raw": line[:300],
        }
        if uid:
            event["uid"] = uid
            event["user"] = WEB_UID_USERS.get(uid, "")
        if parent:
            event["parent_process"] = parent
        if extra.get("pid"):
            event["pid"] = extra["pid"]
        if extra.get("ppid"):
            event["ppid"] = extra["ppid"]
        if extra.get("key"):
            event["audit_key"] = extra["key"]
        events.append(event)
    return events


def _csv_kind(text: str) -> str | None:
    first = next((line for line in text.splitlines() if line.strip()), "")
    if not first or "," not in first:
        return None
    stripped = first.strip()
    if COMBINED.match(stripped) or COMMON.match(stripped):
        return None
    _raise_csv_limit()
    try:
        header = next(csv.reader([first]))
    except (csv.Error, StopIteration):
        return None
    if len(header) < 2:
        return None
    headers = {_norm_header(name) for name in header}
    if set(AUTH_CSV_COLUMNS) <= headers:
        return "auth_windows_csv"
    if "eventid" in headers and set(SYSMON_CSV_COLUMNS) <= headers and ({"utctime", "timecreated"} & headers):
        return "process_windows_csv"
    if set(SECURITY_4688_COLUMNS) <= headers:
        return "process_windows_csv"
    return None


def _csv_rows(text: str) -> list[dict[str, str]]:
    _raise_csv_limit()
    rows = []
    try:
        reader = csv.DictReader(io.StringIO(text))
        for row in reader:
            rows.append({_norm_header(key): (value or "").strip() for key, value in row.items() if key})
    except csv.Error:
        return rows
    return rows


def _raise_csv_limit() -> None:
    try:
        csv.field_size_limit(max(csv.field_size_limit(), MAX_LINE_BYTES))
    except OverflowError:
        csv.field_size_limit(MAX_LINE_BYTES)


def drop_overlong_lines(text: str) -> tuple[str, int]:
    kept = []
    dropped = 0
    for line in text.splitlines():
        if len(line.encode("utf-8", "replace")) > MAX_LINE_BYTES:
            dropped += 1
            continue
        kept.append(line)
    return "\n".join(kept) + ("\n" if text.endswith("\n") and kept else ""), dropped


def overlong_lines(filename: str, text: str) -> list[dict[str, Any]]:
    found = []
    for index, line in enumerate(text.splitlines(), 1):
        if len(line.encode("utf-8", "replace")) > MAX_LINE_BYTES:
            found.append(
                {
                    "filename": filename,
                    "line": index,
                    "reason": f"Line is longer than {MAX_LINE_BYTES} bytes and could not be parsed.",
                }
            )
    return found


def _norm_header(value: str) -> str:
    return "".join(ch for ch in value.lower() if ch.isalnum())


def _looks_like_auth_line(line: str) -> bool:
    lower = line.lower()
    return (
        "sshd[" in lower
        or "sshd-session[" in lower
        or "sshd(pam_unix)" in lower
        or "sudo:" in lower
        or "login[" in lower
        or "sshd:" in lower
        or "invalid user" in lower
    ) and len(line.split()) >= 5


def _raw_bytes(upload: dict[str, Any]) -> bytes | None:
    if upload.get("raw") is not None:
        raw = upload["raw"]
        return raw if isinstance(raw, bytes) else None
    if upload.get("content_base64"):
        try:
            return base64.b64decode(str(upload["content_base64"]), validate=True)
        except Exception:
            return None
    if "text" in upload:
        return str(upload.get("text") or "").encode("utf-8")
    return None


def _looks_like_zip(filename: str, raw: bytes) -> bool:
    return filename.lower().endswith(".zip") or raw.startswith(b"PK\x03\x04") or raw.startswith(b"PK\x05\x06")


def _extract_zip(archive_name: str, raw: bytes) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    rejected: list[dict[str, str]] = []
    members: list[dict[str, Any]] = []
    if len(raw) > MAX_FILE_BYTES:
        return [], [_reject(archive_name, f"{archive_name} is larger than {MAX_FILE_BYTES // (1024 * 1024)} MB.")]
    if not (raw.startswith(b"PK\x03\x04") or raw.startswith(b"PK\x05\x06")):
        return [], [_reject(archive_name, f"{archive_name} is not a readable ZIP archive. {UPLOAD_INSTEAD}")]
    try:
        archive = zipfile.ZipFile(io.BytesIO(raw))
    except zipfile.BadZipFile:
        return [], [_reject(archive_name, f"{archive_name} is not a readable ZIP archive. {UPLOAD_INSTEAD}")]
    infos = archive.infolist()
    if len(infos) > MAX_ZIP_ENTRIES:
        return [], [_reject(archive_name, f"{archive_name} contains more than {MAX_ZIP_ENTRIES} entries.")]
    total = 0
    for info in infos:
        member = info.filename
        label = f"{archive_name}:{member}"
        if info.is_dir():
            continue
        if info.flag_bits & 0x1:
            rejected.append(_reject(label, f"{member} is encrypted. Upload an unencrypted ZIP of supported log files."))
            continue
        if _zip_is_symlink(info):
            rejected.append(_reject(label, f"{member} was rejected because ZIP symbolic links are not allowed."))
            continue
        if _unsafe_zip_path(member):
            rejected.append(_reject(label, f"{member} was rejected because the ZIP path is unsafe."))
            continue
        if member.lower().endswith(".zip"):
            rejected.append(_reject(label, f"{member} is a nested ZIP. Upload one ZIP of log files."))
            continue
        if info.file_size > MAX_FILE_BYTES:
            rejected.append(_reject(label, f"{member} is larger than {MAX_FILE_BYTES // (1024 * 1024)} MB."))
            continue
        if info.compress_size and info.file_size > 1024 * 1024 and (info.file_size / max(info.compress_size, 1)) > MAX_ZIP_RATIO:
            rejected.append(_reject(label, f"{member} was rejected because the ZIP compression ratio is unsafe."))
            continue
        total += info.file_size
        if total > MAX_ZIP_UNCOMPRESSED:
            rejected.append(_reject(archive_name, f"{archive_name} expands past {MAX_ZIP_UNCOMPRESSED // (1024 * 1024)} MB."))
            break
        try:
            data = archive.read(info)
        except Exception:
            rejected.append(_reject(label, f"{member} could not be extracted from {archive_name}."))
            continue
        if len(data) > MAX_FILE_BYTES:
            rejected.append(_reject(label, f"{member} is larger than {MAX_FILE_BYTES // (1024 * 1024)} MB."))
            continue
        members.append({"filename": member.replace("\\", "/"), "raw": data})
    if not members and not rejected:
        rejected.append(_reject(archive_name, f"{archive_name} contains no log files. {UPLOAD_INSTEAD}"))
    return members, rejected


def _zip_is_symlink(info: zipfile.ZipInfo) -> bool:
    mode = (info.external_attr >> 16) & 0o170000
    return mode == 0o120000


def _unsafe_zip_path(name: str) -> bool:
    if not name or name.startswith(("/", "\\")):
        return True
    posix = PurePosixPath(name)
    windows = PureWindowsPath(name)
    if posix.is_absolute() or windows.is_absolute() or windows.drive:
        return True
    parts = [part for part in list(posix.parts) + list(windows.parts) if part not in {"/", "\\"}]
    return any(part == ".." for part in parts)


def _reject(filename: str, reason: str) -> dict[str, str]:
    return {"filename": filename, "reason": reason, "upload_instead": UPLOAD_INSTEAD}


def _basename(path: str) -> str:
    return path.replace("\\", "/").rstrip("/").split("/")[-1]


def _execve_args(line: str) -> list[str]:
    args = []
    for index in range(0, 32):
        value = _quoted_field(line, f"a{index}")
        if value == "" and f"a{index}=" not in line:
            if index == 0:
                continue
            break
        if f"a{index}=" not in line:
            break
        args.append(value)
    return args


def _quoted_field(line: str, name: str) -> str:
    match = re.search(rf'(?:^|\s){re.escape(name)}="([^"]*)"', line)
    if not match:
        return ""
    return match.group(1)


def _bare_field(line: str, name: str) -> str:
    match = re.search(rf"(?:^|\s){re.escape(name)}=(\S+)", line)
    if not match:
        return ""
    return match.group(1).strip('"')


def _audit_id(line: str) -> str:
    if "msg=audit(" not in line:
        return ""
    stamp = line.split("msg=audit(", 1)[1]
    return stamp.split(")", 1)[0]


def _audit_ts(line: str) -> str:
    audit_id = _audit_id(line)
    if not audit_id:
        return ""
    stamp = audit_id.split(":", 1)[0]
    try:
        return datetime.fromtimestamp(int(float(stamp)), timezone.utc).isoformat()
    except ValueError:
        return stamp
