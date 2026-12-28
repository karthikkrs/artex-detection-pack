"""Local SQLite store for uploaded logs and investigation results."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import tempfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from artex_detect.log_intake import (
    CHUNK_BYTES,
    MAX_FILES,
    MAX_FILE_BYTES,
    MAX_INVESTIGATION_FILES,
    MAX_LINE_BYTES,
    MAX_TOTAL_BYTES,
    MAX_ZIP_ENTRIES,
    MAX_ZIP_RATIO,
    MAX_ZIP_UNCOMPRESSED,
    UPLOAD_INSTEAD,
    _reject,
    _unsafe_zip_path,
    _zip_is_symlink,
    classify_and_parse,
    detect_supported_kind,
    parse_auditd_lines,
)
from artex_detect.log_parse import apply_forwarded_client, classify_log_lines, parse_access_log, parse_authlog


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def store_path() -> Path:
    override = os.environ.get("ARTEX_LOG_STORE")
    if override:
        return Path(override)
    return Path.home() / ".local" / "share" / "artex-detect" / "investigations.sqlite"


def chunk_bytes() -> int:
    raw = os.environ.get("ARTEX_CHUNK_BYTES")
    if raw:
        try:
            return max(256, int(raw))
        except ValueError:
            return CHUNK_BYTES
    return CHUNK_BYTES


def open_store(path: Path | None = None) -> sqlite3.Connection:
    target = path or store_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    _chmod(target.parent, 0o700)
    conn = sqlite3.connect(str(target))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    _init(conn)
    _chmod(target, 0o600)
    for suffix in ("-wal", "-shm"):
        extra = Path(str(target) + suffix)
        if extra.exists():
            _chmod(extra, 0o600)
    return conn


def _chmod(path: Path, mode: int) -> None:
    try:
        os.chmod(path, mode)
    except OSError:
        return


def _init(conn: sqlite3.Connection) -> None:
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS investigations (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            trust_forwarded_client INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS files (
            id INTEGER PRIMARY KEY,
            investigation_id TEXT NOT NULL,
            filename TEXT NOT NULL,
            sha256 TEXT,
            size_bytes INTEGER NOT NULL DEFAULT 0,
            detected_format TEXT,
            status TEXT NOT NULL,
            reason TEXT,
            parsed_lines INTEGER NOT NULL DEFAULT 0,
            skipped_lines INTEGER NOT NULL DEFAULT 0,
            skipped_irrelevant INTEGER NOT NULL DEFAULT 0,
            skipped_unrecognized INTEGER NOT NULL DEFAULT 0,
            chunk_count INTEGER NOT NULL DEFAULT 0,
            UNIQUE(investigation_id, filename),
            FOREIGN KEY(investigation_id) REFERENCES investigations(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS chunks (
            id INTEGER PRIMARY KEY,
            file_id INTEGER NOT NULL,
            chunk_index INTEGER NOT NULL,
            start_line INTEGER NOT NULL,
            end_line INTEGER NOT NULL,
            text TEXT NOT NULL,
            FOREIGN KEY(file_id) REFERENCES files(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY,
            investigation_id TEXT NOT NULL,
            file_id INTEGER NOT NULL,
            chunk_index INTEGER,
            payload TEXT NOT NULL,
            FOREIGN KEY(investigation_id) REFERENCES investigations(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS skipped_lines (
            id INTEGER PRIMARY KEY,
            investigation_id TEXT NOT NULL,
            filename TEXT NOT NULL,
            line_no INTEGER NOT NULL,
            reason TEXT NOT NULL,
            FOREIGN KEY(investigation_id) REFERENCES investigations(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS results (
            investigation_id TEXT PRIMARY KEY,
            analyzed_at TEXT NOT NULL,
            result_json TEXT NOT NULL,
            FOREIGN KEY(investigation_id) REFERENCES investigations(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS ingest_rejections (
            id INTEGER PRIMARY KEY,
            investigation_id TEXT NOT NULL,
            filename TEXT NOT NULL,
            reason TEXT NOT NULL,
            recorded_at TEXT NOT NULL,
            FOREIGN KEY(investigation_id) REFERENCES investigations(id) ON DELETE CASCADE
        );
        """
    )
    conn.commit()
    repair_stored_files(conn)


def create_investigation(conn: sqlite3.Connection, name: str | None = None, investigation_id: str | None = None) -> str:
    ident = investigation_id or _new_id(name)
    now = utc_now()
    existing = conn.execute("SELECT id FROM investigations WHERE id = ?", (ident,)).fetchone()
    if existing:
        return ident
    conn.execute(
        "INSERT INTO investigations(id, name, created_at, updated_at) VALUES (?, ?, ?, ?)",
        (ident, name or ident, now, now),
    )
    conn.commit()
    return ident


def list_investigations(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    rows = conn.execute(
        """
        SELECT i.id, i.name, i.created_at, i.updated_at,
               COUNT(f.id) AS file_count,
               COALESCE(SUM(f.size_bytes), 0) AS stored_bytes
        FROM investigations i
        LEFT JOIN files f ON f.investigation_id = i.id
        GROUP BY i.id
        ORDER BY i.updated_at DESC
        """
    ).fetchall()
    return [dict(row) for row in rows]


def investigation_summary(conn: sqlite3.Connection, investigation_id: str) -> dict[str, Any] | None:
    row = conn.execute("SELECT * FROM investigations WHERE id = ?", (investigation_id,)).fetchone()
    if not row:
        return None
    files = [
        dict(item)
        for item in conn.execute(
            "SELECT filename, size_bytes, detected_format, status, reason, parsed_lines, skipped_lines, chunk_count FROM files WHERE investigation_id = ? ORDER BY id",
            (investigation_id,),
        )
    ]
    result = conn.execute("SELECT analyzed_at FROM results WHERE investigation_id = ?", (investigation_id,)).fetchone()
    return {
        "id": row["id"],
        "name": row["name"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
        "files": files,
        "analyzed_at": result["analyzed_at"] if result else None,
    }


def delete_investigation(conn: sqlite3.Connection, investigation_id: str) -> bool:
    row = conn.execute("SELECT id FROM investigations WHERE id = ?", (investigation_id,)).fetchone()
    if not row:
        return False
    conn.execute("DELETE FROM investigations WHERE id = ?", (investigation_id,))
    conn.commit()
    return True


def load_result(conn: sqlite3.Connection, investigation_id: str) -> dict[str, Any] | None:
    row = conn.execute("SELECT result_json FROM results WHERE investigation_id = ?", (investigation_id,)).fetchone()
    if not row:
        return None
    return json.loads(row["result_json"])


def save_result(conn: sqlite3.Connection, investigation_id: str, result: dict[str, Any]) -> None:
    conn.execute(
        "INSERT OR REPLACE INTO results(investigation_id, analyzed_at, result_json) VALUES (?, ?, ?)",
        (investigation_id, utc_now(), json.dumps(result)),
    )
    conn.execute("UPDATE investigations SET updated_at = ? WHERE id = ?", (utc_now(), investigation_id))
    conn.commit()


def ingest_uploads(
    conn: sqlite3.Connection,
    investigation_id: str,
    uploads: list[dict[str, Any]],
    *,
    trust_forwarded_client: bool = False,
) -> list[dict[str, str]]:
    create_investigation(conn, investigation_id, investigation_id)
    rejected: list[dict[str, str]] = []
    zip_uploads = 0
    plain_uploads = 0
    expanded: list[tuple[str, Path | None, bytes | None]] = []
    temp_dir = Path(tempfile.mkdtemp(prefix="artex-ingest-"))
    _chmod(temp_dir, 0o700)
    try:
        for upload in uploads:
            filename = str(upload.get("filename") or "upload")
            path = Path(upload["path"]) if upload.get("path") else None
            raw = upload.get("raw") if isinstance(upload.get("raw"), (bytes, bytearray)) else None
            if path is None and raw is None and upload.get("text") is not None:
                raw = str(upload.get("text") or "").encode("utf-8")
            if path is None and raw is None and upload.get("content_base64"):
                import base64

                try:
                    raw = base64.b64decode(str(upload["content_base64"]), validate=True)
                except Exception:
                    reason = f"{filename} could not be read as text or as a ZIP archive. {UPLOAD_INSTEAD}"
                    rejected.append(_reject(filename, reason))
                    _record_notice(conn, investigation_id, filename, reason)
                    continue
            if path is None and raw is None:
                reason = f"{filename} could not be read as text or as a ZIP archive. {UPLOAD_INSTEAD}"
                rejected.append(_reject(filename, reason))
                _record_notice(conn, investigation_id, filename, reason)
                continue
            probe = raw[:4] if raw is not None else path.read_bytes()[:4]
            looks_zip = filename.lower().endswith(".zip") or probe.startswith(b"PK")
            if looks_zip:
                zip_uploads += 1
                members, zip_rejected = _extract_zip_to_dir(filename, path, raw, temp_dir)
                rejected.extend(zip_rejected)
                for item in zip_rejected:
                    _record_notice(conn, investigation_id, item["filename"], item["reason"])
                expanded.extend(members)
                continue
            plain_uploads += 1
            expanded.append((filename, path, None if path else bytes(raw or b"")))
        if zip_uploads and plain_uploads:
            reason = "Upload several log files, or one ZIP of those files, not both in the same request."
            _record_notice(conn, investigation_id, "upload batch", reason)
            rejected.append(_reject("upload batch", reason))
            return rejected
        if zip_uploads > 1:
            reason = "Upload one ZIP at a time."
            _record_notice(conn, investigation_id, "upload batch", reason)
            rejected.append(_reject("upload batch", reason))
            return rejected
        if len(expanded) > MAX_FILES:
            excluded = expanded[MAX_FILES:]
            names = ", ".join(item[0] for item in excluded)
            batch_reason = f"This batch has {len(expanded)} files. Upload at most {MAX_FILES} log files. Excluded files: {names}."
            rejected.append(_reject("upload batch", batch_reason))
            _record_notice(conn, investigation_id, "upload batch", batch_reason)
            for item in excluded:
                item_reason = f"{item[0]} was excluded because this batch exceeds the {MAX_FILES}-file limit."
                rejected.append(_reject(item[0], item_reason))
                _record_notice(conn, investigation_id, item[0], item_reason)
            expanded = expanded[:MAX_FILES]
        for filename, path, raw in expanded:
            reason = _store_one(conn, investigation_id, filename, path, raw, trust_forwarded_client)
            if reason:
                rejected.append(_reject(filename, reason))
                _record_rejected(conn, investigation_id, filename, reason)
        conn.execute(
            "UPDATE investigations SET updated_at = ?, trust_forwarded_client = ? WHERE id = ?",
            (utc_now(), 1 if trust_forwarded_client else 0, investigation_id),
        )
        conn.commit()
        return rejected
    finally:
        _cleanup_dir(temp_dir)


def ingest_paths(
    conn: sqlite3.Connection,
    investigation_id: str,
    paths: list[Path],
    *,
    trust_forwarded_client: bool = False,
) -> list[dict[str, str]]:
    uploads = []
    for path in paths:
        uploads.append({"filename": path.name, "path": str(path)})
    return ingest_uploads(conn, investigation_id, uploads, trust_forwarded_client=trust_forwarded_client)


def _event_dedupe_key(event: dict[str, Any]) -> tuple[Any, ...]:
    return (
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


def load_investigation_events(conn: sqlite3.Connection, investigation_id: str, batch_size: int = 2000) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, str]], list[dict[str, Any]], int]:
    files = []
    rejected = []
    for row in conn.execute("SELECT * FROM files WHERE investigation_id = ? ORDER BY id", (investigation_id,)):
        item = dict(row)
        if item["status"] == "accepted":
            files.append(
                {
                    "filename": item["filename"],
                    "detected_format": item["detected_format"],
                    "declared_type": item["detected_format"],
                    "event_count": 0,
                    "errors": [],
                    "unparsed": False,
                    "unparsed_reason": "",
                    "parsed_lines": item["parsed_lines"],
                    "skipped_lines": item["skipped_lines"],
                    "skipped_irrelevant": item["skipped_irrelevant"],
                    "skipped_unrecognized": item["skipped_unrecognized"],
                    "chunk_count": item["chunk_count"],
                }
            )
        else:
            rejected.append(_reject(item["filename"], item["reason"] or f"{item['filename']} was rejected."))
    seen_rejections = {(item["filename"], item["reason"]) for item in rejected}
    for row in conn.execute(
        "SELECT filename, reason FROM ingest_rejections WHERE investigation_id = ? ORDER BY id",
        (investigation_id,),
    ):
        key = (row["filename"], row["reason"])
        if key in seen_rejections:
            continue
        seen_rejections.add(key)
        rejected.append(_reject(row["filename"], row["reason"]))
    events: list[dict[str, Any]] = []
    counts: dict[str, int] = {}
    types: dict[str, set[str]] = {}
    seen: set[tuple[Any, ...]] = set()
    dropped = 0
    cursor = conn.execute("SELECT payload FROM events WHERE investigation_id = ? ORDER BY id", (investigation_id,))
    while True:
        rows = cursor.fetchmany(batch_size)
        if not rows:
            break
        for row in rows:
            event = json.loads(row["payload"])
            name = str(event.get("source_file") or "")
            counts[name] = counts.get(name, 0) + 1
            types.setdefault(name, set()).add(str(event.get("event_type") or ""))
            key = _event_dedupe_key(event)
            if key in seen:
                dropped += 1
                continue
            seen.add(key)
            events.append(event)
    for item in files:
        item["event_count"] = counts.get(item["filename"], 0)
        item["event_types"] = sorted(types.get(item["filename"], set()))
    skipped = [
        {"filename": row["filename"], "line": row["line_no"], "reason": row["reason"]}
        for row in conn.execute(
            "SELECT filename, line_no, reason FROM skipped_lines WHERE investigation_id = ? ORDER BY id",
            (investigation_id,),
        )
    ]
    return events, files, rejected, skipped, dropped


def repair_stored_files(conn: sqlite3.Connection) -> int:
    """Restore accepted files that a rejected re-upload marked rejected, and drop unfinished staging rows."""
    restored = 0
    rows = conn.execute(
        """
        SELECT f.id
        FROM files f
        WHERE f.status = 'rejected'
          AND COALESCE(f.sha256, '') != ''
          AND EXISTS (SELECT 1 FROM chunks c WHERE c.file_id = f.id)
        """
    ).fetchall()
    for row in rows:
        conn.execute("UPDATE files SET status = 'accepted', reason = '' WHERE id = ?", (row["id"],))
        restored += 1
    staging = conn.execute("SELECT id FROM files WHERE status = 'staging'").fetchall()
    for row in staging:
        conn.execute("DELETE FROM events WHERE file_id = ?", (row["id"],))
        conn.execute("DELETE FROM files WHERE id = ?", (row["id"],))
    if restored or staging:
        conn.commit()
    return restored


def reparse_investigation(conn: sqlite3.Connection, investigation_id: str) -> None:
    repair_stored_files(conn)
    conn.execute("DELETE FROM events WHERE investigation_id = ?", (investigation_id,))
    trust = conn.execute("SELECT trust_forwarded_client FROM investigations WHERE id = ?", (investigation_id,)).fetchone()
    trust_forwarded = bool(trust["trust_forwarded_client"]) if trust else False
    for row in conn.execute("SELECT id, filename FROM files WHERE investigation_id = ? AND status = 'accepted'", (investigation_id,)):
        _parse_stored_file(conn, investigation_id, int(row["id"]), row["filename"], trust_forwarded)
    conn.commit()


def _record_notice(conn: sqlite3.Connection, investigation_id: str, filename: str, reason: str) -> None:
    conn.execute(
        "INSERT INTO ingest_rejections(investigation_id, filename, reason, recorded_at) VALUES (?, ?, ?, ?)",
        (investigation_id, filename, reason, utc_now()),
    )
    conn.commit()


def _record_rejected(conn: sqlite3.Connection, investigation_id: str, filename: str, reason: str) -> None:
    existing = conn.execute(
        "SELECT id, status, sha256, chunk_count FROM files WHERE investigation_id = ? AND filename = ?",
        (investigation_id, filename),
    ).fetchone()
    _record_notice(conn, investigation_id, filename, reason)
    if existing and existing["status"] == "accepted":
        return
    if existing and existing["sha256"] and int(existing["chunk_count"] or 0) > 0:
        conn.execute("UPDATE files SET status = 'accepted', reason = '' WHERE id = ?", (existing["id"],))
        conn.commit()
        return
    conn.execute(
        """
        INSERT INTO files(investigation_id, filename, sha256, size_bytes, detected_format, status, reason, chunk_count)
        VALUES (?, ?, '', 0, '', 'rejected', ?, 0)
        ON CONFLICT(investigation_id, filename) DO UPDATE SET status = 'rejected', reason = excluded.reason
        """,
        (investigation_id, filename, reason),
    )
    conn.commit()


def _store_one(
    conn: sqlite3.Connection,
    investigation_id: str,
    filename: str,
    path: Path | None,
    raw: bytes | None,
    trust_forwarded_client: bool,
) -> str | None:
    size = path.stat().st_size if path else len(raw or b"")
    if size > MAX_FILE_BYTES:
        return f"{filename} is larger than {MAX_FILE_BYTES // (1024 * 1024)} MB. {UPLOAD_INSTEAD}"
    previous = conn.execute(
        "SELECT id, sha256, size_bytes, status FROM files WHERE investigation_id = ? AND filename = ?",
        (investigation_id, filename),
    ).fetchone()
    accepted_count = conn.execute(
        "SELECT COUNT(*) AS n FROM files WHERE investigation_id = ? AND status = 'accepted'",
        (investigation_id,),
    ).fetchone()["n"]
    replacing = bool(previous and previous["status"] == "accepted")
    if not replacing and accepted_count >= MAX_INVESTIGATION_FILES:
        return f"{filename} was rejected because this investigation already stores {MAX_INVESTIGATION_FILES} files."

    digest = hashlib.sha256()
    skipped: list[dict[str, Any]] = []
    sample_parts: list[str] = []
    start_line = 1
    current: list[str] = []
    current_bytes = 0
    line_no = 0
    chunk_index = 0
    staging = conn.execute(
        """
        INSERT INTO files(investigation_id, filename, sha256, size_bytes, detected_format, status, reason, chunk_count)
        VALUES (?, ?, '', ?, '', 'staging', '', 0)
        """,
        (investigation_id, f".staging-{filename}-{os.urandom(4).hex()}", size),
    )
    file_id = int(staging.lastrowid)
    handle = path.open("rb") if path else None

    def flush_chunk(end_line: int) -> None:
        nonlocal start_line, current, current_bytes, chunk_index
        if not current:
            return
        text = "".join(current)
        conn.execute(
            "INSERT INTO chunks(file_id, chunk_index, start_line, end_line, text) VALUES (?, ?, ?, ?, ?)",
            (file_id, chunk_index, start_line, end_line, text),
        )
        if len(sample_parts) < 3:
            sample_parts.append(text)
        chunk_index += 1
        start_line = end_line + 1
        current = []
        current_bytes = 0

    try:
        source = handle if handle else _BytesReader(raw or b"")
        for line_no, payload, overlong in _iter_lines(source):
            digest.update(payload if not overlong else b"")
            if overlong:
                skipped.append({"line": line_no, "reason": f"Line is longer than {MAX_LINE_BYTES} bytes and could not be parsed."})
                continue
            try:
                text = payload.decode("utf-8-sig" if line_no == 1 else "utf-8")
            except UnicodeDecodeError:
                skipped.append({"line": line_no, "reason": "Line is not UTF-8 text and could not be parsed."})
                continue
            current.append(text)
            current_bytes += len(payload)
            if current_bytes >= chunk_bytes():
                flush_chunk(line_no)
        flush_chunk(line_no)
        conn.commit()
    except Exception:
        conn.execute("DELETE FROM files WHERE id = ?", (file_id,))
        conn.commit()
        raise
    finally:
        if handle:
            handle.close()

    def drop_staging() -> None:
        conn.execute("DELETE FROM files WHERE id = ?", (file_id,))
        conn.commit()

    sample = "".join(sample_parts)[:262144]
    if not sample.strip() and not skipped:
        drop_staging()
        return f"{filename} is empty. {UPLOAD_INSTEAD}"
    parsed, reason = classify_and_parse(filename, sample.encode("utf-8"), trust_forwarded_client=trust_forwarded_client)
    if reason and chunk_index == 0:
        drop_staging()
        return reason
    if reason:
        kind = detect_supported_kind(sample)
        if not kind:
            drop_staging()
            return reason
    else:
        kind = parsed["detected_format"] if parsed else detect_supported_kind(sample)
    sha = digest.hexdigest()
    if previous and previous["status"] == "accepted" and previous["sha256"] == sha:
        drop_staging()
        return f"{filename} was uploaded more than once. Identical events from the duplicate copy were not counted again."
    same_content = conn.execute(
        """
        SELECT filename FROM files
        WHERE investigation_id = ? AND status = 'accepted' AND sha256 = ? AND filename != ?
        """,
        (investigation_id, sha, filename),
    ).fetchone()
    if same_content:
        drop_staging()
        return (
            f"{filename} has the same content as {same_content['filename']} already stored in this investigation. "
            "The duplicate copy was not stored."
        )
    stored = conn.execute(
        "SELECT COALESCE(SUM(size_bytes), 0) AS n FROM files WHERE investigation_id = ? AND status = 'accepted'",
        (investigation_id,),
    ).fetchone()["n"]
    if replacing:
        stored -= int(previous["size_bytes"] or 0)
    if stored + size > MAX_TOTAL_BYTES:
        drop_staging()
        return f"{filename} was rejected because the investigation would exceed {MAX_TOTAL_BYTES // (1024 * 1024)} MB."
    if previous:
        conn.execute("DELETE FROM events WHERE file_id = ?", (previous["id"],))
        conn.execute("DELETE FROM files WHERE id = ?", (previous["id"],))
        conn.execute(
            "DELETE FROM skipped_lines WHERE investigation_id = ? AND filename = ?",
            (investigation_id, filename),
        )
        conn.commit()
    conn.execute(
        """
        UPDATE files SET filename = ?, sha256 = ?, size_bytes = ?, detected_format = ?, status = 'accepted', reason = '', chunk_count = ?
        WHERE id = ?
        """,
        (filename, sha, size, kind, chunk_index, file_id),
    )
    for item in skipped:
        conn.execute(
            "INSERT INTO skipped_lines(investigation_id, filename, line_no, reason) VALUES (?, ?, ?, ?)",
            (investigation_id, filename, item["line"], item["reason"]),
        )
    conn.commit()
    parse_reason = _parse_stored_file(conn, investigation_id, file_id, filename, trust_forwarded_client)
    if parse_reason:
        conn.execute("DELETE FROM files WHERE id = ?", (file_id,))
        conn.execute("DELETE FROM events WHERE file_id = ?", (file_id,))
        conn.commit()
        return parse_reason
    return None


def _parse_stored_file(
    conn: sqlite3.Connection,
    investigation_id: str,
    file_id: int,
    filename: str,
    trust_forwarded_client: bool,
) -> str | None:
    def iter_chunks() -> Iterable[sqlite3.Row]:
        cursor = conn.execute(
            "SELECT chunk_index, text FROM chunks WHERE file_id = ? ORDER BY chunk_index",
            (file_id,),
        )
        while True:
            batch = cursor.fetchmany(1)
            if not batch:
                break
            yield batch[0]

    sample_parts = []
    kind = None
    for index, row in enumerate(iter_chunks()):
        if index < 3:
            sample_parts.append(row["text"])
        elif kind is None:
            kind = detect_supported_kind(row["text"][:262144])
            if kind:
                break
    sample = "".join(sample_parts)[:262144]
    if kind is None:
        kind = detect_supported_kind(sample)
    if not kind:
        return f"{filename} is not a supported web, authentication, or process log. {UPLOAD_INSTEAD}"
    event_count = 0
    parsed_lines = 0
    skipped_irrelevant = 0
    skipped_unrecognized = 0
    log_source = "http_access" if kind == "http_access" else ("auth" if str(kind).startswith("auth") else "process")

    def store_event(event: dict[str, Any], chunk_index: int | None) -> None:
        nonlocal event_count
        event["source_file"] = filename
        event["log_source"] = log_source
        if chunk_index is not None:
            event["chunk_index"] = chunk_index
        conn.execute(
            "INSERT INTO events(investigation_id, file_id, chunk_index, payload) VALUES (?, ?, ?, ?)",
            (investigation_id, file_id, event.get("chunk_index"), json.dumps(event)),
        )
        event_count += 1

    if kind == "process_auditd":
        def audit_lines() -> Iterable[str]:
            for row in iter_chunks():
                for line in row["text"].splitlines():
                    yield line

        for event in parse_auditd_lines(audit_lines()):
            store_event(event, event.get("chunk_index"))
        for row in iter_chunks():
            part = classify_log_lines(row["text"], kind)
            parsed_lines += part["parsed_lines"]
            skipped_irrelevant += part["skipped_irrelevant"]
            skipped_unrecognized += part["skipped_unrecognized"]
    else:
        csv_header = ""
        for row in iter_chunks():
            text = row["text"]
            if kind == "http_access":
                chunk_events = [event for event in parse_access_log(text) if event.get("event_type") == "http"]
                chunk_events = apply_forwarded_client(chunk_events, trust_forwarded_client)
            elif kind == "auth_linux":
                chunk_events = parse_authlog(text)
            elif kind in {"auth_windows_csv", "process_windows_csv"}:
                if not csv_header:
                    csv_header = text.splitlines()[0] if text.splitlines() else ""
                    chunk_events = _parse_csv_kind(kind, text)
                else:
                    chunk_events = _parse_csv_kind(kind, csv_header + "\n" + text)
            else:
                chunk_events = []
            part = classify_log_lines(text, kind)
            parsed_lines += part["parsed_lines"]
            skipped_irrelevant += part["skipped_irrelevant"]
            skipped_unrecognized += part["skipped_unrecognized"]
            for event in chunk_events:
                store_event(event, row["chunk_index"])
    counts = {
        "parsed_lines": parsed_lines,
        "skipped_irrelevant": skipped_irrelevant,
        "skipped_unrecognized": skipped_unrecognized,
        "skipped_lines": skipped_irrelevant + skipped_unrecognized,
    }
    if event_count == 0:
        return f"{filename} matched a supported log type but produced no events. {UPLOAD_INSTEAD}"
    skipped_count = conn.execute(
        "SELECT COUNT(*) AS n FROM skipped_lines WHERE investigation_id = ? AND filename = ?",
        (investigation_id, filename),
    ).fetchone()["n"]
    conn.execute(
        """
        UPDATE files SET detected_format = ?, parsed_lines = ?, skipped_lines = ?, skipped_irrelevant = ?, skipped_unrecognized = ?, status = 'accepted'
        WHERE id = ?
        """,
        (
            kind,
            counts["parsed_lines"],
            counts["skipped_lines"] + skipped_count,
            counts["skipped_irrelevant"],
            counts["skipped_unrecognized"] + skipped_count,
            file_id,
        ),
    )
    conn.commit()
    return None


def _parse_csv_kind(kind: str, text: str) -> list[dict[str, Any]]:
    from artex_detect.log_intake import parse_windows_auth_csv, parse_windows_process_csv

    if kind == "auth_windows_csv":
        return parse_windows_auth_csv(text)
    return parse_windows_process_csv(text)


def _extract_zip_to_dir(
    archive_name: str,
    path: Path | None,
    raw: bytes | None,
    temp_dir: Path,
) -> tuple[list[tuple[str, Path | None, bytes | None]], list[dict[str, str]]]:
    rejected: list[dict[str, str]] = []
    members: list[tuple[str, Path | None, bytes | None]] = []
    size = path.stat().st_size if path else len(raw or b"")
    if size > MAX_FILE_BYTES:
        return [], [_reject(archive_name, f"{archive_name} is larger than {MAX_FILE_BYTES // (1024 * 1024)} MB.")]
    try:
        archive = zipfile.ZipFile(path if path else __import__("io").BytesIO(raw or b""))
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
        safe_name = member.replace("\\", "/").split("/")[-1] or "member"
        target = temp_dir / f"{len(members)}-{safe_name}"
        written = 0
        try:
            with archive.open(info) as source, target.open("wb") as dest:
                _chmod(target, 0o600)
                while True:
                    block = source.read(65536)
                    if not block:
                        break
                    written += len(block)
                    if written > MAX_FILE_BYTES or written > info.file_size + 1024:
                        raise ValueError("member expanded past its declared size")
                    dest.write(block)
        except Exception:
            if target.exists():
                target.unlink()
            rejected.append(_reject(label, f"{member} could not be extracted from {archive_name}."))
            continue
        members.append((member.replace("\\", "/"), target, None))
    if not members and not rejected:
        rejected.append(_reject(archive_name, f"{archive_name} contains no log files. {UPLOAD_INSTEAD}"))
    return members, rejected


def _iter_lines(source: Any) -> Iterable[tuple[int, bytes, bool]]:
    buf = b""
    line_no = 0
    discarding = False
    while True:
        block = source.read(65536)
        if not block:
            break
        buf += block
        while True:
            if discarding:
                nl = buf.find(b"\n")
                if nl < 0:
                    buf = b""
                    break
                buf = buf[nl + 1 :]
                discarding = False
                continue
            nl = buf.find(b"\n")
            if nl < 0:
                if len(buf) > MAX_LINE_BYTES:
                    line_no += 1
                    yield line_no, b"", True
                    discarding = True
                    buf = b""
                break
            line = buf[: nl + 1]
            buf = buf[nl + 1 :]
            line_no += 1
            if len(line) > MAX_LINE_BYTES:
                yield line_no, b"", True
            else:
                yield line_no, line, False
    if buf and not discarding:
        line_no += 1
        if len(buf) > MAX_LINE_BYTES:
            yield line_no, b"", True
        else:
            yield line_no, buf, False


class _BytesReader:
    def __init__(self, raw: bytes) -> None:
        self.raw = raw
        self.offset = 0

    def read(self, size: int) -> bytes:
        chunk = self.raw[self.offset : self.offset + size]
        self.offset += len(chunk)
        return chunk


def _new_id(name: str | None) -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
    suffix = os.urandom(3).hex()
    base = "".join(ch.lower() if ch.isalnum() else "-" for ch in (name or "investigation")).strip("-") or "investigation"
    return f"{base[:40]}-{stamp}-{suffix}"


def _cleanup_dir(path: Path) -> None:
    if not path.exists():
        return
    for child in path.iterdir():
        if child.is_file():
            child.unlink()
    path.rmdir()
