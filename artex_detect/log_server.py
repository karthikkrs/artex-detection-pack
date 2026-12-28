"""Localhost-only log analysis server. Uploaded logs are not forwarded anywhere."""

from __future__ import annotations

import json
import re
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable
from urllib.parse import parse_qs, urlparse

from artex_detect.github_client import GitHubAuthError, GitHubClient, RateLimitExceeded
from artex_detect.log_analyze import analyze_investigation, analyze_uploads
from artex_detect.log_intake import MAX_BODY_BYTES
from artex_detect.log_store import (
    create_investigation,
    delete_investigation,
    ingest_uploads,
    investigation_summary,
    list_investigations,
    open_store,
)
from artex_detect.log_sources import instructions_payload
from artex_detect.log_ui import render_analyze_page
from artex_detect.token_store import (
    remove_token,
    resolve_token,
    scrub,
    set_session_token,
    status,
    store_persistent,
    token_from_gh,
    token_instructions,
)
from artex_detect.schedule import disable_daily_update, enable_daily_update, freshness
from artex_detect.update import run_unified_update
from artex_detect.versions import search_versions


MAX_BODY = MAX_BODY_BYTES
UI_SLOT = "ui"


def serve(
    root: Path,
    host: str = "127.0.0.1",
    port: int = 8765,
    updater: Callable[..., dict[str, Any]] | None = None,
) -> ThreadingHTTPServer:
    if host not in {"127.0.0.1", "localhost", "::1"}:
        raise ValueError("The log analyzer binds to localhost only.")

    csrf = secrets.token_urlsafe(32)
    job_lock = threading.Lock()
    job: dict[str, Any] = {"running": False, "events": [], "result": None, "error": None}
    catalog_cache: dict[str, Any] = {"mtime": None, "doc": None}

    def load_catalog() -> dict[str, Any]:
        path = root / "data" / "versions.json"
        mtime = path.stat().st_mtime if path.exists() else None
        if catalog_cache["doc"] is None or catalog_cache["mtime"] != mtime:
            catalog_cache["doc"] = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {"versions": []}
            catalog_cache["mtime"] = mtime
        return catalog_cache["doc"]

    def default_updater(token: str | None, progress: Callable[[dict[str, Any]], None]) -> dict[str, Any]:
        client = GitHubClient(token=token, read_environment=False, on_progress=progress)
        return run_unified_update(root, client, progress=progress)

    run_update = updater or default_updater

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A003
            return

        def do_GET(self) -> None:  # noqa: N802
            path = urlparse(self.path).path
            if path in {"/", "/analyze"}:
                body = render_analyze_page(csrf).encode("utf-8")
                self._send(200, body, "text/html; charset=utf-8")
                return
            if path == "/api/instructions":
                self._send_json(200, instructions_payload())
                return
            if path == "/api/token/status":
                self._send_json(200, status(UI_SLOT))
                return
            if path == "/api/token/instructions":
                self._send_json(200, token_instructions())
                return
            if path == "/api/freshness":
                self._send_json(200, freshness())
                return
            if path == "/api/update/status":
                with job_lock:
                    payload = {
                        "running": job["running"],
                        "events": list(job["events"]),
                        "result": job["result"],
                        "error": job["error"],
                    }
                self._send_json(200, scrub(payload))
                return
            if path == "/health":
                self._send_json(200, {"ok": True, "privacy": "localhost only"})
                return
            if path == "/api/investigations":
                conn = open_store()
                try:
                    self._send_json(200, {"investigations": list_investigations(conn)})
                finally:
                    conn.close()
                return
            if path.startswith("/api/investigations/"):
                investigation_id = path.rsplit("/", 1)[-1]
                conn = open_store()
                try:
                    summary = investigation_summary(conn, investigation_id)
                finally:
                    conn.close()
                if summary is None:
                    self._send_json(404, {"error": "Investigation not found."})
                    return
                self._send_json(200, summary)
                return
            if path == "/api/versions":
                query = parse_qs(urlparse(self.path).query)
                try:
                    page = int((query.get("page") or ["1"])[0])
                    page_size = int((query.get("page_size") or ["50"])[0])
                except ValueError:
                    self._send_json(400, {"error": "page and page_size must be integers"})
                    return
                payload = search_versions(
                    load_catalog(),
                    query=(query.get("q") or [""])[0],
                    page=page,
                    page_size=page_size,
                )
                self._send_json(200, payload)
                return
            self._send_json(404, {"error": "not found"})

        def do_POST(self) -> None:  # noqa: N802
            if not self._same_site():
                self._send_json(403, {"error": "Cross-site requests are blocked."})
                return
            path = urlparse(self.path).path
            if path == "/api/analyze":
                self._analyze()
                return
            if path == "/api/investigations":
                self._store_and_analyze()
                return
            if path == "/api/investigations/analyze":
                self._rerun()
                return
            if path == "/api/investigations/delete":
                self._delete_investigation()
                return
            if path == "/api/token":
                self._save_token()
                return
            if path == "/api/token/remove":
                self._send_json(200, remove_token(UI_SLOT))
                return
            if path == "/api/update":
                self._start_update()
                return
            if path == "/api/schedule/enable":
                self._send_json(200, enable_daily_update(root))
                return
            if path == "/api/schedule/disable":
                self._send_json(200, disable_daily_update())
                return
            self._send_json(404, {"error": "not found"})

        def _same_site(self) -> bool:
            supplied = self.headers.get("X-ARTEX-CSRF") or ""
            if not secrets.compare_digest(supplied, csrf):
                return False
            origin = self.headers.get("Origin") or ""
            referer = self.headers.get("Referer") or ""
            host_header = self.headers.get("Host") or ""
            allowed = {
                f"http://127.0.0.1:{self.server.server_address[1]}",
                f"http://localhost:{self.server.server_address[1]}",
            }
            if origin:
                return origin in allowed
            if referer:
                return any(referer.startswith(item + "/") or referer == item for item in allowed)
            # Non-browser clients used by local tests must still present the CSRF token.
            return host_header.split(":")[0] in {"127.0.0.1", "localhost"}

        def _read_json(self) -> dict[str, Any] | None:
            length = int(self.headers.get("Content-Length") or 0)
            if length <= 0 or length > MAX_BODY:
                self._send_json(400, {"error": "Send a JSON body smaller than the local request limit."})
                return None
            raw = self.rfile.read(length)
            try:
                payload = json.loads(raw.decode("utf-8"))
            except json.JSONDecodeError:
                self._send_json(400, {"error": "Send JSON."})
                return None
            if not isinstance(payload, dict):
                self._send_json(400, {"error": "Send a JSON object."})
                return None
            return payload

        def _analyze(self) -> None:
            self._store_and_analyze()

        def _store_and_analyze(self) -> None:
            content_type = self.headers.get("Content-Type") or ""
            investigation_id = ""
            trust = False
            uploads: list[dict[str, Any]] = []
            temp_paths: list[Path] = []
            if content_type.startswith("multipart/form-data"):
                parsed = self._read_multipart()
                if parsed is None:
                    return
                investigation_id = str(parsed.get("investigation") or "")
                trust = str(parsed.get("trust_forwarded_client") or "") in {"1", "true", "on"}
                uploads = list(parsed.get("uploads") or [])
                temp_paths = list(parsed.get("temp_paths") or [])
            else:
                payload = self._read_json()
                if payload is None:
                    return
                investigation_id = str(payload.get("investigation") or "")
                trust = bool(payload.get("trust_forwarded_client"))
                uploads = list(payload.get("uploads") or [])
                if payload.get("zip_base64"):
                    uploads.append({"filename": str(payload.get("zip_filename") or "logs.zip"), "content_base64": payload["zip_base64"]})
            if not uploads and not investigation_id:
                self._send_json(400, {"error": "Choose several log files, or one ZIP that contains them."})
                return
            conn = open_store()
            try:
                investigation_id = create_investigation(conn, investigation_id or None, investigation_id or None)
                if uploads:
                    ingest_uploads(conn, investigation_id, uploads, trust_forwarded_client=trust)
                elif investigation_summary(conn, investigation_id) is None:
                    self._send_json(404, {"error": "Investigation not found."})
                    return
            finally:
                conn.close()
                for path in temp_paths:
                    if path.exists():
                        path.unlink()
            try:
                result = analyze_investigation(root, investigation_id, trust_forwarded_client=trust)
            except KeyError:
                self._send_json(404, {"error": "Investigation not found."})
                return
            self._send_json(200, scrub(result))

        def _rerun(self) -> None:
            payload = self._read_json()
            if payload is None:
                return
            investigation_id = str(payload.get("investigation") or "")
            if not investigation_id:
                self._send_json(400, {"error": "Choose an investigation to analyze again."})
                return
            try:
                result = analyze_investigation(
                    root,
                    investigation_id,
                    trust_forwarded_client=bool(payload.get("trust_forwarded_client")),
                )
            except KeyError:
                self._send_json(404, {"error": "Investigation not found."})
                return
            self._send_json(200, scrub(result))

        def _delete_investigation(self) -> None:
            payload = self._read_json()
            if payload is None:
                return
            investigation_id = str(payload.get("investigation") or "")
            conn = open_store()
            try:
                deleted = delete_investigation(conn, investigation_id)
            finally:
                conn.close()
            if not deleted:
                self._send_json(404, {"error": "Investigation not found."})
                return
            self._send_json(200, {"deleted": True, "investigation": investigation_id})

        def _read_multipart(self) -> dict[str, Any] | None:
            length = int(self.headers.get("Content-Length") or 0)
            if length <= 0 or length > MAX_BODY:
                self._send_json(400, {"error": "Send an upload smaller than the local request limit."})
                return None
            content_type = self.headers.get("Content-Type") or ""
            marker = "boundary="
            if marker not in content_type:
                self._send_json(400, {"error": "The upload is missing a multipart boundary."})
                return None
            boundary = content_type.split(marker, 1)[1].strip().strip('"').encode("utf-8")
            raw = self.rfile.read(length)
            uploads = []
            fields: dict[str, Any] = {"uploads": uploads, "temp_paths": []}
            for part in raw.split(b"--" + boundary):
                if b"Content-Disposition:" not in part:
                    continue
                header, _, body = part.partition(b"\r\n\r\n")
                if not body:
                    continue
                if body.endswith(b"\r\n"):
                    body = body[:-2]
                disposition = header.decode("utf-8", "replace")
                name = _disposition_value(disposition, "name")
                filename = _disposition_value(disposition, "filename")
                if filename:
                    uploads.append({"filename": filename, "raw": body})
                elif name:
                    fields[name] = body.decode("utf-8", "replace")
            return fields

        def _save_token(self) -> None:
            payload = self._read_json()
            if payload is None:
                return
            token = ""
            if payload.get("use_gh"):
                token = token_from_gh() or ""
            else:
                token = str(payload.get("token") or "").strip()
            if not token:
                self._send_json(400, {"error": "Enter a GitHub token, or use the GitHub CLI login."})
                return
            try:
                set_session_token(token, UI_SLOT)
                storage = "memory"
                if payload.get("persist"):
                    storage = store_persistent(token, project_root=root)
            except (ValueError, RuntimeError) as exc:
                self._send_json(400, {"error": str(exc)})
                return
            self._send_json(200, {
                "ok": True,
                "persistent": bool(payload.get("persist")),
                "storage": storage,
                "note": "The token was stored for this analyzer. The value is not returned.",
            })

        def _start_update(self) -> None:
            payload = self._read_json()
            if payload is None:
                return
            posted = str(payload.get("token") or "").strip()
            if posted:
                try:
                    set_session_token(posted, UI_SLOT)
                except ValueError as exc:
                    self._send_json(400, {"error": str(exc)})
                    return
            resolved = resolve_token(slot=UI_SLOT, allow_prompt=False)
            with job_lock:
                if job["running"]:
                    self._send_json(409, {"error": "An update is already running."})
                    return
                job["running"] = True
                job["events"] = []
                job["result"] = None
                job["error"] = None

            def progress(event: dict[str, Any]) -> None:
                with job_lock:
                    job["events"].append(scrub(event, [resolved.token] if resolved.token else None))

            def worker() -> None:
                try:
                    result = run_update(resolved.token, progress)
                    with job_lock:
                        job["result"] = scrub(result, [resolved.token] if resolved.token else None)
                except GitHubAuthError as exc:
                    with job_lock:
                        job["error"] = {"error": str(exc), "kept_previous": True}
                except RateLimitExceeded as exc:
                    with job_lock:
                        job["error"] = {
                            "error": "GitHub rate limit stopped the update. The last good data was kept.",
                            "rate_remaining": exc.remaining,
                            "rate_reset": exc.reset_epoch,
                            "kept_previous": True,
                        }
                except Exception as exc:  # noqa: BLE001 - surface a safe error to the local UI
                    with job_lock:
                        job["error"] = {
                            "error": scrub(str(exc), [resolved.token] if resolved.token else None),
                            "kept_previous": True,
                        }
                finally:
                    with job_lock:
                        job["running"] = False

            threading.Thread(target=worker, daemon=True).start()
            self._send_json(202, {"ok": True, "started": True, "token_source": resolved.source})

        def _send_json(self, status_code: int, payload: dict) -> None:
            body = json.dumps(scrub(payload), indent=2).encode("utf-8")
            self._send(status_code, body, "application/json; charset=utf-8")

        def _send(self, status_code: int, body: bytes, content_type: str) -> None:
            self.send_response(status_code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer((host, port), Handler)
    return server


def _disposition_value(header: str, key: str) -> str:
    disposition = ""
    for line in header.replace("\r", "").split("\n"):
        if line.lower().startswith("content-disposition:"):
            disposition = line.split(":", 1)[1]
            break
    if not disposition:
        disposition = header
    match = re.search(rf'(?:^|;)\s*{re.escape(key)}=("(?:\\.|[^"])*"|[^;]*)', disposition, re.I)
    if not match:
        return ""
    value = match.group(1).strip()
    if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
        value = value[1:-1]
    return value
