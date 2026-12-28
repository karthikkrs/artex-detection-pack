"""Produce anonymized alerts locally. This module never sends data anywhere."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

from artex_detect.token_store import scrub


def _hash(value: str, salt: str) -> str:
    return hashlib.sha256(f"{salt}|{value}".encode("utf-8")).hexdigest()[:16]


def anonymize_alert(alert: dict, salt: str) -> dict:
    source = str(alert.get("source") or "")
    return {
        "schema": "artex-detection-pack.anonymized-alert.v1",
        "rule_id": alert.get("rule_id"),
        "title": alert.get("title"),
        "severity": alert.get("severity"),
        "sample_id_hash": _hash(str(alert.get("sample_id") or ""), salt),
        "source_hash": _hash(source, salt) if source else None,
        "first_seen_hour": _hour(alert.get("first_seen")),
        "last_seen_hour": _hour(alert.get("last_seen")),
        "evidence_classes": sorted({_evidence_class(item) for item in alert.get("evidence") or []}),
        "exported_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        "sharing": "local-only; do not include raw logs, credentials, or customer names",
    }


def _hour(value: str | None) -> str | None:
    if not value:
        return None
    text = value.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    return dt.replace(minute=0, second=0, microsecond=0).isoformat()


def _evidence_class(item: str) -> str:
    lower = item.lower()
    if "user_agent" in lower:
        return "user_agent_marker"
    if "secret" in lower or ".env" in lower:
        return "secret_access"
    if "docker" in lower or "privileged" in lower:
        return "docker_abuse"
    if "recon" in lower:
        return "recon"
    if "decoy" in lower:
        return "decoy"
    return "other"


def export_anonymized(alerts: list[dict], dest: Path, salt: str) -> Path:
    dest.parent.mkdir(parents=True, exist_ok=True)
    rows = [anonymize_alert(alert, salt) for alert in alerts]
    dest.write_text(json.dumps(scrub({"alerts": rows, "count": len(rows)}), indent=2) + "\n", encoding="utf-8")
    return dest
