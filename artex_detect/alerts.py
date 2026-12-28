"""Load alert metadata used by the local engine and documentation."""

from __future__ import annotations

from pathlib import Path

import yaml


def load_alert_catalog(root: Path) -> dict:
    path = root / "detections" / "alerts.yaml"
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    return data.get("alerts") or {}
