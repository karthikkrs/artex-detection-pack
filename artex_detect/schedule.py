"""Optional daily local update. Nothing is scheduled until the user enables it."""

from __future__ import annotations

import json
import os
import platform
import shutil
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from artex_detect.token_store import config_dir


STALE_AFTER = timedelta(hours=36)
TASK_NAME = "ARTEXDetectionPackDailyUpdate"


def status_path() -> Path:
    return config_dir() / "update-status.json"


def schedule_path() -> Path:
    return config_dir() / "daily-update.json"


def load_status() -> dict[str, Any]:
    path = status_path()
    if not path.exists():
        return {}
    return json.loads(path.read_text(encoding="utf-8"))


def record_success(summary: dict[str, Any]) -> dict[str, Any]:
    status = load_status()
    status["last_success_at"] = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
    status["last_result"] = {
        "added_versions": summary.get("changes", {}).get("added_versions") or [],
        "added_forks": summary.get("changes", {}).get("added_forks") or [],
        "changed_fingerprints": summary.get("changes", {}).get("changed_fingerprints") or {},
        "community_commit": (summary.get("community") or {}).get("commit"),
    }
    status_path().parent.mkdir(parents=True, exist_ok=True)
    status_path().write_text(json.dumps(status, indent=2) + "\n", encoding="utf-8")
    return freshness()


def freshness(now: datetime | None = None) -> dict[str, Any]:
    status = load_status()
    current = now or datetime.now(timezone.utc)
    last = status.get("last_success_at")
    stale = True
    age_hours = None
    if last:
        parsed = datetime.fromisoformat(last.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        age = current - parsed
        age_hours = round(age.total_seconds() / 3600, 1)
        stale = age > STALE_AFTER
    schedule = load_schedule()
    warning = None
    if not last:
        warning = "No successful update has been recorded on this computer. Catalog data may be stale."
    elif stale:
        warning = f"Catalog data is stale. The last successful update was {last}."
    return {
        "last_success_at": last,
        "age_hours": age_hours,
        "stale": stale,
        "warning": warning,
        "daily_update_enabled": bool(schedule.get("enabled")),
        "last_result": status.get("last_result") or {},
    }


def load_schedule() -> dict[str, Any]:
    path = schedule_path()
    if not path.exists():
        return {"enabled": False}
    return json.loads(path.read_text(encoding="utf-8"))


def enable_daily_update(root: Path) -> dict[str, Any]:
    backend = os.environ.get("ARTEX_SCHEDULE_BACKEND") or _detect_backend()
    command = _update_command(root)
    installed = _install(backend, command, root)
    payload = {
        "enabled": True,
        "backend": backend,
        "command": command,
        "installed": installed,
        "note": "Daily update uses the GitHub token already saved for this user. The token is not written into the schedule.",
    }
    schedule_path().parent.mkdir(parents=True, exist_ok=True)
    schedule_path().write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return payload


def disable_daily_update() -> dict[str, Any]:
    current = load_schedule()
    backend = current.get("backend") or os.environ.get("ARTEX_SCHEDULE_BACKEND") or _detect_backend()
    removed = _uninstall(backend)
    payload = {"enabled": False, "backend": backend, "removed": removed}
    schedule_path().parent.mkdir(parents=True, exist_ok=True)
    schedule_path().write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return payload


def _update_command(root: Path) -> list[str]:
    return [sys.executable, "-m", "artex_detect", "update", "--no-prompt", "--scheduled", "--root", str(root)]


def _detect_backend() -> str:
    system = platform.system()
    if system == "Darwin":
        return "launchd"
    if system == "Windows":
        return "schtasks"
    if shutil.which("systemctl"):
        return "systemd"
    return "cron"


def _install(backend: str, command: list[str], root: Path) -> str:
    if backend == "fake":
        marker = config_dir() / "daily-update.enabled"
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.write_text("enabled\n", encoding="utf-8")
        return str(marker)
    if backend == "launchd":
        return _install_launchd(command, root)
    if backend == "schtasks":
        return _install_schtasks(command)
    if backend == "systemd":
        return _install_systemd(command, root)
    return _install_cron(command, root)


def _uninstall(backend: str) -> bool:
    if backend == "fake":
        marker = config_dir() / "daily-update.enabled"
        if marker.exists():
            marker.unlink()
        return True
    if backend == "launchd":
        plist = Path.home() / "Library" / "LaunchAgents" / "com.artex.detectionpack.update.plist"
        subprocess.run(["launchctl", "unload", str(plist)], capture_output=True, check=False)
        if plist.exists():
            plist.unlink()
        return True
    if backend == "schtasks":
        subprocess.run(["schtasks", "/Delete", "/TN", TASK_NAME, "/F"], capture_output=True, check=False)
        return True
    if backend == "systemd":
        unit_dir = Path.home() / ".config" / "systemd" / "user"
        subprocess.run(["systemctl", "--user", "disable", "--now", "artex-detection-pack-update.timer"], capture_output=True, check=False)
        for name in ("artex-detection-pack-update.timer", "artex-detection-pack-update.service"):
            path = unit_dir / name
            if path.exists():
                path.unlink()
        subprocess.run(["systemctl", "--user", "daemon-reload"], capture_output=True, check=False)
        return True
    return _remove_cron()


def _install_launchd(command: list[str], root: Path) -> str:
    plist = Path.home() / "Library" / "LaunchAgents" / "com.artex.detectionpack.update.plist"
    plist.parent.mkdir(parents=True, exist_ok=True)
    args = "".join(f"<string>{_xml(part)}</string>" for part in command)
    plist.write_text(
        f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>com.artex.detectionpack.update</string>
<key>WorkingDirectory</key><string>{_xml(str(root))}</string>
<key>ProgramArguments</key><array>{args}</array>
<key>StartCalendarInterval</key><dict><key>Hour</key><integer>3</integer><key>Minute</key><integer>15</integer></dict>
</dict></plist>
""",
        encoding="utf-8",
    )
    subprocess.run(["launchctl", "load", str(plist)], capture_output=True, check=False)
    return str(plist)


def _install_systemd(command: list[str], root: Path) -> str:
    unit_dir = Path.home() / ".config" / "systemd" / "user"
    unit_dir.mkdir(parents=True, exist_ok=True)
    service = unit_dir / "artex-detection-pack-update.service"
    timer = unit_dir / "artex-detection-pack-update.timer"
    service.write_text(
        "[Unit]\nDescription=ARTEX detection pack daily update\n\n"
        f"[Service]\nType=oneshot\nWorkingDirectory={root}\nExecStart={' '.join(command)}\n",
        encoding="utf-8",
    )
    timer.write_text(
        "[Unit]\nDescription=Daily ARTEX detection pack update\n\n"
        "[Timer]\nOnCalendar=*-*-* 03:15:00\nPersistent=true\n\n"
        "[Install]\nWantedBy=timers.target\n",
        encoding="utf-8",
    )
    subprocess.run(["systemctl", "--user", "daemon-reload"], capture_output=True, check=False)
    subprocess.run(["systemctl", "--user", "enable", "--now", "artex-detection-pack-update.timer"], capture_output=True, check=False)
    return str(timer)


def _install_cron(command: list[str], root: Path) -> str:
    line = f"15 3 * * * cd {root} && {' '.join(command)} # artex-detection-pack-daily-update"
    existing = subprocess.run(["crontab", "-l"], capture_output=True, text=True, check=False)
    body = existing.stdout if existing.returncode == 0 else ""
    lines = [row for row in body.splitlines() if "artex-detection-pack-daily-update" not in row]
    lines.append(line)
    subprocess.run(["crontab", "-"], input="\n".join(lines) + "\n", text=True, check=False)
    return "crontab"


def _remove_cron() -> bool:
    existing = subprocess.run(["crontab", "-l"], capture_output=True, text=True, check=False)
    if existing.returncode != 0:
        return True
    lines = [row for row in existing.stdout.splitlines() if "artex-detection-pack-daily-update" not in row]
    subprocess.run(["crontab", "-"], input="\n".join(lines) + "\n", text=True, check=False)
    return True


def _install_schtasks(command: list[str]) -> str:
    quoted = " ".join(f'"{part}"' if " " in part else part for part in command)
    subprocess.run(
        ["schtasks", "/Create", "/TN", TASK_NAME, "/SC", "DAILY", "/ST", "03:15", "/TR", quoted, "/F"],
        capture_output=True,
        check=False,
    )
    return TASK_NAME


def _xml(value: str) -> str:
    return (
        value.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )
