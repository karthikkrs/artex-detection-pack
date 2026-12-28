"""Bring-your-own GitHub token handling. Tokens are never logged or packaged."""

from __future__ import annotations

import getpass
import json
import os
import re
import shutil
import stat
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable


SERVICE = "artex-detect"
ACCOUNT = "github"
TOKEN_FILENAME = "github-token"

# Synthetic and real GitHub token shapes. Used only to scrub output.
TOKEN_RE = re.compile(
    r"(?:github_pat_[A-Za-z0-9_]{20,}|gh[pousr]_[A-Za-z0-9]{20,}|ARTEX_SYNTHETIC_TOKEN_[A-Za-z0-9_]+)"
)

_SESSION: dict[str, str] = {}


@dataclass
class TokenResolution:
    token: str | None
    source: str
    persistent: bool = False
    storage: str | None = None


def config_dir() -> Path:
    override = os.environ.get("ARTEX_TOKEN_DIR")
    if override:
        return Path(override).expanduser()
    xdg = os.environ.get("XDG_CONFIG_HOME")
    base = Path(xdg).expanduser() if xdg else Path.home() / ".config"
    return base / "artex-detect"


def token_file() -> Path:
    return config_dir() / TOKEN_FILENAME


def redact(text: str, secrets: Iterable[str] | None = None) -> str:
    if not text:
        return text
    cleaned = TOKEN_RE.sub("[redacted-token]", text)
    for secret in secrets or []:
        if secret and secret in cleaned:
            cleaned = cleaned.replace(secret, "[redacted-token]")
    return cleaned


def scrub(value: Any, secrets: Iterable[str] | None = None) -> Any:
    secret_list = [item for item in (secrets or []) if item]
    if isinstance(value, str):
        return redact(value, secret_list)
    if isinstance(value, list):
        return [scrub(item, secret_list) for item in value]
    if isinstance(value, dict):
        return {key: scrub(item, secret_list) for key, item in value.items()}
    return value


def looks_like_token(value: str | None) -> bool:
    if not value:
        return False
    text = value.strip()
    return bool(text) and " " not in text and len(text) >= 8


def prompt_hidden(prompt: str = "GitHub token (input hidden): ") -> str:
    if not sys.stdin.isatty():
        raise RuntimeError("No interactive terminal is available for a hidden token prompt.")
    token = getpass.getpass(prompt)
    return (token or "").strip()


def token_from_env() -> tuple[str | None, str | None]:
    for name in ("GITHUB_TOKEN", "GH_TOKEN"):
        value = (os.environ.get(name) or "").strip()
        if value:
            return value, name
    return None, None


def token_from_gh() -> str | None:
    if not shutil.which("gh"):
        return None
    try:
        proc = subprocess.run(
            ["gh", "auth", "token"],
            capture_output=True,
            text=True,
            timeout=8,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    token = (proc.stdout or "").strip()
    return token or None


def session_token(slot: str = "default") -> str | None:
    return _SESSION.get(slot)


def set_session_token(token: str, slot: str = "default") -> None:
    cleaned = (token or "").strip()
    if not looks_like_token(cleaned):
        raise ValueError("Enter a GitHub token with no spaces.")
    _SESSION[slot] = cleaned


def clear_session_token(slot: str = "default") -> None:
    _SESSION.pop(slot, None)


def keychain_available() -> bool:
    if os.environ.get("ARTEX_TOKEN_BACKEND") == "file":
        return False
    return shutil.which("secret-tool") is not None


def _secret_tool_lookup() -> str | None:
    if not keychain_available():
        return None
    try:
        proc = subprocess.run(
            ["secret-tool", "lookup", "service", SERVICE, "account", ACCOUNT],
            capture_output=True,
            text=True,
            timeout=8,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    token = (proc.stdout or "").strip()
    return token or None


def _secret_tool_store(token: str) -> bool:
    if not keychain_available():
        return False
    try:
        proc = subprocess.run(
            ["secret-tool", "store", "--label=ARTEX detection pack GitHub token", "service", SERVICE, "account", ACCOUNT],
            input=token,
            capture_output=True,
            text=True,
            timeout=8,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return proc.returncode == 0


def _secret_tool_clear() -> None:
    if not shutil.which("secret-tool"):
        return
    try:
        subprocess.run(
            ["secret-tool", "clear", "service", SERVICE, "account", ACCOUNT],
            capture_output=True,
            text=True,
            timeout=8,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return


def _assert_outside_project(path: Path, project_root: Path | None) -> None:
    if project_root is None:
        return
    try:
        path.resolve().relative_to(project_root.resolve())
    except ValueError:
        return
    raise RuntimeError("Refusing to store a token inside the project directory.")


def store_persistent(token: str, project_root: Path | None = None) -> str:
    cleaned = (token or "").strip()
    if not looks_like_token(cleaned):
        raise ValueError("Enter a GitHub token with no spaces.")
    if _secret_tool_store(cleaned):
        return "os_keychain"
    path = token_file()
    _assert_outside_project(path, project_root)
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, stat.S_IRWXU)
    path.write_text(cleaned + "\n", encoding="utf-8")
    os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
    return "user_file"


def load_persistent() -> tuple[str | None, str | None]:
    keychain = _secret_tool_lookup()
    if keychain:
        return keychain, "os_keychain"
    path = token_file()
    if not path.is_file():
        return None, None
    mode = path.stat().st_mode
    if mode & (stat.S_IRWXG | stat.S_IRWXO):
        os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
    token = path.read_text(encoding="utf-8").strip()
    return (token or None), "user_file" if token else None


def remove_token(slot: str = "default") -> dict[str, Any]:
    clear_session_token(slot)
    _secret_tool_clear()
    path = token_file()
    removed_file = False
    if path.exists():
        path.unlink()
        removed_file = True
    env_still_set = bool(token_from_env()[0])
    return {
        "removed_session": True,
        "removed_file": removed_file,
        "environment_still_set": env_still_set,
        "note": (
            "Unset GITHUB_TOKEN and GH_TOKEN in this shell if an environment token should also stop being used."
            if env_still_set
            else "No saved token remains for this pack."
        ),
    }


def resolve_token(
    explicit: str | None = None,
    *,
    slot: str = "default",
    allow_env: bool = True,
    allow_stored: bool = True,
    allow_gh: bool = True,
    allow_prompt: bool = False,
) -> TokenResolution:
    if explicit and explicit.strip():
        return TokenResolution(explicit.strip(), "provided", persistent=False)
    session = session_token(slot)
    if session:
        return TokenResolution(session, "session", persistent=False, storage="memory")
    if allow_env:
        env_token, env_name = token_from_env()
        if env_token:
            return TokenResolution(env_token, f"environment:{env_name}", persistent=False)
    if allow_stored:
        stored, storage = load_persistent()
        if stored:
            return TokenResolution(stored, "stored", persistent=True, storage=storage)
    if allow_gh:
        gh_token = token_from_gh()
        if gh_token:
            return TokenResolution(gh_token, "github_cli", persistent=False)
    if allow_prompt:
        prompted = prompt_hidden()
        if prompted:
            set_session_token(prompted, slot)
            return TokenResolution(prompted, "prompt", persistent=False, storage="memory")
    return TokenResolution(None, "none", persistent=False)


def status(slot: str = "default") -> dict[str, Any]:
    resolved = resolve_token(slot=slot, allow_prompt=False)
    return {
        "configured": bool(resolved.token),
        "source": resolved.source,
        "persistent": resolved.persistent,
        "storage": resolved.storage,
        "keychain_available": keychain_available(),
        "token_file": str(token_file()),
        "note": "The token value is never returned.",
    }


def token_instructions() -> dict[str, Any]:
    return {
        "title": "Create a short-lived read-only GitHub token",
        "why": (
            "Each person uses their own token. The pack never includes a shared token. "
            "The token is sent only to GitHub over HTTPS so updates can read public repositories."
        ),
        "steps": [
            "Sign in to GitHub and verify your email address if GitHub asks.",
            "Open the profile menu, then Settings, then Developer settings.",
            "Under Personal access tokens, open Fine-grained tokens.",
            "Choose Generate new token.",
            "Name the token artex-detection-pack-readonly.",
            "Set Expiration to 7 days, or the shortest period GitHub offers that covers this update.",
            "Set Resource owner to your own GitHub user.",
            "Set Repository access to Public repositories. Do not grant access to private repositories.",
            "Leave every permission at No access. Fine-grained tokens already include read-only access to public repositories.",
            "Do not add Contents, Administration, Workflows, or any account permission.",
            "Generate the token and copy it once. GitHub will not show it again.",
            "Paste it into the hidden prompt or the localhost form. Do not put it in a file inside this project.",
        ],
        "limits": [
            "Public repositories only.",
            "Read-only.",
            "No additional permissions.",
            "Short expiration.",
        ],
        "storage": (
            "Default use is this session only. Optional persistence uses the OS keychain when available, "
            "otherwise a user-only file outside the project. Remove the token when the update is finished."
        ),
        "docs": "https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens",
    }


def write_status_json(payload: dict[str, Any]) -> str:
    return json.dumps(scrub(payload), indent=2)
