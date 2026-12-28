"""Shared detection thresholds and patterns for the engine and SIEM rules."""

from __future__ import annotations

# Named nonexistent paths used as baseline probes.
PROBE_PATH_RE = (
    r"(?i)(zz_artx_bogus_|artx-bogus-|__artex_nonexistent_|zzz-nonexistent-|"
    r"this-page-does-not-exist-|/[a-z0-9_-]*bogus[a-z0-9_.-]*)"
)

# A 404 on these paths is treated as suspicious reconnaissance.
SENSITIVE_PROBE_PATH_RE = (
    r"(?i)(^|/)(admin|administrator|wp-admin|wp-login|phpmyadmin|actuator|"
    r"server-status|\.git|\.env|manager/html)(/|$)"
)

SECRET_PATH_RE = (
    r"(?i)(^|/)(\.env(?:\.[^/\s]+)?|credentials(?:\.json)?|wp-config\.php|"
    r"\.git(?:/.*)?|id_rsa|aws/credentials|appsettings\.json|web\.config)(?:$|[/?#\s])"
)

ARTEX_UA_RE = (
    r"(?i)(artex-i[0-9]+|artex-fc-http/|artex-chain-dial/|artex-recon|"
    r"artex-update-check|ARTEX-Assessment/|ARTEX-worker/|artex/1\.0|artx/1\.0|"
    r"compatible; artx|ArtexFleet-Recon/|ArtexProbe|artex-enrich/|"
    r"scopeweaver-enrich/|(?:^|[^A-Za-z0-9])norma/[0-9]|artex-agent/|ARTEX/[0-9]|artex/[0-9])"
)

# Process basename or an executable token. Does not match artexport or artex-global.
ARTEX_PROCESS_RE = r"(?i)(?:^|[/\\])artex(?:\.exe)?$"
ARTEX_COMMAND_RE = r"(?i)(?:^|[\s\"'])(?:\./)?(?:[^\s\"']*[/\\])?artex(?:\.exe)?(?:\s|$)"

B03_MIN_REQUESTS = 30
B03_MIN_ERROR_RATIO = 0.4
B03_MIN_PATHS = 10
B03_WINDOW_SECONDS = 60
B01_WINDOW = "1h"
B02_WINDOW = "24h"
B05_WINDOW = "1h"
B07_WINDOW = "1h"
B09_MIN_REQUESTS = 6
B09_WINDOW_SECONDS = 600

M01_TOKENS = (
    "artex-i",
    "artex-fc-http/",
    "artex-chain-dial/",
    "artex-recon",
    "artex-update-check",
    "ARTEX-Assessment/",
    "ARTEX-worker/",
    "artex/1.0",
    "artx/1.0",
    "compatible; artx",
    "ArtexFleet-Recon/",
    "ArtexProbe",
    "artex-enrich/",
    "scopeweaver-enrich/",
    "norma/",
    "artex-agent/",
    "ARTEX/",
)

SHARED_PROXY_IPS = frozenset({"127.0.0.1", "::1", "0.0.0.0", "::", "localhost"})


def is_shared_proxy_ip(value: str | None) -> bool:
    ip = str(value or "").strip().lower()
    if not ip:
        return False
    if ip in SHARED_PROXY_IPS:
        return True
    return ip.startswith("127.")
