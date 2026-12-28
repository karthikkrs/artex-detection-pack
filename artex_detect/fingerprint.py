"""Static fingerprint extraction from public source text. No execution."""

from __future__ import annotations

import hashlib
import re
from dataclasses import asdict, dataclass
from typing import Iterable


OBSERVABLE_KINDS = {
    "user_agent",
    "http_path",
    "console_title",
    "default_port",
    "ssh_banner",
    "env_var",
    "module_path",
    "binary_name",
    "tool_name",
    "file_path",
    "header",
    "container_name",
}

# Patterns look for defender-observable defaults. They do not extract exploit logic.
PATTERNS: list[tuple[str, str, re.Pattern[str], str]] = [
    ("user_agent", "high", re.compile(r"artex-update-check", re.I), "Outbound update-check User-Agent"),
    ("user_agent", "high", re.compile(r"ARTEX-Assessment/1\.0(?:\s*\(engagement=[^)]+\))?", re.I), "Opt-in assessment User-Agent"),
    ("user_agent", "high", re.compile(r"ARTEX-cve-lookup", re.I), "CVE lookup User-Agent"),
    ("user_agent", "medium", re.compile(r"scopeweaver(?:-enrich/1\.0|-selfupdate)?", re.I), "ScopeWeaver fork User-Agent"),
    ("user_agent", "medium", re.compile(r"(?:^|[^A-Za-z0-9])norma/[0-9.]+", re.I), "Norma SDK User-Agent on older builds"),
    ("http_path", "medium", re.compile(r"/api/health\b"), "Unauthenticated health endpoint"),
    ("http_path", "low", re.compile(r"/api/(?:auth/login|auth/status|agents|assets|conversations)\b"), "Console API path"),
    ("console_title", "medium", re.compile(r"ARTEX\s*[—-]\s*Autonomous Penetration Testing Console", re.I), "Default console title"),
    ("default_port", "medium", re.compile(r"\b8787\b"), "Default console port 8787"),
    ("default_port", "low", re.compile(r"\b8788\b"), "Default traffic-recording proxy port 8788"),
    ("default_port", "low", re.compile(r"\b8789\b"), "Default runner port 8789"),
    ("env_var", "medium", re.compile(r"\bARTEX_(?:RUNNER_TOKEN|SANDBOX|PG_DSN|BIND_ADDR|WORKER_IMAGE|UPDATE_CHECK|EXEC_TASK|INTENT_BUDGET_TURNS)\b"), "ARTEX environment variable"),
    ("env_var", "medium", re.compile(r"\bSCOPEWEAVER_(?:PG_DSN|CONFIG)\b"), "ScopeWeaver environment variable"),
    ("module_path", "high", re.compile(r"github\.com/Autumn-27/artex"), "Original Go module path"),
    ("module_path", "high", re.compile(r"github\.com/Autumn-27/norma"), "Norma SDK module path"),
    ("module_path", "medium", re.compile(r"github\.com/BaaRai/(?:ARTEX|Norma|artex)", re.I), "BaaRai module or replace path"),
    ("binary_name", "medium", re.compile(r"\bartex-(?:runner|worker|egress-proxy|mcp-server|mcp-bridge|exec-wrap|nmap)\b"), "ARTEX component binary or image name"),
    ("tool_name", "low", re.compile(r"\b(?:prove_goal|record_fact|insert_assets|add_intent|graph_overview|traffic_search|report_finding)\b"), "Planner/worker tool name; shared with some other agent stacks"),
    ("file_path", "medium", re.compile(r"/opt/artex(?:/[\w./-]+)?"), "Default install or data path"),
    ("file_path", "low", re.compile(r"/app/data/tasks/"), "Task data path reported in incidents"),
    ("header", "low", re.compile(r"X-Keenable-Title"), "Optional search-backend header"),
    ("container_name", "medium", re.compile(r"artex-w-<|artex-p-<|artex-w-|ghcr\.io/baarai/artex"), "Sandbox or image naming"),
]


@dataclass(frozen=True)
class Fingerprint:
    kind: str
    value: str
    confidence: str
    description: str
    repo: str
    commit: str
    tag: str | None
    file: str
    date: str | None
    observable: bool

    def key(self) -> str:
        return f"{self.kind}|{self.value.lower()}|{self.repo}|{self.file}|{self.tag or ''}|{self.commit}"

    def to_dict(self) -> dict:
        return asdict(self)


def extract_from_text(
    text: str,
    *,
    repo: str,
    commit: str,
    tag: str | None,
    file: str,
    date: str | None,
) -> list[Fingerprint]:
    found: dict[str, Fingerprint] = {}
    for kind, confidence, pattern, description in PATTERNS:
        for match in pattern.finditer(text):
            value = match.group(0)
            fp = Fingerprint(
                kind=kind,
                value=value,
                confidence=confidence,
                description=description,
                repo=repo,
                commit=commit,
                tag=tag,
                file=file,
                date=date,
                observable=kind in OBSERVABLE_KINDS,
            )
            found[fp.key()] = fp
    return list(found.values())


def catalog_hash(fingerprints: Iterable[Fingerprint]) -> str:
    keys = sorted(fp.key() + "|" + fp.commit for fp in fingerprints)
    return hashlib.sha256("\n".join(keys).encode("utf-8")).hexdigest()


def observable_delta(previous: list[dict], current: list[dict]) -> dict:
    def ident(item: dict) -> str:
        return f"{item.get('kind')}|{str(item.get('value', '')).lower()}|{item.get('repo')}|{item.get('file')}|{item.get('tag') or ''}|{item.get('commit') or ''}"

    prev_obs = {ident(x): x for x in previous if x.get("observable")}
    curr_obs = {ident(x): x for x in current if x.get("observable")}
    added = [curr_obs[k] for k in sorted(curr_obs.keys() - prev_obs.keys())]
    removed = [prev_obs[k] for k in sorted(prev_obs.keys() - curr_obs.keys())]
    changed = []
    for key in sorted(curr_obs.keys() & prev_obs.keys()):
        if curr_obs[key].get("commit") != prev_obs[key].get("commit") or curr_obs[key].get("confidence") != prev_obs[key].get("confidence"):
            changed.append({"before": prev_obs[key], "after": curr_obs[key]})
    return {
        "added_observable": added,
        "removed_observable": removed,
        "changed_observable": changed,
        "defender_impact": bool(added or removed or changed),
    }
