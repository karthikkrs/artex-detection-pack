"""Execute imported offensive.agency Sigma rules against local log events.

The original YAML files are kept unchanged. Rules that need a log type this
analyzer does not accept are listed as unsupported. Overly broad rules are
disabled or adjusted in the execution index only.
"""

from __future__ import annotations

import ipaddress
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml


ARTEX_PREFIXES = {
    "ARTEX",
    "ARTEX-global",
    "ARTEXCC",
    "ARTEXCopies",
    "ARTEXMCP",
    "ARTEXRuoJi6",
    "ARTEXUltra",
    "ARTIFEX",
    "AntiFox",
    "BobResearchLabs",
    "Elenxa",
    "FORANG",
    "Kestrel",
    "Pojun",
    "ScopeWeaver",
    "WSARTEX",
    "YueLuo",
}

GENERIC_UA = re.compile(
    r"(mozilla/5\.0|chrome/\d|firefox/\d|safari/\d|applewebkit|curl/|python-requests|"
    r"sqlmap|nikto|gobuster|nuclei|nmap|masscan|wget/|whatweb|feroxbuster|fuzz faster u fool|wpscan)",
    re.I,
)
SPECIFIC_UA = re.compile(
    r"(artex|hexstrike|cyberstrike|pojun-|antifox|scopeweaver|agentic|vulnclaw|norma/|"
    r"rvkit|rv-llm|luan1ao|clpz|hermite|elenxa|kestrel|forang|artifex|wsartex|penx|baize|alkaid)",
    re.I,
)
TOKEN_RE = re.compile(
    r"\(|\)|\band\b|\bor\b|\bnot\b|(?:1|all) of [A-Za-z0-9_*]+|[A-Za-z_][A-Za-z0-9_]*"
)

UNSUPPORTED_REASONS = {
    ("proxy", None, None): "The analyzer does not accept proxy logs.",
    ("dns", None, None): "The analyzer does not accept DNS logs.",
    ("dns_query", None, None): "The analyzer does not accept DNS logs.",
    ("firewall", None, None): "The analyzer does not accept firewall logs.",
    ("network_connection", None, None): "The analyzer does not accept network-connection logs.",
    ("registry_set", None, None): "The analyzer does not accept Windows registry logs.",
    ("file_delete", None, None): "The analyzer does not accept file-delete logs.",
    ("ps_script", None, None): "The analyzer does not accept PowerShell script-block logs.",
    ("application", None, None): "The analyzer does not accept application web logs.",
    (None, "azure", "signinlogs"): "The analyzer does not accept Azure sign-in logs.",
    (None, "aws", "cloudtrail"): "The analyzer does not accept AWS CloudTrail logs.",
    (None, "kubernetes", "audit"): "The analyzer does not accept Kubernetes audit logs.",
    (None, "zeek", "conn"): "The analyzer does not accept Zeek connection logs.",
    (None, "zeek", "http"): "The analyzer does not accept Zeek HTTP logs.",
    (None, "windows", "system"): "The analyzer does not accept Windows System event logs.",
    (None, "macos", None): "The analyzer does not accept macOS process logs.",
    (None, "webapp", None): "The analyzer does not accept application web logs.",
}


def sigma_dir(root: Path) -> Path:
    return root / "detections" / "offensive-agency" / "sigma"


def inventory_path(root: Path) -> Path:
    return root / "data" / "offensive_agency_sigma.json"


def rule_prefix(filename: str) -> str:
    stem = Path(filename).stem
    if "_" in stem:
        return stem.rsplit("_", 1)[0]
    return stem


def is_artex_family(filename: str, doc: dict[str, Any]) -> bool:
    if rule_prefix(filename) in ARTEX_PREFIXES:
        return True
    refs = " ".join(str(item) for item in (doc.get("references") or []))
    return "/agent/artex" in refs


def framework_name(filename: str, doc: dict[str, Any]) -> str:
    title = str(doc.get("title") or "")
    if " - " in title:
        return title.split(" - ", 1)[0].strip()
    return rule_prefix(filename)


def load_rule(path: Path) -> dict[str, Any]:
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(doc, dict):
        raise ValueError(f"{path.name} is not a Sigma mapping")
    return doc


def unsupported_reason(doc: dict[str, Any]) -> str | None:
    logsource = doc.get("logsource") or {}
    category = logsource.get("category")
    product = logsource.get("product")
    service = logsource.get("service")
    if category == "webserver":
        return None
    if category == "process_creation" and product != "macos":
        return None
    if category == "file_event":
        return None
    if product == "windows" and service == "security":
        detection = str(doc.get("detection") or "")
        if "4768" in detection or "4776" in detection:
            return "The analyzer accepts Windows Security 4624/4625 CSV only, not 4768 or 4776."
        return None
    if product == "linux" and not category and (doc.get("detection") or {}).get("condition") == "keywords":
        return None
    for key in (
        (category, None, None),
        (None, product, service),
        (None, product, None),
        (category, product, None),
    ):
        if key in UNSUPPORTED_REASONS:
            return UNSUPPORTED_REASONS[key]
    return (
        "This rule needs a log source the analyzer does not accept: "
        f"category={category or '-'} product={product or '-'} service={service or '-'}."
    )


def _ua_values(obj: Any) -> list[str]:
    values: list[str] = []
    if isinstance(obj, dict):
        for key, value in obj.items():
            if key == "condition":
                continue
            if "user" in key.lower() or "agent" in key.lower():
                if isinstance(value, list):
                    values.extend(str(item) for item in value)
                else:
                    values.append(str(value))
            else:
                values.extend(_ua_values(value))
    elif isinstance(obj, list):
        for item in obj:
            values.extend(_ua_values(item))
    return values


def _is_generic_ua(value: str) -> bool:
    return bool(GENERIC_UA.search(value)) and not SPECIFIC_UA.search(value)


def _selection_is_generic_ua(selection: Any) -> bool:
    values = _ua_values(selection)
    return bool(values) and all(_is_generic_ua(value) for value in values) and _only_ua_fields(selection)


def _only_ua_fields(obj: Any) -> bool:
    if isinstance(obj, list):
        return all(_only_ua_fields(item) for item in obj)
    if not isinstance(obj, dict):
        return False
    fields = [key for key in obj if key != "condition"]
    return bool(fields) and all("user" in key.lower() or "agent" in key.lower() for key in fields)


def _drop_generic_ua_values(selection: Any) -> Any:
    if isinstance(selection, list):
        kept = [_drop_generic_ua_values(item) for item in selection]
        return [item for item in kept if item]
    if not isinstance(selection, dict):
        return selection
    updated = {}
    for key, value in selection.items():
        if "user" in key.lower() or "agent" in key.lower():
            if isinstance(value, list):
                kept = [item for item in value if not _is_generic_ua(str(item))]
                if not kept:
                    return None
                updated[key] = kept
            elif _is_generic_ua(str(value)):
                return None
            else:
                updated[key] = value
        else:
            updated[key] = value
    return updated


def classify_rule(filename: str, doc: dict[str, Any]) -> dict[str, Any]:
    reason = unsupported_reason(doc)
    family = "artex" if is_artex_family(filename, doc) else "other"
    base = {
        "file": filename,
        "id": doc.get("id"),
        "title": doc.get("title"),
        "level": doc.get("level") or "medium",
        "framework": framework_name(filename, doc),
        "family": family,
        "logsource": doc.get("logsource") or {},
        "status": "executable",
        "reason": "Supported by the local analyzer.",
        "adjusted_detection": None,
    }
    if reason:
        base["status"] = "unsupported"
        base["reason"] = reason
        return base

    detection = doc.get("detection") or {}
    condition = str(detection.get("condition") or "")
    selections = {key: value for key, value in detection.items() if key != "condition"}

    # Explicit adjustments for rules the publisher or the review called out.
    if filename == "hackingBuddyGPT_2.yml":
        base["status"] = "disabled"
        base["reason"] = (
            "Disabled because the rule matches any execution of `id -u`, including ordinary "
            "administration. The original rule file is kept unchanged."
        )
        return base
    if filename == "Pojun_3.yml":
        base["status"] = "disabled"
        base["reason"] = (
            "Disabled because the only selector is the ordinary Chrome 131 Windows User-Agent. "
            "The original rule file is kept unchanged."
        )
        return base
    if filename == "Pojun_2.yml":
        adjusted = dict(detection)
        adjusted.pop("selection_mihomo", None)
        adjusted["condition"] = "1 of selection_*"
        base["status"] = "adjusted"
        base["reason"] = (
            "Adjusted for execution only: the /mihomo branch was removed because mihomo is a "
            "general proxy client. The pojun binary and image branches still run. Original YAML kept."
        )
        base["adjusted_detection"] = adjusted
        return base
    if filename == "CAI_1.yml":
        adjusted = {
            "sel_tools": detection.get("sel_tools"),
            "sel_tools_which": detection.get("sel_tools_which"),
            "condition": "sel_tools and sel_tools_which",
        }
        base["status"] = "adjusted"
        base["reason"] = (
            "Adjusted for execution only: the EDR and SIEM command branches were removed because "
            "they match ordinary administration strings such as falcon, sentinel, and splunk. "
            "Original YAML kept."
        )
        base["adjusted_detection"] = adjusted
        return base
    if filename == "VibePentest_1.yml":
        adjusted = {
            "selection": {"cs-user-agent|contains|all": ["Chrome/110.0.2357.130", "Mac OS X 12_12_3"]},
            "condition": "selection",
        }
        base["status"] = "adjusted"
        base["reason"] = (
            "Adjusted for execution only: both User-Agent fragments must be present. The original "
            "rule matched either fragment alone, and Chrome/110.0.2357.130 is not unique. Original YAML kept."
        )
        base["adjusted_detection"] = adjusted
        return base
    if filename == "OpenHack_5.yml":
        adjusted = {key: value for key, value in detection.items() if key != "selection_ua"}
        adjusted["condition"] = "1 of selection_*"
        base["status"] = "adjusted"
        base["reason"] = (
            "Adjusted for execution only: the generic 'Mozilla/5.0 (compatible; security-assessment)' "
            "User-Agent branch was removed. The ph4 probe and proof-file branches still run. Original YAML kept."
        )
        base["adjusted_detection"] = adjusted
        return base
    if filename == "BobResearchLabs_1.yml":
        base["status"] = "executable"
        base["reason"] = (
            "Executed as an IP-range Sigma rule. A match is reported as context and does not raise "
            "the ARTEX verdict by itself."
        )
        base["ip_only"] = True
        return base

    generic_selections = [name for name, selection in selections.items() if _selection_is_generic_ua(selection)]
    if generic_selections and len(generic_selections) == len(selections):
        base["status"] = "disabled"
        base["reason"] = (
            "Disabled because the rule matches an ordinary browser or generic scanner User-Agent "
            "and would false-positive on benign traffic. Original YAML kept."
        )
        return base

    if generic_selections and ("1 of" in condition or " or " in condition or condition in selections):
        adjusted = {}
        for name, selection in selections.items():
            if name in generic_selections:
                continue
            cleaned = _drop_generic_ua_values(selection)
            if cleaned:
                adjusted[name] = cleaned
        if not adjusted:
            base["status"] = "disabled"
            base["reason"] = (
                "Disabled because every remaining selector was a generic browser or scanner User-Agent. "
                "Original YAML kept."
            )
            return base
        if condition.startswith("1 of "):
            adjusted["condition"] = "1 of selection_*" if all(name.startswith("selection_") for name in adjusted) else " or ".join(adjusted)
        elif condition in selections:
            adjusted["condition"] = next(iter(adjusted))
        else:
            adjusted["condition"] = " or ".join(adjusted)
        base["status"] = "adjusted"
        base["reason"] = (
            "Adjusted for execution only: generic browser or scanner User-Agent branches were removed. "
            "Original YAML kept."
        )
        base["adjusted_detection"] = adjusted
        return base

    # A generic User-Agent that is required together with a more specific field stays.
    # Dropping it would make the remaining selector broader than the original rule.
    if " and " in condition and " or " not in condition and "1 of" not in condition:
        return base

    # Mixed values inside one User-Agent list, only when the condition can fire on that list alone.
    changed = False
    adjusted = {"condition": condition}
    for name, selection in selections.items():
        cleaned = _drop_generic_ua_values(selection) if _ua_values(selection) else selection
        if cleaned != selection:
            changed = True
        if cleaned:
            adjusted[name] = cleaned
    if changed:
        if len(adjusted) == 1:
            base["status"] = "disabled"
            base["reason"] = (
                "Disabled because removing generic User-Agent values left no selector. Original YAML kept."
            )
            return base
        base["status"] = "adjusted"
        base["reason"] = (
            "Adjusted for execution only: generic browser or scanner User-Agent values were removed. "
            "Original YAML kept."
        )
        base["adjusted_detection"] = adjusted
    return base


def build_inventory(root: Path) -> dict[str, Any]:
    rules = []
    directory = sigma_dir(root)
    if directory.exists():
        for path in sorted(directory.glob("*.yml")):
            doc = load_rule(path)
            rules.append(classify_rule(path.name, doc))
    counts = {
        "imported": len(rules),
        "executable": sum(1 for item in rules if item["status"] in {"executable", "adjusted"}),
        "adjusted": sum(1 for item in rules if item["status"] == "adjusted"),
        "disabled": sum(1 for item in rules if item["status"] == "disabled"),
        "unsupported": sum(1 for item in rules if item["status"] == "unsupported"),
        "artex_family": sum(1 for item in rules if item["family"] == "artex"),
        "other_framework": sum(1 for item in rules if item["family"] == "other"),
    }
    return {
        "source": "offensive.agency",
        "license": "CC BY 4.0",
        "attribution": "offensive.agency, data by ONYPHE",
        "note": "Original Sigma YAML files are preserved. Disabled and adjusted rules are execution policy only.",
        "counts": counts,
        "rules": rules,
    }


def _event_fields(event: dict[str, Any]) -> dict[str, Any]:
    path = str(event.get("path") or event.get("file_path") or "")
    stem, query = path, ""
    if "?" in path:
        stem, query = path.split("?", 1)
    process = str(event.get("process") or "")
    parent = str(event.get("parent_process") or "")
    command = str(event.get("command") or "")
    host = str(event.get("vhost") or event.get("host") or "")
    blob = " ".join(
        str(event.get(key) or "")
        for key in ("path", "user_agent", "referer", "command", "process", "raw", "file_path", "user", "action")
    )
    return {
        "c-ip": event.get("source_ip") or event.get("peer_ip"),
        "src_ip": event.get("source_ip") or event.get("peer_ip"),
        "cs-user-agent": event.get("user_agent"),
        "c-useragent": event.get("user_agent"),
        "user_agent": event.get("user_agent"),
        "cs-uri-stem": stem,
        "c-uri": path,
        "cs-uri": path,
        "cs-uri-query": query,
        "cs-host": host,
        "cs-method": event.get("method"),
        "cs-cookie": event.get("cookie"),
        "Image": process,
        "CommandLine": command,
        "ParentImage": parent,
        "ParentCommandLine": event.get("parent_command") or "",
        "User": event.get("user"),
        "CurrentDirectory": event.get("cwd"),
        "TargetFilename": event.get("file_path") or event.get("path"),
        "EventID": event.get("event_id") or event.get("EventID"),
        "WorkstationName": event.get("workstation") or event.get("WorkstationName"),
        "Workstation": event.get("workstation") or event.get("Workstation"),
        "_blob": blob,
        "_process": process,
        "_parent": parent,
    }


def _as_list(value: Any) -> list[Any]:
    if isinstance(value, list):
        return value
    return [value]


def _text(value: Any) -> str:
    return "" if value is None else str(value)


@lru_cache(maxsize=4096)
def _compiled_regex(pattern: str, flags: int) -> re.Pattern[str] | None:
    try:
        return re.compile(pattern, flags)
    except re.error:
        return None


def _match_one(actual: Any, expected: Any, modifiers: list[str], field: str) -> bool:
    if actual is None or actual == "":
        return False
    cased = "cased" in modifiers
    left = _text(actual)
    right = _text(expected)
    if not cased and "re" not in modifiers:
        left_cmp, right_cmp = left.lower(), right.lower()
    else:
        left_cmp, right_cmp = left, right
    if "cidr" in modifiers:
        try:
            return ipaddress.ip_address(left) in ipaddress.ip_network(right, strict=False)
        except ValueError:
            return False
    if "re" in modifiers:
        flags = 0 if cased else re.IGNORECASE
        compiled = _compiled_regex(right, flags)
        return compiled.search(left) is not None if compiled is not None else False
    if "contains" in modifiers:
        return right_cmp in left_cmp
    if "startswith" in modifiers:
        return left_cmp.startswith(right_cmp)
    if "endswith" in modifiers:
        if left_cmp.endswith(right_cmp):
            return True
        # auditd often records a basename, while Sigma Image values are paths.
        if field in {"Image", "ParentImage"} and right_cmp.startswith(("/", "\\")):
            base = right_cmp.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
            return left_cmp == base or left_cmp.endswith("/" + base) or left_cmp.endswith("\\" + base)
        return False
    if "gte" in modifiers or "lte" in modifiers:
        try:
            number = float(left)
            target = float(right)
        except ValueError:
            return False
        if "gte" in modifiers and number < target:
            return False
        if "lte" in modifiers and number > target:
            return False
        return True
    return left_cmp == right_cmp


def _field_matches(fields: dict[str, Any], key: str, expected: Any) -> bool:
    parts = key.split("|")
    name = parts[0]
    modifiers = parts[1:]
    actual = fields.get(name)
    values = _as_list(expected)
    if "all" in modifiers:
        return all(_match_one(actual, item, modifiers, name) for item in values)
    return any(_match_one(actual, item, modifiers, name) for item in values)


def _selection_matches(selection: Any, fields: dict[str, Any]) -> bool:
    if isinstance(selection, list):
        return any(_selection_matches(item, fields) for item in selection)
    if not isinstance(selection, dict):
        return False
    return all(_field_matches(fields, key, value) for key, value in selection.items())


def _keyword_matches(keywords: Any, fields: dict[str, Any]) -> bool:
    blob = _text(fields.get("_blob")).lower()
    return any(_text(item).lower() in blob for item in _as_list(keywords))


class _ConditionParser:
    def __init__(self, condition: str, selections: dict[str, bool]):
        self.tokens = TOKEN_RE.findall(condition)
        self.index = 0
        self.selections = selections

    def parse(self) -> bool:
        if not self.tokens:
            return False
        value = self._or()
        return bool(value)

    def _peek(self) -> str | None:
        if self.index >= len(self.tokens):
            return None
        return self.tokens[self.index]

    def _take(self) -> str:
        token = self.tokens[self.index]
        self.index += 1
        return token

    def _or(self) -> bool:
        value = self._and()
        while self._peek() == "or":
            self._take()
            value = self._and() or value
        return value

    def _and(self) -> bool:
        value = self._not()
        while self._peek() == "and":
            self._take()
            value = self._not() and value
        return value

    def _not(self) -> bool:
        if self._peek() == "not":
            self._take()
            return not self._not()
        return self._atom()

    def _atom(self) -> bool:
        token = self._peek()
        if token == "(":
            self._take()
            value = self._or()
            if self._peek() == ")":
                self._take()
            return value
        if token is None:
            return False
        self._take()
        if token.startswith("1 of ") or token.startswith("all of "):
            quant, pattern = token.split(" of ", 1)
            names = self._expand(pattern)
            hits = [self.selections.get(name, False) for name in names]
            return all(hits) if quant == "all" else any(hits)
        return bool(self.selections.get(token, False))

    def _expand(self, pattern: str) -> list[str]:
        if pattern.endswith("*"):
            prefix = pattern[:-1]
            return [name for name in self.selections if name.startswith(prefix)]
        return [pattern]


def rule_matches(detection: dict[str, Any], fields: dict[str, Any]) -> bool:
    results: dict[str, bool] = {}
    for name, selection in detection.items():
        if name == "condition":
            continue
        if name == "keywords":
            results[name] = _keyword_matches(selection, fields)
        else:
            results[name] = _selection_matches(selection, fields)
    condition = str(detection.get("condition") or "selection")
    return _ConditionParser(condition, results).parse()


def _event_kind(event: dict[str, Any]) -> str:
    kind = str(event.get("event_type") or "")
    if kind == "http":
        return "webserver"
    if kind == "process":
        return "process_creation"
    if kind == "file":
        return "file_event"
    if kind == "auth":
        return "windows_security"
    return kind


def _rule_applies(item: dict[str, Any], event: dict[str, Any]) -> bool:
    logsource = item.get("logsource") or {}
    category = logsource.get("category")
    product = logsource.get("product")
    service = logsource.get("service")
    kind = _event_kind(event)
    if category == "webserver":
        return kind == "webserver"
    if category == "process_creation":
        return kind == "process_creation"
    if category == "file_event":
        return kind == "file_event"
    if product == "windows" and service == "security":
        return str(event.get("event_id") or event.get("EventID") or "") in {"4624", "4625"}
    if product == "linux" and not category:
        return kind == "process_creation"
    return False


def execute_sigma(root: Path, events: list[dict[str, Any]]) -> dict[str, Any]:
    inventory = {}
    path = inventory_path(root)
    if path.exists():
        import json

        inventory = json.loads(path.read_text(encoding="utf-8"))
    else:
        inventory = build_inventory(root)
    rules = list(inventory.get("rules") or [])
    loaded: dict[str, dict[str, Any]] = {}
    directory = sigma_dir(root)
    findings_artex: list[dict[str, Any]] = []
    findings_other: list[dict[str, Any]] = []
    unsupported = [item for item in rules if item.get("status") == "unsupported"]
    disabled = [item for item in rules if item.get("status") == "disabled"]
    adjusted = [item for item in rules if item.get("status") == "adjusted"]

    runnable = [item for item in rules if item.get("status") in {"executable", "adjusted"}]
    prepared: list[tuple[dict[str, Any], dict[str, Any], dict[str, Any]]] = []
    for item in runnable:
        rule_path = directory / str(item.get("file"))
        if not rule_path.exists():
            missing = dict(item)
            missing["status"] = "unsupported"
            missing["reason"] = "The original Sigma file is missing from the pack."
            unsupported.append(missing)
            continue
        doc = loaded.get(rule_path.name)
        if doc is None:
            doc = load_rule(rule_path)
            loaded[rule_path.name] = doc
        prepared.append((item, doc, item.get("adjusted_detection") or doc.get("detection") or {}))
    hits_by_file: dict[str, list[dict[str, Any]]] = {str(item.get("file")): [] for item, _doc, _detection in prepared}
    # Match one event at a time so field extraction is not repeated for every rule
    # and the full event set is not copied.
    for event in events:
        fields: dict[str, Any] | None = None
        for item, _doc, detection in prepared:
            if not _rule_applies(item, event):
                continue
            if fields is None:
                fields = _event_fields(event)
            if rule_matches(detection, fields):
                hits_by_file[str(item.get("file"))].append(event)
    for item, _doc, _detection in prepared:
        hits = hits_by_file.get(str(item.get("file"))) or []
        if not hits:
            continue
        finding = {
            "rule_file": item.get("file"),
            "rule_id": item.get("id"),
            "title": item.get("title"),
            "framework": item.get("framework"),
            "family": item.get("family"),
            "level": item.get("level"),
            "status": item.get("status"),
            "match_count": len(hits),
            "first_seen": hits[0].get("ts"),
            "last_seen": hits[-1].get("ts"),
            "ip_only": bool(item.get("ip_only")),
            "raises_verdict": False,
            "evidence": [
                {
                    "ts": hit.get("ts"),
                    "source_ip": hit.get("source_ip"),
                    "path": hit.get("path"),
                    "user_agent": hit.get("user_agent"),
                    "command": hit.get("command"),
                    "process": hit.get("process"),
                }
                for hit in hits[:5]
            ],
            "note": (
                "A Sigma match names a tool pattern. It can be an authorized test, a researcher, or an attacker."
            ),
        }
        if item.get("family") == "artex" and not item.get("ip_only") and str(item.get("level") or "") in {"high", "critical", "medium"}:
            finding["raises_verdict"] = True
        if item.get("family") == "artex":
            finding["category"] = "ARTEX-family Sigma"
            findings_artex.append(finding)
        else:
            finding["category"] = "Other AI attack framework"
            finding["note"] = (
                "This match is reported as another AI attack framework. It is not attributed to ARTEX. "
                "It can be an authorized test, a researcher, or an attacker."
            )
            findings_other.append(finding)

    counts = inventory.get("counts") or {}
    return {
        "source": "offensive.agency",
        "license": "CC BY 4.0",
        "attribution": "offensive.agency, data by ONYPHE",
        "source_url": "https://www.offensive.agency/rules",
        "imported": counts.get("imported") or len(rules),
        "executable": counts.get("executable") or len(runnable),
        "adjusted": counts.get("adjusted") or len(adjusted),
        "disabled": counts.get("disabled") or len(disabled),
        "unsupported_count": counts.get("unsupported") or len(unsupported),
        "artex_findings": findings_artex,
        "other_framework_findings": findings_other,
        "unsupported_rules": [
            {"file": item.get("file"), "title": item.get("title"), "reason": item.get("reason"), "framework": item.get("framework")}
            for item in unsupported
        ],
        "disabled_rules": [
            {"file": item.get("file"), "title": item.get("title"), "reason": item.get("reason"), "framework": item.get("framework")}
            for item in disabled
        ],
        "adjusted_rules": [
            {"file": item.get("file"), "title": item.get("title"), "reason": item.get("reason"), "framework": item.get("framework")}
            for item in adjusted
        ],
        "note": (
            "Imported offensive.agency Sigma rules are executed locally. Community collection rule files "
            "remain packaged and are not executed. Other frameworks are listed separately from ARTEX."
        ),
    }
