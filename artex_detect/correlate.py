"""Link events across log types by source IP, host, and user."""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from artex_detect.rulespec import is_shared_proxy_ip


def correlate_events(events: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    linked = events
    parent = list(range(len(linked)))

    def find(index: int) -> int:
        while parent[index] != index:
            parent[index] = parent[parent[index]]
            index = parent[index]
        return index

    def union(left: int, right: int) -> None:
        root_left, root_right = find(left), find(right)
        if root_left != root_right:
            parent[root_right] = root_left

    by_ip: dict[str, list[int]] = defaultdict(list)
    by_host_user: dict[tuple[str, str], list[int]] = defaultdict(list)
    by_host: dict[str, list[int]] = defaultdict(list)
    by_user: dict[str, list[int]] = defaultdict(list)

    for index, event in enumerate(linked):
        ip = _norm(event.get("source_ip"))
        host = _norm(event.get("host"))
        user = _norm(event.get("user"))
        if ip and not is_shared_proxy_ip(ip):
            by_ip[ip].append(index)
        if host and user:
            by_host_user[(host, user)].append(index)
        if host:
            by_host[host].append(index)
        if user:
            by_user[user].append(index)

    for group in list(by_ip.values()) + list(by_host_user.values()):
        for other in group[1:]:
            union(group[0], other)

    # A host-only process event can join a host+user auth event on the same host
    # when that host maps to one user in the uploaded window.
    for host, indexes in by_host.items():
        users = {_norm(linked[i].get("user")) for i in indexes if _norm(linked[i].get("user"))}
        if len(users) == 1:
            for other in indexes[1:]:
                union(indexes[0], other)

    groups: dict[int, list[int]] = defaultdict(list)
    for index in range(len(linked)):
        groups[find(index)].append(index)

    unlinked = 0
    filled = 0
    for root, indexes in groups.items():
        ips = {_norm(linked[i].get("source_ip")) for i in indexes if _norm(linked[i].get("source_ip"))}
        hosts = {_norm(linked[i].get("host")) for i in indexes if _norm(linked[i].get("host"))}
        users = {_norm(linked[i].get("user")) for i in indexes if _norm(linked[i].get("user"))}
        correlation_id = f"corr-{root}"
        identities = bool(ips or hosts or users)
        if not identities:
            unlinked += len(indexes)
        for index in indexes:
            event = linked[index]
            event["correlation_id"] = correlation_id
            if len(ips) == 1 and not event.get("source_ip"):
                event["source_ip"] = next(iter(ips))
                filled += 1
            if len(hosts) == 1 and not event.get("host"):
                event["host"] = next(iter(hosts))
                filled += 1
            if len(users) == 1 and not event.get("user"):
                event["user"] = next(iter(users))
                filled += 1

    notes = []
    proxy_events = sum(1 for event in linked if is_shared_proxy_ip(event.get("source_ip")))
    log_types = {str(event.get("log_source") or event.get("event_type") or "") for event in linked}
    log_types.discard("")
    correlated = unlinked == 0 and bool(linked)
    if not linked:
        notes.append("No events were available to correlate.")
        correlated = False
    elif unlinked:
        notes.append(
            f"{unlinked} event(s) had no source IP, host, or user, so they could not be joined to other log types."
        )
        correlated = False
    elif len(log_types) <= 1:
        notes.append("Only one log type was present, so cross-log correlation was not needed.")
    else:
        notes.append("Events were correlated by shared source IP, or by host and user when those fields were present.")
    if proxy_events:
        notes.append(
            f"{proxy_events} event(s) used a shared proxy or loopback address such as 127.0.0.1. "
            "Those addresses were not used to join clients. Enable forwarded-client trust only when the proxy is configured to record the real client IP."
        )
        if len(log_types) > 1:
            correlated = False
    if filled:
        notes.append(f"Filled {filled} missing identity field(s) from correlated events.")

    report = {
        "correlated": correlated,
        "group_count": len(groups),
        "unlinked_events": unlinked,
        "fields_filled": filled,
        "notes": notes,
    }
    return linked, report


def _norm(value: Any) -> str:
    return str(value or "").strip().lower()
