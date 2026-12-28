"""Supported user log sources for the local analyzer. Only list types the user upload path accepts."""

from __future__ import annotations

from typing import Any

from artex_detect.log_intake import UPLOAD_INSTEAD, limits_payload


LOG_SOURCES: list[dict[str, Any]] = [
    {
        "id": "http_access",
        "name": "Web access logs",
        "why": "Shows reconnaissance, secret-file requests, scanner bursts, and ARTEX User-Agent markers.",
        "where": [
            "nginx: /var/log/nginx/access.log, or the path in the access_log directive",
            "Apache: /var/log/apache2/access.log or /var/log/httpd/access_log",
        ],
        "export": "Copy the raw text log. nginx and Apache combined or common format are supported. Each line needs the client address, timestamp in brackets, request, and status.",
        "formats": ["combined", "common"],
        "exact_format": "Combined: IP ident user [day/Mon/year:hh:mm:ss +0000] \"METHOD /path HTTP/1.1\" status bytes \"referer\" \"user-agent\". Common: the same line without the referer and User-Agent fields.",
        "time_range": "At least 24 hours around the suspected activity. Seven days is better when credential use may follow reconnaissance.",
        "enables": ["ARTEX-B01", "ARTEX-B03", "ARTEX-B04", "ARTEX-B06", "ARTEX-B09", "ARTEX-M01", "ARTEX-M02", "ARTEX-M03", "ARTEX-D02"],
        "event_types": ["http"],
    },
    {
        "id": "auth",
        "name": "Authentication logs",
        "why": "Shows credential use after reconnaissance, decoy account use, and SSH client banners.",
        "where": [
            "Linux: /var/log/auth.log or /var/log/secure, including sshd lines",
            "Windows: export Security log events 4624 and 4625 to CSV. EVTX binary files are not supported.",
        ],
        "export": "Linux auth.log or secure text, or Windows Security CSV with TimeCreated, EventID 4624 or 4625, TargetUserName, and IpAddress. Computer is optional and helps correlation.",
        "formats": ["authlog", "windows_security_csv"],
        "exact_format": "Linux syslog lines such as 'Dec 23 01:02:00 host sshd[1001]: Accepted password for user from 203.0.113.50 port 53322 ssh2', ISO-8601 secure lines such as '2026-12-26T05:27:21+00:00 host sshd-session[3246]: Accepted password for user from 192.168.3.9 port 56918 ssh2', 'Invalid user name from 203.0.113.50', or older 'sshd(pam_unix)[pid]: authentication failure; ... rhost=...'. Windows CSV columns: TimeCreated, EventID, TargetUserName, IpAddress. Optional: Computer, WorkstationName.",
        "time_range": "At least 24 hours, matching the web access window.",
        "enables": ["ARTEX-B02", "ARTEX-B07", "ARTEX-D01", "ARTEX-M02"],
        "event_types": ["auth", "ssh"],
    },
    {
        "id": "process",
        "name": "Process creation logs",
        "why": "Shows web-to-shell activity, discovery commands, persistence commands, and command markers.",
        "where": [
            "Linux auditd: export EXECVE records to text, usually from /var/log/audit/audit.log",
            "Windows: export Sysmon Event ID 1 or Security 4688 to CSV. EVTX is not supported.",
        ],
        "export": "auditd text that includes type=EXECVE, or CSV with the documented Sysmon Event ID 1 or Security 4688 columns.",
        "formats": ["auditd_execve", "sysmon_event_1_csv", "windows_4688_csv"],
        "exact_format": "auditd EXECVE lines with msg=audit(epoch:serial) and a0=, a1= arguments. Sysmon CSV columns: EventID 1, Image, CommandLine, ParentImage, and UtcTime or TimeCreated. Optional: Computer, User. Security 4688 CSV columns: TimeCreated, EventID 4688, NewProcessName, CommandLine, ParentProcessName. Optional: Computer, SubjectUserName.",
        "time_range": "At least 24 hours, matching the web and authentication window.",
        "enables": ["ARTEX-B02", "ARTEX-B04", "ARTEX-M02", "ARTEX-M03"],
        "event_types": ["process"],
    },
]


UNAVAILABLE_WITHOUT_REMOVED_LOGS: list[dict[str, str]] = [
    {
        "rule_id": "ARTEX-B05",
        "reason": "Docker API or container logs are no longer accepted. Privileged container create with a host mount cannot be confirmed from the three supported log types. An HTTP access log can still show Docker API paths if those requests were logged by nginx or Apache.",
    },
    {
        "rule_id": "ARTEX-B07",
        "reason": "Cloud identity logs are no longer accepted. Role assignment and access-key creation from CloudTrail or Entra ID will not appear. A process log can still show a local user-create command.",
    },
    {
        "rule_id": "ARTEX-B08",
        "reason": "Combined and common access logs do not include Accept-Encoding, so the header-mismatch check cannot run on those files.",
    },
    {
        "rule_id": "ARTEX-D02",
        "reason": "File access logs are no longer accepted. A decoy file read that never appears in a web access log will not be seen. A web request for a decoy path can still match.",
    },
    {
        "rule_id": "ARTEX-B01",
        "reason": "Host file-read logs are no longer accepted. Secret access is checked from web access logs. A secret file read that never hit the web server will not be seen.",
    },
    {
        "rule_id": "ARTEX-B06",
        "reason": "Host file-read logs are no longer accepted. A secret sweep is checked from web access logs.",
    },
]


RULE_REQUIREMENTS: dict[str, dict[str, Any]] = {
    "ARTEX-B01": {"needs_any": ["http", "file"], "needs_all": [], "label": "Baseline probe then secret access"},
    "ARTEX-B02": {"needs_any": ["http", "docker", "file", "scan", "k8s"], "needs_all": ["auth_or_cloud", "persist"], "label": "Recon, credential use, then persistence"},
    "ARTEX-B03": {"needs_any": ["http"], "needs_all": [], "label": "HTTP burst"},
    "ARTEX-B04": {"needs_any": ["process", "http"], "needs_all": [], "label": "Web shell use or web process spawned a shell"},
    "ARTEX-B09": {"needs_any": ["http"], "needs_all": [], "label": "Sequential numbered query scan"},
    "ARTEX-B05": {"needs_any": ["docker", "http"], "needs_all": [], "label": "Docker enum then privileged host mount"},
    "ARTEX-B06": {"needs_any": ["http", "file"], "needs_all": [], "label": "Secret sweep"},
    "ARTEX-B07": {"needs_any": ["auth", "cloud"], "needs_all": [], "label": "Credential use then privilege change"},
    "ARTEX-B08": {"needs_any": ["http"], "needs_all": [], "label": "Header mismatch"},
    "ARTEX-M01": {"needs_any": ["http"], "needs_all": [], "label": "User-Agent marker"},
    "ARTEX-M02": {"needs_any": ["http", "process", "ssh", "docker", "file"], "needs_all": [], "label": "Path, command, SSH, or container marker"},
    "ARTEX-M03": {"needs_any": ["http", "process", "file"], "needs_all": [], "label": "Intent-style identifier"},
    "ARTEX-D01": {"needs_any": ["auth", "cloud"], "needs_all": [], "label": "Decoy credential use"},
    "ARTEX-D02": {"needs_any": ["file", "http"], "needs_all": [], "label": "Decoy file access"},
}


def source_by_id(source_id: str) -> dict[str, Any] | None:
    for item in LOG_SOURCES:
        if item["id"] == source_id:
            return item
    return None


def instructions_payload() -> dict[str, Any]:
    limits = limits_payload()
    return {
        "privacy": "Logs stay on this computer. The analyzer binds to localhost and does not send uploaded logs to any external service.",
        "recommended_time_range": "Collect at least 24 hours around the suspected activity. Prefer 7 days when you can.",
        "upload": "Use one upload area. Send several log files together, or one ZIP that contains them. The analyzer merges events into one chronological timeline and keeps the source filename on each event.",
        "unsupported": [
            "Binary EVTX files",
            "JSON and JSONL",
            "IIS W3C logs",
            "Docker, file-access, and cloud identity exports",
            "Packet captures",
            "Memory images",
            "Disk images",
            "Encrypted archives",
            "Nested ZIP files",
        ],
        "upload_instead": UPLOAD_INSTEAD,
        "limits": limits,
        "limits_note": (
            f"Upload at most {limits['max_files']} log files. Each file can be at most "
            f"{limits['max_file_bytes'] // (1024 * 1024)} MB. The combined upload can be at most "
            f"{limits['max_total_bytes'] // (1024 * 1024)} MB. A ZIP can contain at most "
            f"{limits['max_zip_entries']} entries and can expand to at most "
            f"{limits['max_zip_uncompressed_bytes'] // (1024 * 1024)} MB. Unsafe ZIP paths are rejected."
        ),
        "sources": LOG_SOURCES,
        "unavailable_without_removed_logs": UNAVAILABLE_WITHOUT_REMOVED_LOGS,
        "partial_upload_note": "If you upload only some log types, the result lists checks that could not run and the additional logs that would enable them. If a batch mixes valid and invalid files, the rejected files are listed and the combined result is marked partial.",
    }
