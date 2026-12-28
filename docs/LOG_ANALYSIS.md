# Local log analysis

Use this when you do not have Splunk or Microsoft Sentinel. The analyzer matches pack rules and imported community indicators. It does not execute the community rule files packaged under `detections/community/`. Community source: [https://github.com/dale-sapalonah/artex-threat-intel](https://github.com/dale-sapalonah/artex-threat-intel). It does execute the imported offensive.agency Sigma rules that match the supported log types. Console IP and domain lists from offensive.agency are matched locally as context. Log addresses are not sent to offensive.agency or any other lookup service. Credit: offensive.agency, data by ONYPHE. The analyzer runs on your computer. Uploaded logs stay local and are not sent to any external service.

## Start the tool

```bash
uv venv
source .venv/bin/activate
uv pip install -e ".[dev]"
python -m artex_detect serve
```

Open http://127.0.0.1:8765/

Command-line analysis:

```bash
python -m artex_detect log-instructions
python -m artex_detect analyze-logs samples/logs/SAMPLE_http_artex_positive.access.log
python -m artex_detect analyze-logs samples/logs/SAMPLE_mixed_positive
python -m artex_detect analyze-logs --investigation case-1 samples/logs/SAMPLE_mixed_positive
python -m artex_detect investigations list
python -m artex_detect investigations analyze case-1
python -m artex_detect investigations delete case-1
```

`samples/logs/SAMPLE_logs.zip` is not packaged. To try a ZIP, create one yourself from supported sample logs.

## Combined uploads

Use one upload area. Send several log files together, or one ZIP that contains them. Do not mix a ZIP with loose files in the same request.

The analyzer:

1. Checks each file's content, not just the extension.
2. Splits each accepted file into bounded chunks on complete lines and stores the chunks in the local investigation database.
3. Reads the stored chunks back in batches and parses them.
4. Merges the events into one chronological timeline.
5. Keeps the source filename on each event.
6. Correlates events across chunk boundaries and across files in the same investigation by source IP, host, and user.
7. Returns one combined report.

A later upload can add files to the same investigation. `investigations list` shows stored investigations. `investigations analyze` reruns detection from the stored logs. `investigations delete` removes the stored logs and the derived result. The localhost page has the same investigation list, rerun, and delete actions.

If a later upload is rejected and has the same filename as a file already stored in that investigation, the stored file stays accepted and later analyses still use it. The rejection is listed in the result. This covers a duplicate re-upload, the same file twice in one upload, the same ZIP twice, and a re-upload refused by the 64 MB file limit or the 128 MB investigation limit. The same content uploaded under a different filename is not stored a second time. Opening the store repairs an investigation whose stored file was previously marked rejected while its chunks were still present. Chunks are written and parsed one at a time, and stored events are read back in batches.

The store defaults to `~/.local/share/artex-detect/investigations.sqlite`, or `ARTEX_LOG_STORE` when that variable is set. The directory is private to the user. Uploaded logs are not included in the packaged archive.

If a batch mixes valid and invalid files, the rejected files are listed with the reason and the combined result is marked partial. Invalid files are not ignored.

## Limits

- At most 20 log files after ZIP extraction. If a loose-file batch is larger, the first 20 files in upload order are analyzed, every excluded file is named, and the result is marked partial. A ZIP with more than 20 entries is rejected as a whole.
- At most 64 MB per file
- At most 128 MB per investigation
- At most 20 ZIP entries
- At most 128 MB uncompressed ZIP contents
- At most 40 files stored in one investigation
- Lines longer than 1 MB are recorded and skipped. Shorter long lines, including lines over 131072 characters, are parsed when they match a supported format.
- Local request body at most 96 MB
- Stored chunks are about 1 MB and always end on a complete line
- One ZIP or several files, not both
- Nested ZIPs, encrypted ZIP members, symbolic links, and unsafe ZIP paths such as `../` or absolute paths are rejected

## What to upload

Collect **at least 24 hours** around the suspected activity. Prefer **7 days** when credential use may follow reconnaissance.

Upload every supported log type you have. If you upload only some types, the result lists checks that could not run and the additional logs that would help.

This tool accepts only the three log types below.

### Web access logs

- Why: reconnaissance, secret-file requests, scanner bursts, ARTEX User-Agent markers
- Where: nginx `/var/log/nginx/access.log`; Apache `/var/log/apache2/access.log` or `/var/log/httpd/access_log`
- Formats: nginx or Apache combined or common text
- Combined line: `IP ident user [day/Mon/year:hh:mm:ss +0000] "METHOD /path HTTP/1.1" status bytes "referer" "user-agent"`
- Common line: the same fields without referer and User-Agent
- Enables: ARTEX-B01, B03, B04, B06, B09, M01, M02, M03, D02 when the decoy path appears in the access log
- ARTEX-B01 needs two distinct requests: a probe, then a later secret-file request. One `/.env` line is not both events.

### Proxy and tunnel client addresses

Record the real client IP in the access log. A reverse proxy, SSH tunnel, or local forwarder that writes only `127.0.0.1` hides which client made each request.

Preferred recording:

- nginx: set the real client with `set_real_ip_from` for the proxy you trust, then log `$remote_addr` after that module has replaced it. Do not log a client-supplied `X-Forwarded-For` value from an untrusted hop.
- Apache: use `RemoteIPHeader` and `RemoteIPTrustedProxy` for the proxy you trust, then log `%a`.
- If the access log must keep the proxy address in the first field, append the real client as a trailing quoted field, for example `"203.0.113.99"`.

The analyzer does not trust a forwarded or trailing client address by default. Enable that only when you know the proxy wrote the real client IP:

```bash
python -m artex_detect analyze-logs --trust-forwarded-client samples/logs/regression/SYNTHETIC_tunnel.access.log
```

The upload page has the same checkbox, off by default. Shared addresses such as `127.0.0.1` and `::1` are not used to join different clients.

### Authentication logs

- Why: credential use, decoy accounts, SSH banners
- Where: Linux `/var/log/auth.log` or `/var/log/secure`, including sshd lines; Windows Security 4624 and 4625 exported to CSV
- Formats: Linux auth.log or secure text, including SSH; Windows Security CSV
- Windows Security CSV columns: `TimeCreated`, `EventID` 4624 or 4625, `TargetUserName`, `IpAddress`
- Optional Windows columns: `Computer`, `WorkstationName`
- Linux auth.log lines have no year. A December log analyzed in January is assigned the previous year.
- Failed-login lines include `Failed password`, `Invalid user`, and older `sshd(pam_unix)` authentication-failure lines.
- Linux secure logs may use classic syslog timestamps or ISO-8601 timestamps, and `sshd` or `sshd-session` process names.
- Each accepted file reports parsed lines, skipped irrelevant system messages, and unrecognized lines.
- Enables: ARTEX-B02, B07, D01, M02
- EVTX binary files are not supported

### Process creation logs

- Why: web-to-shell, discovery commands, persistence commands, command markers
- Where: Linux auditd EXECVE text from `/var/log/audit/audit.log`; Sysmon Event ID 1 or Security 4688 exported to CSV
- Formats: auditd EXECVE text; Sysmon Event ID 1 CSV; Security 4688 CSV
- auditd: lines with `type=EXECVE`, `msg=audit(epoch:serial)`, and `a0=`, `a1=` arguments. A matching `type=SYSCALL` line can supply `exe`, `node`, `uid`, and the parent process id. A web-server account such as uid 33 running a shell or a discovery command such as `id` or `hostname` is treated as web command execution. The same commands run by root during ordinary startup are not.
- Sysmon Event ID 1 CSV columns: `EventID` 1, `Image`, `CommandLine`, `ParentImage`, and `UtcTime` or `TimeCreated`
- Optional Sysmon columns: `Computer`, `User`
- Security 4688 CSV columns: `TimeCreated`, `EventID` 4688, `NewProcessName`, `CommandLine`, `ParentProcessName`
- Optional 4688 columns: `Computer`, `SubjectUserName`
- Enables: ARTEX-B02, B04, M02, M03

## Detections unavailable without the removed log types

The detection rules are still in the pack. These checks cannot run fully from the three supported upload types:

- ARTEX-B05: Docker API or container logs are no longer accepted. Privileged container create with a host mount cannot be confirmed. An HTTP access log can still show Docker API paths if nginx or Apache logged those requests.
- ARTEX-B07: Cloud identity logs are no longer accepted. Role assignment and access-key creation from CloudTrail or Entra ID will not appear. A process log can still show a local user-create command.
- ARTEX-B08: Combined and common access logs do not include Accept-Encoding, so the header-mismatch check cannot run on those files.
- ARTEX-D02: File access logs are no longer accepted. A decoy file read that never appears in a web access log will not be seen.
- ARTEX-B01 and ARTEX-B06: Host file-read logs are no longer accepted. Secret access is checked from web access logs.

JSON, JSONL, IIS W3C, Docker, file-access, and cloud identity files are internal or removed formats. They are not supported user uploads. An Apache error log is rejected as an error log, not as JSON.

## Not supported

- Binary EVTX files
- JSON and JSONL
- IIS W3C logs
- Docker, file-access, and cloud identity exports
- Packet captures
- Memory images
- Disk images
- Encrypted archives
- Nested ZIP files

## Sample logs

Labeled synthetic samples that the upload page accepts are listed in `samples/logs/README.md`. Start with `SAMPLE_http_artex_positive.access.log` and `SAMPLE_http_partial_only.access.log`. Independent verifier fixtures are in `samples/logs/verifier/`. Regression fixtures for the GitHub-log findings are synthetic equivalents in `samples/logs/regression/`. JSONL and other internal fixtures in that folder are for tests. They are not supported user uploads.

## Reading the result

1. Whether ARTEX was likely involved, with confidence. "Inconclusive" means the files were empty, rejected, unparsed, unknown, or only a partial set of log types, and no alert was found. "Unlikely from the uploaded logs" is used only when events were parsed, coverage was sufficient for the checks, and no alert fired. Neither result is an all-clear.
2. Rejected files, listed with the reason and what to upload instead. A mixed batch is marked partial. A rejected duplicate does not remove the file already stored under that name.
3. The combined chronological timeline, with the source filename on each event.
4. Unparsed files, listed with the reason.
5. Version matches, with confidence and limitations. A marker can be shared across versions, so a family match is not proof of one exact build.
6. Community collection findings, listed separately from pack alerts. Each row keeps the original confidence, source link, and whether the same value is already in the pack fingerprints.
7. offensive.agency infrastructure context. A match says "ARTEX-associated infrastructure seen" or names the other framework, with confidence and first/last seen dates. The host could be a researcher, an authorized red team, or an attacker. An IP match alone does not raise the verdict. CDN addresses are skipped and the domain or vhost is matched instead. The log time is compared with the observation window.
8. ARTEX-family Sigma findings, executed locally from the imported offensive.agency rules.
9. Other AI attack framework Sigma findings, such as CyberStrike AI and HexStrike AI. These are not attributed to ARTEX.
10. Sigma rules that could not be supported, plus rules that were disabled or adjusted, each with the reason.
11. Supporting evidence from the alerts.
12. What to contain first.
13. Checks that could not run, and which logs would enable them.
14. Whether events from different log types could be correlated by source IP, host, and user. If correlation was not possible, the result says so.

Authorized assessments can match the same rules. Confirm scope before containment.
