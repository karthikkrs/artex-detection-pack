# Pack report

This report records what was actually run. It does not claim a complete GitHub census, and it does not claim that Sigma, Microsoft Sentinel, or Splunk queries were executed in those products.

## Evaluation

The local Python engine was run on the labeled samples in `eval/samples/`.

- Positive samples detected: 17/17
- Benign samples that alerted: 1/20
- The benign alert is B03, an authorized assessment sample that uses `ARTEX-Assessment/1.0`
- Ordinary administration sample B16 did not alert
- Microsoft Sentinel executed: no
- Splunk executed: no

Positive samples are synthetic reconstructions of publicly documented defensive observations. They are labeled in the sample files. The benign set now includes ordinary admin sequences, ordinary 404s, and documentation paths that contain `.env`.

## Tests

`pytest -q` result: 130 passed.

The tests use synthetic tokens only. They cover session setup, a hidden prompt, environment and GitHub CLI sources, a user-only saved file, token removal, a successful unified update, an invalid token that keeps the previous catalog, localhost CSRF rejection, offline analysis without a token, and absence of token leakage. Combined-upload tests cover several files, a ZIP, an unsafe ZIP path, rejected JSONL, empty, binary, and unrecognized files, and CLI plus server enforcement. Investigation tests cover long lines, skipped overlong lines, `linux_secure` ISO timestamps, cross-chunk correlation, investigation isolation, persistence, deletion, the `norma/` false match, account names that contain `artex`, and auditd uid 33 discovery commands. A multipart upload test checks that the original filename is kept. New regression tests cover a rejected duplicate re-upload, the same file twice in one upload, the same ZIP twice, a size-limit rejection, repair of a stored file that was marked rejected, identical content under another filename, rejected ZIP members in the investigation result, UI duplicate upload, `xnorma/1.0`, and an unparseable access timestamp.

## Version catalog

`data/versions.json` and `VERSIONS.md` list unique repository and version pairs. The merged catalog imported from the 2026-12-27 read-only collection is the current catalog.

- Complete GitHub census: no
- Version entries: 27324
- Unique repository and version pairs: 27324
- Unique repositories in the catalog: 3814
- Unique version strings: 762
- Deleted original versions marked unavailable on GitHub: 19
- Fingerprints: 119
- Version rows with fingerprint links: 114
- Forks listed in the collection: 31258
- Public forks with metadata: 30846
- Forks that now return not found: 412
- Public forks with tags or releases enumerated: 3158
- Public forks with no tags or releases: 27688
- Previously unenumerated discovered repositories checked: 2026
- Stopped for GitHub rate limit: no

A release and a tag of the same version are stored as one row. `observed_as` records both. A leading `v` is ignored during matching only when a digit follows it, so `vulnhub-0.3.43.1` stays `vulnhub-0.3.43.1`.

The catalog is still incomplete. Source-declared versions were not read for the 27,688 public forks that have no tags or releases. 787 included discovered repositories have no version entry. 55 related repositories were not reviewed further. GitHub search caps still apply. Forks of forks were not listed separately. Autumn-27/ARTEX still returns not found.

`python -m artex_detect merge-versions` merges a later catalog without dropping rows from either file, and it recomputes catalog counts from the merged rows. Full refreshes and incremental updates also merge with the existing catalog and fingerprint list.

Mocked update checks on copies of this catalog, with no live GitHub calls:

| Mode | Entries after | Original entries missing | Fingerprints after | Original fingerprints missing | Original fingerprint links missing |
| --- | ---: | ---: | ---: | ---: | ---: |
| `collect --no-incremental` | 27325 | 0 | 121 | 0 | 0 |
| incremental `update` | 27325 | 0 | 121 | 0 | 0 |
| `update --no-incremental` | 27325 | 0 | 121 | 0 | 0 |

Each mocked run added the synthetic tag `BaaRai/ARTEX` `v9.9.9-preservation` and kept `complete` false. No `fork_head` placeholder rows were added. The localhost search for `vulnhub` returned 15 matching rows and reported the catalog incomplete. Searching `yangzifun/ARTEX` returned 38 rows across 2 pages.

## Remaining catalog gaps

- Source-declared versions for forks with no tags or releases
- Version entries for 787 included discovered repositories that had no tags, releases, or declared version in the checked files
- 55 related repositories that were not reviewed further
- Search results beyond the GitHub 1000-result cap
- Forks of forks
- Tagged-version fingerprints for catalogued releases
- `amshivang/ARTEX` returned not found when its refs were requested

## Community collection import

The community import was preserved.

- Repository: dale-sapalonah/artex-threat-intel
- Commit: `2af389fe1593f3e270abb12e34e2a531cd8a032f` (2026-12-25T05:21:39Z)
- License: CC BY 4.0
- Indicators imported: 3397
- Indicators that exactly match an existing pack fingerprint: 12
- Version links kept because the community source text supports them: 9
- Import complete: yes
- Refresh status on the latest collect: unchanged

## Local log analysis

The user upload path now accepts several files or one ZIP, merges events into one timeline, and keeps the source filename on each event. Content is checked on the browser, the localhost server, and the CLI. Supported uploads are nginx or Apache combined or common access logs, Linux auth.log or secure text, Windows Security 4624/4625 CSV, Linux auditd EXECVE text, and Sysmon Event ID 1 or Security 4688 CSV.

Actual results from this run:

- Combined `SAMPLE_mixed_positive` HTTP, auth.log, and auditd EXECVE files: 4 events, likely, B02 and B01, correlated, source filenames kept on the timeline
- ZIP of `SAMPLE_http_artex_positive.access.log` and `SAMPLE_auth.log`: 5 events, likely, B01/M01/M02, extracted source filenames kept
- Mixed `SAMPLE_http.access.log` plus `SAMPLE_process.jsonl`: HTTP events analyzed, JSONL rejected by name, combined result marked partial
- `empty.log` on the CLI: rejected as empty, with the supported formats named
- ZIP member `../escape.access.log`: rejected because the ZIP path is unsafe
- Browser check of the upload page: one upload area, three supported types, combined mixed-file result, partial mixed valid/invalid result, and ZIP result

Internal tests still parse JSONL and other fixtures through the unrestricted parser. Those formats are not presented as supported user uploads.

The localhost server binds to 127.0.0.1. Uploaded logs are not sent to an external service. Offline analysis does not need a token.

## Incremental updates and community refresh

Regression tests cover a new release and tag appearing while the default branch is unchanged, and a later run finding a new fork, a renamed fork, and a nested fork. A partial community refresh against a new commit keeps the previous complete indicator set and rules index.

The community collection remains at commit `2af389fe1593f3e270abb12e34e2a531cd8a032f` with 3397 indicators. Imported community rule files are packaged and are not executed by the analyzer.

Daily updates stay off until the user enables them. This run did not enable a daily update.

## Bring-your-own token

Each user can supply their own GitHub token in the CLI or the localhost analyzer. The update checks the token, fetches the community collection, scans public repositories and forks, and merges the results. A failed update keeps the last good data. No real token was used in this run, and no token is packaged.

## Independent verifier issues

1. Inconclusive results and unparsed files: fixed. Empty, garbage, EVTX-like, and partial uploads with no alert return inconclusive. Unparsed files are listed. Windows Security CSV with `TimeCreated`, `EventID`, `TargetUserName`, and `IpAddress` is parsed.
2. B02 false positives and missed cross-source sequences: fixed. Ordinary HTTP 200s are not recon. Events are correlated by source IP, host, and user. The result says when correlation is not possible.
3. SIEM rule consistency: Sigma sequence rules now use correlation documents. KQL and SPL use the same probe, secret, burst, and User-Agent conditions as the engine. Sentinel marker queries are uncommented. Consistency tests were added. Sentinel and Splunk queries were still not executed in those products. They remain untested drafts.
4. Version catalog coverage: releases and tags were deduplicated. Forks are listed through `/forks` with resume state. Unrelated search names are filtered. A full fork and version census is still incomplete without a token and more quota.
5. Fingerprints, packaged state, auth.log year, benign evaluation: auth.log year handling and the benign set were fixed. Safe collector state is packaged. Version-level fingerprint extraction is implemented, but this run did not finish it. Later catalog data from another machine can be merged with `merge-versions`.

Unresolved:

- Complete public fork and version census
- Tagged-version fingerprints for every catalogued release
- Execution of KQL and SPL in Sentinel and Splunk
- Catalog data still being collected separately on another machine
- Software Heritage verification of deleted original versions, which previously returned 403

## Independent GitHub log findings

Public GitHub logs from the independent test were analyzed locally. No downloaded code was executed, and no address from those logs was contacted. Regression tests use synthetic equivalents. Loghub 2k logs and the AGPL sample were not copied into this pack.

Before results are from build 978748a6 / commit 9a3f14a. After results are from this run.

| Case | Before | After |
| --- | --- | --- |
| 22-file batch | First 20 analyzed. Last two dropped and not named. | First 20 analyzed. Excluded files named. Result partial. |
| Single `/.env` in irtex combined/common | B01, probe and secret were the same request | B01 did not fire. B04 fired on the script command request. |
| Anuup S1 benign | inconclusive, no alerts | inconclusive, no alerts |
| Anuup S1 + S6 | likely, B03 from the combined loopback burst | likely, B04 and M01 from S6 itself. B03 did not fire. |
| Same S6 file twice | 32 events, likely, B03 | 16 events. Duplicate copy named. Result partial. |
| Anuup S4 spoofed scan | inconclusive | possible, B09 |
| Anuup S5 web shell access log | inconclusive | possible, B04 |
| Anuup S6 full chain | possible from a community finding only | likely, B04 and M01 for `artex-agent/0.9` |
| Anuup S8 slow scan | inconclusive | possible, B09 |
| silexi Sysmon CSV with `artex` | inconclusive | possible, M02 |
| silexi benign Sysmon CSV | inconclusive | inconclusive, no alerts |
| Apache error log | rejected as JSON | rejected as an Apache error log |
| Linux_2k `sshd(pam_unix)` | rejected as unsupported | accepted, 489 parsed, 1511 irrelevant, 0 unrecognized |
| OpenSSH_2k | 522 events, Invalid user skipped | 636 parsed, 1364 irrelevant, 0 unrecognized |
| Tunnel log, default | B01, clients grouped on 127.0.0.1 | B01 on distinct `/.env` then `/.git/config`. Forwarded client not trusted. |
| Ammit benign and noisy nginx | inconclusive | inconclusive |

Evaluation stayed 17/17 positive and 1/20 benign.

Remaining limitations:

- Sigma, Sentinel, and Splunk queries were not executed in those products.
- A shared proxy address still cannot separate two clients that also share the same User-Agent, unless forwarded-client trust is enabled and the proxy recorded the real client.
- Sequential-scan detection looks for a letter prefix plus an increasing number. Other scan shapes can still be missed.
- JSONL process records remain unsupported user uploads. Converted Sysmon CSV is the supported process path.
- Linux auth line counts treat other valid syslog messages as irrelevant. A malformed sshd line would be unrecognized.
- The version catalog is still incomplete.

## Public lab log run

Public lab logs from https://github.com/papa-anniekey/artex__x_splunk were analyzed locally. The archive was treated as data. No downloaded code was executed, and no address from those logs was contacted. The original ZIP files were uploaded unchanged.

Before results are from the independent test of the previous pack. After results are from this run.

| Case | Before | After |
| --- | --- | --- |
| Campaign 1 `nginx_access_log_1798124034.zip` | Rejected: larger than 5 MB. After a lossless split, part10 was likely because of a community match for `norma/`. | Exit 0. Verdict possible, confidence low. 137515 events after dropping 6234 duplicates. 143749 lines parsed, 41 unrecognized, 47 chunks. Alerts B04, B01, B06, B03. Community findings none. Marker alerts false. 139.725s. Peak child RSS 534220 KB. |
| Campaign 1 line 143746 | User-Agent `jwt-check-normal` was reported as community indicator `norma/`. | `norma/` does not match. The string `norma/` is absent from the campaign 1 file. |
| Campaign 2 `redteam_run2_raw_logs.zip` | Only `linux_audit.log` was accepted: 193 events, 0 alerts. `linux_secure.log` was rejected. Access log rejected as larger than 5 MB. | Exit 0. Verdict possible, confidence low. 26753 events after dropping 1212 duplicates. Partial because JSON, MySQL, nginx error, and manifest members were rejected. 27.129s on the combined run. Separate campaign 2 peak child RSS 210100 KB, 26.235s. |
| Campaign 2 `linux_audit.log` | 193 events, 0 alerts. | 193 events. B04 evidence includes `web account www-data`, `command id`, and `command hostname`. Six audit events have uid 33. Root `uname` and `id -u` did not add B04 evidence. |
| Campaign 2 `linux_secure.log` | Rejected as unsupported. | Accepted as `auth_linux`. 1 parsed, 79 irrelevant skipped. |
| Account names containing `artex` | Marker rules did not fire. | Marker alerts stayed false. Community findings stayed empty. An account name alone is not treated as ARTEX. |

Campaign 1 accepted file: `nginx_access_log_1798124034.txt`, format `http_access`. Campaign 2 accepted files: `access_combined.log` 27771 parsed / 17 unrecognized / 13 chunks; `linux_audit.log` 445 parsed lines / 193 events; `linux_secure.log` 1 parsed. Rejected campaign 2 members: `redteam_api.log`, `redteam_mysql_general.log`, `redteam_vampi_sql.log`, `nginx_error.log`, `_manifest.txt`.

The `norma/` false match came from stripping the trailing slash and then doing a substring search, so `norma` matched inside `jwt-check-normal`. User-Agent matching now keeps the slash and requires token boundaries. The same campaign files were checked for other community indicators. The only old User-Agent collision was `norma/` against `jwt-check-normal`. No campaign source IP matched an imported address indicator. No imported hash, path, domain, filename, or string indicator appeared in the campaign logs.

The audit miss had two causes. The parser did not keep uid, and `_bare_field` later read `uid=` from inside `auid=4294967295`. Field extraction now requires a whole field name, so `uid=33` is kept and mapped to `www-data`. B04 alerts when that web account runs a shell or a discovery command such as `id` or `hostname`. The same commands run by root stay quiet.

Evaluation stayed 17/17 positive and 1/20 benign.

The localhost page was checked after this change. A benign sample stored as investigation `ui-benign` returned inconclusive with no alerts, kept the original filename, reran, and deleted. The positive HTTP sample returned likely with B01, M01, and M02. The sample auditd file stored 1 process event from 2 parsed lines and raised no alert.

## offensive.agency import

Credit: offensive.agency, data by ONYPHE. License: CC BY 4.0. The tracker source code was not copied. `/api/v1/lookup` was not called. Log addresses were matched locally.

- Reference day: 2026-12-27
- Last collection: 2026-12-28T00:04:57+00:00
- Hosts imported: 25696
- Domains imported: 7121
- Sigma rules imported: 429
- Executable, including adjusted rules: 332
- Adjusted for execution only: 7
- Disabled: 15
- Unsupported: 82
- ARTEX-family rules: 61, of which 45 executable, 1 adjusted, 1 disabled, and 14 unsupported
- Other-framework rules: 368

Disabled rules: AIDA_4, AIRecon_1, AutoPentester_1, AutoPentester_2, AutoPentester_3, ClaudeBugHunter_2, MAPTA_1, MAPTA_2, MAPTA_3, Netwala_1, PentestAgent_1, Pojun_3, Shannon_1, WolfShell_1, hackingBuddyGPT_2. Pojun_3 matches an ordinary Chrome User-Agent. hackingBuddyGPT_2 matches any `id -u`. Adjusted rules: CAI_1, CLPZ_1, HexStrike_AI_1, LuaN1aoAgent_1, OpenHack_5, Pojun_2, VibePentest_1. Original YAML files are unchanged.

Unsupported reasons: 49 proxy, 12 DNS, 3 network connection, 3 Windows 4768/4776, 2 CloudTrail, 2 firewall, 2 Kubernetes, and 1 each for registry, Azure sign-in, application web, macOS process, file delete, Zeek connection, Zeek HTTP, PowerShell script block, and Windows System.

A console IP or domain match is reported as context. It does not raise the ARTEX verdict. CDN addresses are skipped. Other frameworks are listed separately from ARTEX.

## Build-10 verification fixes

The independent verification of build 10 found that a rejected re-upload with the same filename marked the stored file rejected. Later analysis then skipped it.

Actual CLI results after the fix:

| Step | Result |
| --- | --- |
| `analyze-logs --investigation dup-a` on the positive HTTP sample | likely, medium, 3 events, B01, M01, M02 |
| Add the same positive sample and `SAMPLE_auth.log` | likely, medium, 5 events, B01, M01, M02. The positive sample stayed stored. The duplicate was listed as rejected. |
| `investigations analyze dup-a` | likely, medium, 5 events, same alerts |
| Same positive sample twice in one upload | likely, medium, 3 events, B01, M01, M02 |
| Same ZIP twice | First upload: likely, 5 events. Second upload: likely, 5 events. Both stored members stayed accepted. |
| UI upload of the positive sample, then the same file plus auth | likely, medium, 3 events, then likely, medium, 5 events. B01, M01, and M02 stayed. |

Opening the store restores a file that still has its hash and chunks after the old rejection bug. A rejected ZIP member is listed in the investigation `rejected_files`. `investigation.analyzed_at` is filled in the analysis result. The same content under a different filename is not stored twice.

M01 and the matching fingerprint now require a boundary before `norma/`. `norma/1.0` still raises M01. `xnorma/1.0` does not.

Memory was reduced by writing and parsing one chunk at a time, reading stored events in batches, correlating without copying every event, and dropping duplicate events while they are read. Actual peaks on this machine:

| Case | Events | Time | Peak RSS |
| --- | ---: | ---: | ---: |
| 60 MB ordinary log, 86400 distinct lines | 86400 | 173.265 s | 374440 KB |
| 60 MB log of one repeated line | 1 after dropping 662257 duplicates | 72.455 s | 187688 KB |

The independent verification had measured about 924996 KB for a 60 MB log. The store is still larger than the log: 124874752 bytes for the campaign 1 investigation.

## Public lab log run after this update

The original public ZIPs were analyzed again locally. No downloaded code was executed, and no address from those logs was contacted.

Before results are from the build-10 run on this machine, before the offensive.agency import. After results are from this update.

| Case | Before | After |
| --- | --- | --- |
| Campaign 1 `nginx_access_log_1798124034.zip` | possible, low. 137515 events after dropping 6234 duplicates. Alerts B04, B01, B06, B03. No community findings. 125.844 s. Peak RSS 531324 KB. | possible, low. 137515 events after dropping 6234 duplicates. Alerts B04, B01, B06, B03. No community findings. No infrastructure match. No ARTEX-family Sigma match. Other-framework Sigma: HexStrike_AI_2, 1 match, on `/auth/failure?provider=<svg/onload=alert('XSS-CVE-2025-48954')>`. That match did not raise the ARTEX verdict. 329.019 s. Peak RSS 426812 KB. |
| Campaign 2 `redteam_run2_raw_logs.zip` | possible, low, partial. 26753 events after dropping 1212 duplicates. Same alerts. 106.916 s. Peak RSS 219536 KB. | possible, low, partial. 26753 events after dropping 1212 duplicates. Same alerts. Accepted `access_combined.log`, `linux_audit.log` with 193 events, and `linux_secure.log`. Rejected `redteam_api.log`, `redteam_mysql_general.log`, `redteam_vampi_sql.log`, `nginx_error.log`, and `_manifest.txt`. Correlation stayed false because 187 events had no source IP, host, or user. Other-framework Sigma: HexStrike_AI_2, 1 match, on the same XSS query marker. 63.28 s. Peak RSS 179720 KB. |
| `SAMPLE_http_benign.access.log` | not run alone in the before capture | inconclusive, low, 2 events, no alerts, 2.022 s, peak RSS 114860 KB |
| `SYNTHETIC_benign_browse.access.log` | not run alone in the before capture | inconclusive, low, 6 events, no alerts, 1.908 s, peak RSS 115020 KB |
| `benign_admin_env.access.log` | not run alone in the before capture | inconclusive, low, 2 events, no alerts, 2.036 s, peak RSS 115100 KB |

Campaign 1 runtime rose because the analyzer now executes the imported Sigma rules. Evaluation stayed 17/17 positive and 1/20 benign.

The localhost page was checked after this change. Uploading the positive sample as `ui-dup-check` returned likely, medium, 3 events, B01, M01, and M02. Adding the same file and `SAMPLE_auth.log` kept likely, medium, 5 events, and the same alerts. The duplicate file was listed as rejected. The stored positive sample stayed in the investigation.

## Safety

The collector reads public GitHub metadata and text. It does not execute ARTEX. The log analyzer stays on localhost. The offensive.agency download uses the documented feed and rules URLs only.
