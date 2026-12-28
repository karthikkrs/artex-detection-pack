# Coverage limits

The collector cannot see every public ARTEX copy.

Limits:

- GitHub search returns at most 1000 hits per query and reports a `total_count` that can be larger.
- Unauthenticated API quota is about 60 requests per hour. Authenticated quota is higher. Each repository costs several requests for releases, tags, source files, and fingerprints.
- Fork listing is paginated. If a run stops early, `data/versions.json` records the reported fork count, the number listed, pages fetched, and the next page.
- Private repositories, deleted repositories, and renamed projects that no longer match search terms are missed.
- Only selected text files are scanned. A fingerprint that lives only in an unscanned file will be missed.
- Autumn-27/ARTEX was removed from GitHub on 8 October 2026 and is expected to 404. Original versions from v0.1.0 through v0.3.15 are listed from public records and marked `deleted_unavailable_on_github`.

Always read `data/collector_report.json`, `data/versions.json`, and `VERSIONS.md` after a run. If `complete` is false, the version list is partial. Do not treat a partial catalog as a complete census.

Current catalog status for this pack:

- `complete` is false.
- The merged catalog has 27,324 entries from 3,814 repositories. A leading `v` is ignored during matching only when a digit follows it.
- Autumn-27/ARTEX is inaccessible on GitHub. Original versions v0.1.0 through v0.3.15 are listed from public records and marked deleted.
- GitHub search `ARTEX in:name` reported 1780 hits. Search returns at most 1000. Default search also excludes forks.
- GitHub search `ARTEX in:name fork:only` reported 43397 hits. 1000 were retrieved. The rest are beyond the search cap.
- The 2026-12-27 read-only collection listed 31,258 unique forks. 30,846 were public and had metadata. 412 now return not found.
- Releases and tags were enumerated for the 3,158 public forks that had tags or releases. 3,142 of those forks are in the catalog.
- 27,688 public forks have no tags or releases. Their source-declared versions were not read.
- 2,026 previously unenumerated discovered repositories were checked. 1,503 were treated as ARTEX lineage. 787 of those included repositories have no version entry.
- 55 discovered repositories were marked related and were not reviewed further.
- Forks of forks were not listed separately. Search was not extended past the earlier discovery cap.
- Search hits whose names are unrelated, such as ArtExplorer or Artexis profile repositories, are filtered out.
- Fingerprints still come mainly from selected default-branch files. Tagged-version fingerprinting was not completed for the merged catalog.
- Catalog rows are unique per repository and version. A release and a tag of the same version are one row, with `observed_as` listing both.
- GitHub tag listings do not include dates. A release date is copied only onto the same repository and version. A commit date is used only when that commit date was collected. Dates are not copied from a different version.
- Updates merge with the existing catalog. A short run does not replace the 27,324-entry catalog or the packaged fingerprints.

The machine-readable gap list is in `data/versions.json`.

Behavioral rules exist because names and strings change across forks. Markers remain useful supporting evidence.

The local log analyzer accepts nginx or Apache combined or common access logs, Linux auth.log or secure text, Windows Security 4624/4625 CSV, Linux auditd EXECVE text, and Sysmon Event ID 1 or Security 4688 CSV. Shared proxy addresses are not treated as one client, and forwarded client addresses are trusted only when explicitly configured. Checks that needed Docker, file-access, cloud identity, IIS W3C, or JSON exports cannot run fully from those uploads. See `docs/LOG_ANALYSIS.md`.

The community collection import records its own commit, license, missing files, and version links in `data/community_intel.json`. Low-confidence community IP addresses are hunt leads. A community match is not proof of one ARTEX build. Version links are stored only when the community source text supports the match.
