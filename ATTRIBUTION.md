# Attribution

This pack uses publicly documented defensive observations. It does not vendor ARTEX source code.

## Public reports and studies

- James Brine, "ARTEX AI agent: how to spot it", updated 26 December 2026. https://jamesbrine.com.au/intel/artex/
  Used for honeypot markers, behavioral patterns, and Docker/Elasticsearch/Kubernetes sequences. Addresses from that page are not copied into this pack as blocklists.
- Café Security Research, "ARTEX: what the code says", study artex-2026-11, version 1.8, 13 December 2026. https://research.cafesecurity.com/artex/study/
  Text cited as CC BY 4.0. Used for architecture, health-check, and decoy-credential context.
- Threat Landscape, "Five Security Teams Found the Same Fingerprint in ARTEX Attacks", 21 December 2026. https://threatlandscape.io/blog/artex-fingerprint-intent-id-detection-december-2026
  Used for intent-ID hunting context and published User-Agent examples.
- Vectoral / Matt Lenhard, "Inside ARTEX", 22 November 2026. https://vectoral.com/blog/inside-artex
  Used for console, tool-name, and session-header context.
- offensive.agency, data by ONYPHE, CC BY 4.0. https://www.offensive.agency
  Console host and domain lists, and the published Sigma rules, were imported from the free documented API at https://www.offensive.agency/api and https://www.offensive.agency/rules/offensive-agency-rules.zip. Credit: "offensive.agency, data by ONYPHE". The lists are exposed-console observations, not proof that a host attacked anyone. Matching is local. The pack does not call `/api/v1/lookup` and does not send log addresses to offensive.agency. Original Sigma YAML files are stored under `detections/offensive-agency/sigma/`. The tracker source code is AGPL-3.0-or-later and is not copied. Athar console fingerprints are not imported.
- dale-sapalonah/artex-threat-intel, CC BY 4.0. https://github.com/dale-sapalonah/artex-threat-intel
  Indicators, detection rules, hunt queries, and cited repository notes were imported into `data/community_intel.json` and `detections/community/`. Each imported rule keeps a source link and license label. Changes: attribution headers were added, indicators were deduplicated against this pack's fingerprints, and version links were kept only where the community source text supports the match. SigmaHQ rules in that collection remain under Detection Rule License 1.1. Microsoft Sentinel community queries remain under MIT. noodlemctwoodle/artex-beta-detections rules remain under Apache-2.0. License texts and notices are stored beside those files.

## Source repositories read statically

- BaaRai/ARTEX, AGPL-3.0. https://github.com/BaaRai/ARTEX
  Files read for fingerprints included `go.mod`, `server/update_check.go`, `config/task_user_agents.go`, and `docs/scanner-user-agent.md`.
- Hinln/ARTEX, AGPL-3.0 archive of v0.3.15. https://github.com/Hinln/ARTEX
  `go.mod` read to confirm the original module path.
- RuoJi6/ARTEX, AGPL-3.0. https://github.com/RuoJi6/ARTEX
- cskwork/scopeweaver, AGPL-3.0 renamed fork. https://github.com/cskwork/scopeweaver

Only short defender-observable strings, paths, and module names are retained, with provenance. No ARTEX binaries were downloaded or executed.

## Independent GitHub log test

An independent test ran public GitHub logs through the combined-upload build. Regression fixtures in `samples/logs/regression/` are synthetic equivalents. The public logs were not copied into this pack.

- Anuup-10/artex-defence, MIT. Lab access-log patterns informed the sequential-scan, web-shell, and `artex-agent/0.9` cases.
- silexi/ai-pentest-agent-detection, MIT. Recorded lab process names informed the `artex` process marker.
- BriceLancaster/agentic-scanner-defense-kit, Apache-2.0. The tunnel fixture informed forwarded-client handling.
- xqtrai/irtex, MIT. A single `/.env` request informed the distinct-event B01 fix.
- loghub, research/academic use with citation (Zhu et al., ISSRE 2023). Apache error, Linux messages, and OpenSSH controls informed parser and rejection-reason fixes. Those 2k logs are not redistributed here.
- amurlaniakea/autopentest-shield, AGPL-3.0. The sample access log was analyzed locally during the independent test and is not redistributed here.

## Standards

Sigma rule structure follows the public Sigma specification. KQL and SPL queries are original starting points and must be mapped to local field names.
