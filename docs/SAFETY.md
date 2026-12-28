# Safety

This pack is defensive.

Allowed:

- Read public GitHub metadata and text files.
- Write detection rules, playbooks, and local evaluation fixtures.
- Hash or summarize fingerprints.

Not allowed, and not implemented:

- Executing ARTEX or any untrusted repository code.
- Building or running ARTEX containers or binaries.
- Scanning, probing, or exploiting third-party systems.
- Publishing exploit steps or detection-evasion instructions.
- Sending telemetry, alerts, uploaded logs, or credentials to any remote service.
- Binding the log analyzer to a public interface. It listens on localhost only.
- Storing real secrets or customer data.
- Bundling, printing, or sharing a GitHub token. Each user supplies their own token, and it is sent only to GitHub over HTTPS.

If a collector or test fails, keep the command, the error, and the fix with the change that corrects it.
