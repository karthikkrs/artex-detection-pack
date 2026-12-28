# Optional decoys

Decoys are high-value detections because a well-run environment has no legitimate reason to use them.

## Credential decoys

Create unused identities such as a backup admin or SQL service account. Give them no real privileges. Alert on any authentication, token use, or cloud API call.

## File decoys

Plant files that look like `.env`, `credentials.json`, or cloud key files in locations an agent is likely to read. Alert on read or copy. Exclude backup and DLP products that open every new file.

## Handling

Any unplanned decoy use is an incident until proven otherwise. If an authorized test is allowed to touch a decoy, record that in the engagement plan and filter only that source and window.

Example values are in `watchlist.example.json`. Replace them before use.
