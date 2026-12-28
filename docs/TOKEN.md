# Bring your own GitHub token

Each person who updates this pack uses their own GitHub token. The pack does not include a shared token, and it never prints, packages, or uploads a token.

Offline log analysis does not need a token. Uploaded logs stay on this computer.

## Create a short-lived read-only token

1. Sign in to GitHub and verify your email address if GitHub asks.
2. Open the profile menu, then **Settings**, then **Developer settings**.
3. Under **Personal access tokens**, open **Fine-grained tokens**.
4. Choose **Generate new token**.
5. Name the token `artex-detection-pack-readonly`.
6. Set **Expiration** to 7 days, or the shortest period that covers this update.
7. Set **Resource owner** to your own GitHub user.
8. Set **Repository access** to **Public repositories**. Do not grant private repositories.
9. Leave every permission at **No access**. Fine-grained tokens already include read-only access to public repositories.
10. Do not add Contents, Administration, Workflows, or any account permission.
11. Generate the token and copy it once.

GitHub documents this flow at https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens.

## CLI

```bash
python -m artex_detect token instructions
python -m artex_detect token setup
python -m artex_detect update
python -m artex_detect token status
python -m artex_detect token remove
```

`token setup` reads the token from a hidden prompt. The default is this process only.

Other sources, in order:

1. A token supplied for this command
2. A token saved for this analyzer session
3. `GITHUB_TOKEN` or `GH_TOKEN`
4. A token previously saved on this computer
5. The existing GitHub CLI login, from `gh auth token`
6. A hidden prompt, when `update` is run in a terminal

```bash
python -m artex_detect token setup --from-env
python -m artex_detect token setup --from-gh
python -m artex_detect token setup --persist
```

`--persist` stores the token in the OS keychain when `secret-tool` is available. Otherwise it writes a user-only file under the user config directory, outside this project, with mode `0600`. `token remove` deletes the session token and the saved token. If `GITHUB_TOKEN` is still set in the shell, unset it separately.

Do not put the token on the command line unless you accept that it can appear in process lists and shell history.

## Local analyzer

```bash
python -m artex_detect serve
```

Open http://127.0.0.1:8765/. The page includes the same token steps, a password field, an optional save checkbox, a GitHub CLI option, update progress, rate-limit counts, and a remove button. The save checkbox is off by default.

The analyzer accepts token and update requests only from this localhost page. Cross-site requests are rejected.

## What the update does

One update:

1. Checks the token and the GitHub rate limit.
2. Fetches fingerprints and IOCs from https://github.com/dale-sapalonah/artex-threat-intel.
3. Scans public GitHub repositories and forks for ARTEX versions and fingerprints.
4. Merges and deduplicates the results and keeps source links, license, and attribution.

If the token is invalid, expired, or rate-limited, the update stops and the last good catalog stays in place.

## Safety

- The token is sent only to GitHub over HTTPS.
- Redirects off GitHub are refused, and the token is not forwarded to raw file hosts.
- Tokens are excluded from logs, reports, exports, packages, and shared alerts.
- Revoke the token on GitHub when the update is finished.
