# CI read access to private packages

A pipeline step asks the broker for a GitHub token when it needs one. Nothing static is stored in CI.
The shikki-bot app key stays in the vault and inside the broker process.

## The verb

```
hanko issue github-read --org <org> --repo <name> [--repo <name>]...
hanko issue github-read --org <org> --all-repos
```

| | |
|---|---|
| `<org>` | `shikki-io`, `obyw-one` or `FJ-Studios` |
| `<name>` | the repository name without the owner |
| stdout | the token and a newline, nothing else |
| failure | exit 1, the reason on stderr, stdout empty. A locked vault says `the vault is locked` |
| permissions | `contents: read`, `metadata: read` |
| lifetime | 60 minutes, fixed by GitHub. To end it sooner: `DELETE https://api.github.com/installation/token` with the token as bearer |

## The Woodpecker step

The step runs on the darwin agent, which is the same user as the broker. Git gets the token through
its environment, with a throwaway `HOME`, so no file and no host credential is involved.

```bash
set -euo pipefail
token="$("$HOME/.shikki/bin/hanko" issue github-read --org shikki-io --repo shikki-plugin-api)"
export HOME="$(mktemp -d)"
export GIT_CONFIG_COUNT=1
export GIT_CONFIG_KEY_0="url.https://x-access-token:${token}@github.com/.insteadOf"
export GIT_CONFIG_VALUE_0="https://github.com/"
swift package resolve
```

Do not run the step with `set -x`, and do not fall back to another credential when `hanko` fails.

## Who may ask

Only the broker's own user can reach the socket.

| `[rbac] mode` | what a step needs |
|---|---|
| `owner-ambient` (default) | nothing |
| `enforce` | `SHIKKI_AGENT_TOKEN` for an `agent` identity scoped to `issue/github-read/<org>/<repo>` (`all-repositories` as the repo for `--all-repos`) |

In `owner-ambient` mode every process of that user can also read the app key, so the narrow scope
only protects anything once the broker runs in `enforce` mode.

Every request writes one audit row per repository: who asked, the repository, the expiry. Never the token.

## Vault entries

`shikki-bot-app-id`, `shikki-bot-app-pem`, and per organisation `shikki-bot-install-shikkiio`,
`shikki-bot-install-obyw`, `shikki-bot-install-fj`. Each value is the entry's `value` field.
