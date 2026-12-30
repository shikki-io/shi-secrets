# Changelog

All notable changes to **shi-secrets** are recorded here.

This file starts at 0.10.0, the first release that needed one. Notes for 0.1.0
through 0.9.1 are on the repository's GitHub Releases page and are not
back-filled here, because inventing entries after the fact produces a changelog
nobody can trust.

Versioning is semantic with a `0.` major, so a **minor may break**: SwiftPM
treats `0.y.z` the way it treats a major, and consumers declaring
`from: "0.9.1"` do **not** pick up `0.10.0` automatically.

## 0.15.0 — 2026-12-30

MINOR, pre-1.0. One behaviour change for anyone embedding the kit, and a plugin
where there was only a library.

- **shi-secrets ships a plugin, not just a library** (#97). The package now
  carries a plugin surface alongside `ShiSecretsKit`.
- **The JSON codec is CoreKit's, resolved from the container** (#96). The kit no
  longer carries its own codec vocabulary.
- **Kit floors move to the current releases** (#99): ShellKit 0.14.0 -> 0.21.0 and
  SwiftMCP 0.8.0 -> 0.20.0. SwiftMCP 0.20.0 dropped `JSONEncoder.mcp` /
  `JSONDecoder.mcp`, so the three call sites in `HankoMCPKit` encode through
  CoreKit's `JSONCodec` at the `.standard` flavour — ISO-8601 plus `sortedKeys`,
  against the removed codec's `[.sortedKeys]`. Every usage encodes and decodes
  through the same codec, so no stored or transmitted form changes.
- **CI**: the e2e job takes a build slot, and a green commit is not run twice (#98).
- **Lint**: every fleet-lint finding on `main` is cleared (#95), and the fleet test
  scratch and run output are ignored (#94).

## 0.14.0 — 2026-12-17

A minor on a `0.` major, so it may break: **the shikki-plugin-api floor rises from 0.1.4 to
0.28.0** (see Changed). Consumers declaring `from: "0.13.0"` pick the new floor up through
SwiftPM resolution.

### Changed

- **`shi secrets` writes through `PluginOutput`** (#92). The dispatch entry point builds one
  output value from the verb's own arguments and every verb writes through it: an answer goes
  to `result`, commentary and refusals to `diagnostic`. This covers the verbs 0.13.0 added
  (`get --check-exists`, `set --stdin`, `setup master-password`, `vault`, `unlock`). The form
  comes from `--format`, or a bare `--json`, then the environment. The usage text of
  `setup vault-credentials` is a value, so it is the answer to `--help` and commentary after a
  bad invocation.
- **The shikki-plugin-api floor is 0.28.0** (was 0.1.4), for `PluginOutput` and the stdio
  ratchet.

### Internal

- A conformance test counts the raw output sites of each target with the plugin API's
  `StdioServerRatchet` and pins them, so a site can be removed and never added. The pins are a
  snapshot of this release, not a reduction: `ShiSecrets` 119, `ShiSecretsBrokerd` 11,
  `ShiSecretsClient` 2, `ShiSecretsKit` 3, `HankoCLI` 2, `HankoDaemonExec` 2, `HankoMCP` 0 and
  `HankoMCPKit` 0.
- `HankoMCP` and `HankoMCPKit` are stdio servers, where stdout is the JSON-RPC channel. A test
  holds both at zero raw writes and zero raw diagnostics.

## 0.13.0 — 2026-12-15

A minor on a `0.` major, so it may break: **`ShiSecretURI.namespace` is now optional**
and **the SwiftMCP and CoreKit floors rise** (see Changed). Consumers declaring
`from: "0.12.2"` do not pick it up automatically.

### Added

- **A bare name is a secret reference** (#89). `hanko set ci-woodpecker-agent-secret
  --stdin` failed with "Unsupported URI scheme", while `shi secrets` and deploy.sh use
  bare names. `ShiSecretURI.parse` now takes `shi-secret://<ns>/<key>`, the same without
  the scheme (`backup/restic-nuc-dev`), and a name-only reference with no namespace
  (`ci-token`, `idmsa.apple.com`). A string starting with `-` is never a name.
- **`<verb> --help`** for `get`, `set`, `delete`, `to-env` and `rotate` prints usage and
  exits 0 instead of parsing the flag as a reference.

### Changed

- **`ShiSecretURI.namespace` is `String?`** (#89); `qualifiedKey` is the bare name when it
  is nil, so broker lookups are unchanged. `shi-secret://name` with no slash used to be an
  error and is now a name-only reference. The in-process `ShiSecretResolver` rejects and
  audits a reference with no namespace.
- **SwiftMCP floor `0.5.0` to `0.8.0`, CoreKit floor `0.9.2` to `0.19.0`** (#90).
  SwiftMCP 0.8.0 deleted its own `JSONValue`; `HankoMCPKit` uses CoreKit's.

## 0.12.2 — 2026-12-14

### Fixed

- **The vault is unlocked after a broker restart** (#87). The background auto-unlock
  started before the daemon had started; with no Touch ID wait it finished at once and
  the start reset the vault session, so the log said "unlocked from the Keychain master
  password" while `hanko status` said LOCKED until a manual `hanko unlock`. The unlock
  now starts once the socket is bound and the daemon is up.

## 0.12.1 — 2026-12-14

### Added

- **`[vault] lock_on_screen_lock`** (#85), default `false`. A screen lock or sleep no
  longer drops the vault key, so a locked Mac keeps serving; the key still goes when
  the broker stops (logout, shutdown), since it lives in memory only. The broker logs
  the choice at startup. `true` restores the previous behaviour.
- **`hanko issue github-read --dry-run`** (#85) prints the org, repositories,
  permissions (`contents: read`, `metadata: read`), the 3600 s lifetime and the agent
  scopes the token would need, and mints nothing. The permissions are now one constant
  shared with the issuer.

## 0.12.0 — 2026-12-14

A minor on a `0.` major, so it may break: **the master-password Keychain item changes
class and ACL**, so an item stored by 0.11.x must be stored again (see Changed).
Consumers declaring `from: "0.11.3"` do not pick it up automatically.

### Changed

- **The master password is readable unattended, bound to the signed broker** (#83). It
  is written `AfterFirstUnlockThisDeviceOnly` (it was `WhenUnlocked`, which fails while
  the screen is locked) with an ACL naming the installed broker and `hanko` as trusted
  applications. The broker's auto-unlock and `hanko unlock` no longer ask for Touch ID;
  `SecItemMasterPasswordStore(gate:)` takes an optional gate and a list of trusted
  application paths. An item written by 0.11.x keeps the old class and ACL: run
  `hanko setup master-password --email <email>` once.

## 0.11.3 — 2026-12-14

### Added

- **`hanko unlock`** (#81). The locked-vault errors said `Run: shi secrets unlock`, a
  verb neither the installed `shi` nor `hanko` had. `hanko unlock` unlocks from the
  master password saved in the Keychain; with `--email` it asks for the password with
  no echo, or reads stdin with `--password-stdin`. The error remedies now name
  `hanko unlock`.

### Fixed

- **The broker binds its socket before the Keychain auto-unlock** (#82). The unlock
  waited for Touch ID inline, so a restart left the broker with no socket until a
  finger touched the sensor. It now runs in the background: calls answer "vault
  locked" meanwhile, the log says it is waiting for user presence after 3 s and still
  waiting after 120 s, and a late answer still unlocks.

## 0.11.2 — 2026-12-14

### Changed

- **SwiftMCP floor lowered from `0.7.0` to `0.5.0`** (#79). 0.7.0 pulls NetKit 3.x into
  the graph, which a consumer still on NetKit 2.x cannot resolve; 0.5.0 and 0.6.0 do not
  depend on NetKit. A library declares the lowest version it needs, so the pin is now
  `from: "0.5.0"`. The resolved version in this repo stays 0.7.0.
- **The broker's peer check binds to the caller's team ID, and the broker has a hardened
  release script** (#62, BR-H-04). `BrokerdSettings.requirePeerTeamID` and
  `scripts/release-brokerd.sh` are new.

### Fixed

- **The master-password hint names a command that exists** (#76). The broker log and the
  re-encrypt message pointed at `shi secrets setup master-password`, which the installed
  `shi` does not have; they now say `hanko setup master-password --email <email>`.

## 0.11.1 — 2026-12-14

### Changed

- **SwiftMCP floor raised from `0.4.1` to `0.7.0`** (#77). 0.11.0 pinned
  `.upToNextMinor(from: "0.4.1")`, which is `0.4.1..<0.5.0` and cannot resolve in a
  graph that holds SwiftMCP 0.6 or 0.7, so a consumer on the current SwiftMCP could
  not take 0.11.0. The pin is now `from: "0.7.0"`. `HankoMCPKit` needed no source
  change; NetKit 3.3.0 joins the graph as SwiftMCP's own dependency.

## 0.11.0 — 2026-12-13

A minor on a `0.` major, so it may break: **`BrokerClient` changed shape** (see
Changed). Consumers declaring `from: "0.10.0"` do not pick it up automatically.

### Added

- **The vault locks with the device and opens unattended** (#53, specs 7c2e9a14
  and 02b4fc9d). The broker locks when the screen locks, opens again from the
  login keychain without a prompt, keeps its session alive and names it when it
  is gone (#63), and re-encrypts legacy plaintext items safely
  (`secrets vault-reencrypt`). Agents are scoped by token, and the RBAC mode is
  a setting (`[rbac] mode`, default `owner-ambient`).
- **`secret.rotate` works in the real broker**, with the GitHub, Brevo, OVH and
  Woodpecker drivers, and rotation on a clock.
- **`hanko`, `hankod` and `hanko-mcp`**: one interface behind `shi secrets`, the
  daemon wrapper and the MCP server. `hanko install` puts the binaries where
  `hanko cutover` looks for them.
- **`hanko issue github-read`** mints a read-only GitHub token per CI run from
  the GitHub App.
- **`get --field`** returns one part of an item: `username`, `password`, `totp`,
  `uri`, `notes` or a custom field (#74). **`get --check-exists`** answers by
  exit status alone and reads no value.
- **`set` reads its value whole** with `--stdin` and `--from-file`, and never
  prints it.
- Wire errors for expected vault states: `-32004` not logged in, `-32005`
  locked, `-32006` no such secret, `-32007` the item exists but the asked field
  is absent or empty. Each says which, and carries the remedy command.

### Changed

- **`BrokerClient`**: every method is typed-throws (`BrokerClientError`), and
  `get(name:field:)` is the requirement, with `get(name:)` as an extension.
  Conformers must adopt both. `BrokerClientError` gains `.vaultAuthRequired`.
- **`get` on a login item answers its password**, not an empty value. A login's
  notes are `notes`, no longer `value`; a secure note still answers its text.
- A missing name answers `secretNotFound` instead of a token object the client
  could not decode.
- Dependencies: ShellKit 0.14.0 (#73).
- Fleet lint rules run in the hooks; existing findings are baselined (#64, #65).

## 0.10.0 — 2026-11-15

### Changed

- **`swift-crypto` floor raised from `3.0.0` to `4.5.2`** (#55, merged
  2026-11-07). shi-secrets' own source is unchanged by this, and
  that is measured rather than assumed: #55 touched exactly two files,
  `Package.swift` (one line) and `Package.resolved` (six), and **no source
  file at all**. The `Crypto` surface this package actually uses is
  `Curve25519` (28 references), `SymmetricKey` (12), `SHA256` (7), `HMAC` (5)
  and `HKDF` (4), across 14 files that `import Crypto` — all spelled
  identically in 3.x and 4.x, so no call site had to move.

  **Why it is a release and not a detail.** Every fleet package that links
  `CoreKit` 0.14.0 or newer already requires `swift-crypto` 4.5.2+, and the
  released 0.9.1 pins 3.x. Those two ranges are disjoint, so
  `swift package resolve` *refuses* any graph holding both — there is no
  "newest wins" for version ranges. The fix has sat on `main` since 2026-11-07
  and reached nobody, because SwiftPM resolves tags, not branches. Two
  consumers were blocked on exactly this and said so in their own manifests:
  `ShikkiMCP` left `ProductionBrokerClient` unwired with the reason written
  into `Package.swift`, and the AIKit epic could not be consumed by
  `shikki#1930`.

### Added

- `LICENSE` — the verbatim GNU AGPL-3.0 text (#57). The repository previously
  carried no licence file at all, which means all rights reserved by default:
  a contributor legally could not touch it.
- `NOTICE` — names OBYW.one SASU as the copyright holder and Jeoffrey Thirot
  as the author.

### Why this is a minor, not a patch or a major

The public API of every product — `ShiSecretsKit`, `ShiSecretsDrivers`,
`ShiSecretsClient`, `ShiSecretsCLI`, `ShiSecrets` — is **unchanged**: no type,
member or signature was added, removed or altered.

It is not a **patch**, because a dependency's major range is part of what a
consumer resolves. Raising the floor can make a graph that resolved before
refuse to resolve now, and a change that can break `swift package resolve` is
not a bug fix.

It is not a **major** under this project's own numbering, because the `0.`
major already carries that meaning for SwiftPM: `0.10.0` is as breaking as a
consumer's resolver can treat it, and nothing in the source demands more.

### Consumers float to this release automatically

`from:` in SwiftPM means **up to the next major**, and for a `0.x` version the
next major is `1.0.0` — so a consumer declaring `from: "0.9.1"` *is* in range for
`0.10.0`. Only `.upToNextMinor(from:)` would exclude it.

Measured rather than reasoned: a probe package whose only dependency is
`.package(url: ".../shi-secrets.git", from: "0.9.1")` resolves
**shi-secrets 0.10.0** with `swift-crypto 4.5.2`, exit 0.

So `shikki` (`from: "0.9.1"`) and `shi-env` (`from: "0.1.0"`) pick this up on
their next resolve with no edit, and `swift-crypto` 4.x arrives with it. No
product API changed, so the API surface they see is identical; what reaches them
is the dependency major. `ShikkiMCP` declares no dependency on shi-secrets yet
and still needs its line added.

A probe pairing shi-secrets `0.10.0` with CoreKit `from: "0.17.0"` resolves both,
with `swift-crypto 4.5.2`, exit 0 — which is the conflict this release exists to
remove.
