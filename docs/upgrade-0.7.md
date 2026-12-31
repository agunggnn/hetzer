# Upgrading to 0.7.0

0.7.0 moves the master key out of new workspaces, adds a sandbox engine that needs no container, a command that runs
a whole coding agent in the sandbox, and externally alerting decoys. Existing workspaces keep working without
changes. Background and limits: [agent-sandbox.md](agent-sandbox.md) and
[ADR-0004](adr/0004-container-free-sandbox-and-agent-containment.md).

## What changes for existing workspaces

- **Nothing breaks.** A key already in the workspace `.env` is still read first, and `hetzer init` keeps it.
- **Move the key out of the workspace** when you are ready:
  ```bash
  hetzer creds isolate-key
  ```
  It writes the key to `~/.hetzer/keys/<instance-id>.key` (mode 0600), removes `HETZER_GRIMOIRE_KEY` from `.env`
  and records `HETZER_INSTANCE_ID` there instead. In 0.6 it wrote `~/.hetzer/grimoire.key`, one file shared by every
  workspace; that file is still read for workspaces that use it. `hetzer doctor` warns while the key is in `.env`.
- **Back up `~/.hetzer/keys/`** together with the vault. A vault without its key cannot be decrypted, and the key is
  no longer inside the project folder you may already be backing up.
- **`hetzer init` refuses to replace a missing key** (`ERR_MASTER_KEY_NOT_FOUND`) when `data/hetzer-vault.db` exists
  but no key is found for it. Before 0.7.0 it generated a new key, which left the existing credentials undecryptable.
  Restore the key, or move the vault aside if it holds nothing you need.

## What changes for new workspaces

- `hetzer init` writes the key to `~/.hetzer/keys/<instance-id>.key` and only `HETZER_INSTANCE_ID` to `.env`.
- A new workspace does not adopt an existing `~/.hetzer/grimoire.key`; it gets its own key.
- CI and containers: keep supplying `HETZER_GRIMOIRE_KEY` in the environment; nothing is written to disk then.

## New

| Command or option | Purpose |
|---|---|
| `--sandbox-engine <auto\|docker\|podman\|srt>` | Picks the sandbox engine (`auto`: Docker, then Podman, then srt) |
| `--sandbox-allow-host <host>` | Network allowlist for srt; without it srt allows no network |
| `--sandbox-allow-read <dir>`, `--sandbox-allow-write <dir>` | Re-open a directory for srt (credential stores stay hidden) |
| `hetzer agent [options] -- <agent>` | Runs a whole agent in the sandbox, srt by default, with no credential unless `--allow` names one |
| `hetzer canary plant <file> --var NAME`, `canary list`, `canary remove <id>` | Plants and manages decoys issued by an outside alerting service |

srt is [`@anthropic-ai/sandbox-runtime`](https://github.com/anthropic-experimental/sandbox-runtime), installed
separately (`npm install -g @anthropic-ai/sandbox-runtime@0.0.78`; on macOS also `brew install ripgrep`, on Linux
`bubblewrap socat ripgrep`). `hetzer doctor` reports it and no longer lists a missing Docker as an issue when srt is
installed.

## Behaviour notes

- The srt engine refuses brokered credentials (`ERR_SANDBOX_BROKER_UNSUPPORTED`). Use a container engine for those.
- The allowlist options are refused with a container engine or an image (`ERR_SANDBOX_OPTIONS_CONFLICT`).
- New audit events: `AGENT_EXIT`, `CANARY_PLANTED`, `CANARY_REMOVED`; `SANDBOX_EXEC` gains `engineVersion`,
  `allowHosts` and `agent`. See [audit-event-schema.md](audit-event-schema.md).

## 0.7.1

First-run fixes; no vault or key format change.

- `hetzer init` adds a marked block to `.gitignore` for `.env`, `.env.*` (not `.env.example`), `data/hetzer-vault.db*` and
  `.hetzer/`. Your own lines stay; a block already present is left alone.
- `hetzer protect` writes agent guidance only inside the project. Use `hetzer skill install` to update agent apps
  outside it; that command now writes only for apps whose directory exists, so it no longer creates a Claude Desktop
  config or `~/.hermes` on a machine without them. When `.env` still holds plaintext credentials, `protect` names them
  (never their values) and marks the line `[!]`.
- The generated `.mcp.json` no longer lists the `sample-mod` placeholder (`http://127.0.0.1:8001/mcp`); `init` and
  `mcp configure` remove that exact entry from existing files.
- The Git hook no longer flags `NAME=<hex>` identifiers such as `HETZER_INSTANCE_ID` as high-entropy secrets. A hex
  value under a secret-looking name (`API_KEY`, `*_SECRET`, `*_TOKEN`, ...) is still scored.
- The human guard now recognises Claude Code (`CLAUDECODE`, `CLAUDE_CODE_ENTRYPOINT`). In a VS Code or Cursor terminal,
  `creds set` can add a new credential and `canary plant` can run; replacing a stored credential, `creds reveal`,
  `creds grant`, `creds approve` and `audit rotate --yes` still need a standalone terminal.
- `hetzer doctor` reports a missing Docker socket as "not running" instead of a permission problem, shows one
  "No sandbox engine" issue instead of one per Docker component, and checks Compose only for a project's own Compose file.
- New workspaces' `.env.example` no longer carries an unused `HETZER_VERSION` line.

## 0.7.2

`hetzer doctor` fixes; no vault, key or CLI option change.

- The `Agent Containment` line says "Ephemeral sandbox available" only when a sandbox engine is usable (a running
  Docker or Podman, or srt on macOS and Linux) and names it. With none, it reads "No sandbox engine available" and is
  marked `[WARN]`, matching the single "No sandbox engine" issue. A running Podman now counts as an engine, as it
  already did for `hetzer exec --sandbox`.
- Doctor no longer checks Docker Compose or validates a project's `docker-compose.yml`: Hetzer has not run Compose since
  0.6.0. A leftover Compose file no longer produces a `Docker Compose [FAIL]` line or issue.
- On Windows, a `docker-compose.yml` no longer counts as agent containment. Only `.hetzer/exec-policy.json` clears the
  "Agent Operating Bare-Metal Without Container Sandbox" warning, so a project that relied on a Compose file to silence
  it now sees it.

## 0.7.3

srt on Ubuntu 25.04 and later; no vault, key or CLI option change.

- `hetzer doctor` runs a trivial command through srt instead of trusting `srt --version`. On a host that refuses srt's
  sandbox it shows `Sandbox (srt) : <version>, but it cannot start a sandbox on this host [WARN]`, does not count srt
  as a sandbox engine, and adds an issue with the cause and the fix.
- The cause doctor names most often: Ubuntu 25.04 and later (26.04 LTS included) load the AppArmor profile
  `bwrap-userns-restrict`, which removes capabilities from everything bubblewrap starts, so srt's seccomp helper fails
  with `nested userns is capability-restricted`. Setting `kernel.apparmor_restrict_unprivileged_userns=0` alone does
  not lift it; see [agent-sandbox.md](agent-sandbox.md#install-srt-on-linux) for the fix and what it costs.
- `hetzer exec --sandbox-engine srt` (and `auto` when it falls back to srt) prints that fix after srt's own error.
  `hetzer agent` on Linux runs the same trivial command first and stops with the fix before starting the agent.
- `npm run verify` treats a host that refuses srt like a host without srt (no real-srt enforcement to check) and records
  why. The CI job that installs srt still requires real enforcement.

## 0.7.4

No vault or key format change.

- When the vault file cannot be opened or created, Hetzer now says which file and why it may be refused
  (`ERR_VAULT_OPEN_FAILED`) instead of SQLite's bare "unable to open database file". Run `hetzer doctor` to see which
  workspace a command uses.

## 0.7.5

Maintenance release; no runtime, vault, key or CLI change. Hetzer still ships with no runtime dependencies.

- Development dependencies: ESLint 10.17 and globals 17.15; minimatch 11.0.28 (GHSA-cf2h-pxjq-68xw) and cross-spawn
  7.1.2 (GHSA-w3gc-668g-rf8f, a Windows command injection) through ESLint. Neither ships in the published package.
- CI actions: `actions/setup-node` 7.1.0, `actions/upload-artifact` 7.0.2, `github/codeql-action` 4.39.1, still pinned
  by commit.
- The installers' banner reads "Credential guard for AI agents", and the README and two design docs no longer claim
  "zero plaintext".

## 0.7.6

No vault or key format change. When your account is not allowed to open an existing vault file, Hetzer now says so
(`ERR_VAULT_ACCESS_DENIED`) instead of SQLite's "unable to open database file", and gives the fix. `hetzer doctor`
shows a `Vault File` line and reports the same problem as an issue.

On Windows Hetzer limits the vault file to the account that created it. A vault created under another account or an
earlier Windows installation (for example a data drive kept across a Windows reinstall: same user name, different
account) is refused. In PowerShell opened as Administrator, run `takeown /F <vault file>` and
`icacls <vault file> /reset`, then run Hetzer from a normal PowerShell; it limits the file to your account again when it
opens it.

## 0.7.7

No vault, key or CLI change. The scanner reports fewer false high-entropy candidates. It is used by the Git hooks,
`hetzer sniffer`, `hetzer doctor`, the MCP scan tools and the output redaction of `hetzer exec`:

- `NAME=secretRef:<id>` lines and paths made of readable words, also as `NAME=/absolute/path`, are no longer reported.
- A random value at the end of such a path is still a candidate. The provider token rules and the redaction of vault
  credentials by their exact value are unchanged.
- The high-entropy rule stays a heuristic. Like before, it does not see every random value, in particular ones made of
  letters of one case.
