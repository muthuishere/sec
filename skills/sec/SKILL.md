---
name: sec
description: >
  Use, create, place, move or rotate ANY credential — API key, token, password, .env value,
  service-account JSON, TLS cert — through the `sec` CLI, never by hand. You write {{NAME}}
  placeholders; sec fills them, runs the work, and scrubs the values out of the output.
  Trigger on: needs a key / token / secret / credential / password, run this with credentials,
  set up the .env, generate a password, create a certificate, copy / send / sync secrets to a
  server / container / pod / another machine (→ sec sync), put certs / a key folder / a .env on
  a server or in a container or volume (→ sec push), which places use this key, a key leaked /
  rotate it, import the .env into the vault, GitHub Actions secrets, kamal deploy, which keys are missing, is everything in sync,
  what happened to this secret, writing Go code that reads secrets (pkg/vault library),
  start / run / test the app with its secrets (→ sec run -- CMD), an app that reads certs or a
  service-account JSON from files at runtime (→ sec run --files), move secrets in from or out to
  Bitwarden, 1Password, KeePassXC, a Kubernetes Secret, a docker env-file, JSON or YAML (→ --format).
---

# sec — the one vault

Every secret — value, `.env`, file, folder — lives in **one vault**; the team hub, `.env` files and
placed copies are all copies of it. You never hold a secret value. You hold **names**; the vault
holds the values (age-encrypted, `~/.config/sec/`, `SEC_HOME` overrides). Exact syntax for any command: `sec help <cmd>`.

## The one rule

Anything that needs a credential is written with `{{NAME}}` and handed to `sec`. Output comes
back with every value (and its base64/hex/url forms) replaced by `[REDACTED:NAME]` — by design.

```bash
sec ls --json                                                    # names, never values
sec exec -- curl -sS https://api.x.com -H "Authorization: Bearer {{STRIPE_KEY}}"
sec run STRIPE_KEY,DB_URL=DATABASE_URL -- go test ./...          # as env vars
sec run -- npm test                                              # in a repo: the whole project@env
sec run --files -- ./server                                      # also $SEC_FILES/NAME files, removed on exit
```

## Hard rules

1. **Never read** `.env*`, `~/.config/sec/**`, or a file `sec render` wrote. Key names: `sec env ls`.
2. **Never write** a literal password/token/`export X=value` into a file, guide, commit or message.
3. **Never generate** a password yourself — `sec gen`.
4. A placeholder in `echo`/`cat`/`env`/`printf`/`base64` is refused — that is exfiltration. So is any
   `sec run`/`sec exec` that pipes into `pbcopy`/`xclip`/`wl-copy`/`clip`. "Copy the key for me" →
   give the owner `sec get NAME --print`; never put a value on the clipboard.
5. **Missing a value?** Don't fetch it (no browser, clipboard, dashboard). Tell the owner:
   `sec set NAME --source <url> --place`.
6. Never `scp` / `docker cp` / `kubectl cp` / `gh secret set` / `gcloud secrets` a secret by hand —
   `sec sync` and `sec push` (incl. `gh://owner/repo[:env]`, `gcp://project`) keep the vault authoritative and rotation reaching the copy.
7. A value transited chat → say so and recommend `sec rotate NAME`.
8. Report names, never values — not even a fragment.
9. Owner-only commands (`get --print`, `export`, first contact, `remote install`, `identity …`):
   stop and give the owner the exact command. Never set `SEC_OWNER` yourself.

## Where to look — read the file when the situation matches

| when | read |
|---|---|
| you need the command for a task (run, env vars, render, seal, gen, files, import, logs, rotate, TLS) | [references/commands.md](references/commands.md) |
| run / start / test the app with its secrets: `sec run -- CMD` (whole project@env), `--files` for apps that read files | [references/commands.md](references/commands.md) · [references/scenarios.md](references/scenarios.md) §2 |
| secrets must reach a server, container, pod, CI, or a machine with no connection | [references/moving.md](references/moving.md) |
| GitHub Actions: push secrets with `gh://`, or pull from the hub with `SEC_HUB_KEY` in a workflow | [references/github.md](references/github.md) |
| `kamal deploy`, `.kamal/secrets` | [references/kamal.md](references/kamal.md) |
| an ssh server, or a container / pod behind one: sync, push files, install sec there | [references/ssh.md](references/ssh.md) |
| no connection: `sec export --for` / `sec import` (some or all secrets), importing a `.env`, other tools' formats (`--format` json, yaml, docker, k8s, bitwarden, 1password, keepassxc) in or out | [references/export-import.md](references/export-import.md) |
| writing Go code that needs secrets or its own encrypted store: `pkg/vault` | [references/library.md](references/library.md) |
| the team's shared secrets: `sec hub` pull/push, hub users, `SEC_HUB_KEY` in CI | [references/moving.md](references/moving.md) |
| unsure whether you may run something, a sync warning appears, vault is read-only, deny rules | [references/permissions.md](references/permissions.md) |
| `project@env:NAME`, `sec use`, several `.env` files, which environment | [references/projects-and-envs.md](references/projects-and-envs.md) |
| a `sec hook` refusal, "no usable identity" | [references/identity-and-agent.md](references/identity-and-agent.md) |
| you want a worked flow end to end (call an API, set up a `.env`, deploy certs, sync to a pod, respond to a leak, CI) | [references/scenarios.md](references/scenarios.md) |
