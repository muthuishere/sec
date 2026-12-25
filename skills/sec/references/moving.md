# Moving secrets between machines, containers, pods, CI

Trust and who-may-run-what: [permissions.md](permissions.md). Walkthroughs: [scenarios.md](scenarios.md). Per target: [github.md](github.md) · [kamal.md](kamal.md) · [ssh.md](ssh.md) · [export-import.md](export-import.md).

| task | command |
|---|---|
| **copy secrets to a server / container / pod running sec** | `sec sync A,B ssh://host` · `docker://ctr` · `podman://ctr` · `k8s://[ctx/]ns/pod[/ctr]` |
| …a container / pod on a server | chain hops with `+`: `ssh://web+docker://api` · `ssh://web+k8s://ns/pod` · `ssh://bastion+ssh://db` |
| pull secrets back from one | `sec sync A,B --from ssh://host` |
| what sec is on a machine / is it current | `sec remote status WHERE` (any sync route) |
| install / upgrade / remove sec there (owner) | `sec remote install\|upgrade\|uninstall WHERE` — `--dry` first; you hand the owner the command |
| check before sending | `sec sync A,B WHERE --dry` (names + remote key fingerprint, sends nothing) |
| another tool's file (Bitwarden, 1Password, KeePassXC, k8s Secret, docker env-file, JSON, YAML) | `sec export --confirm --format F --out FILE` (owner; plaintext) · Bitwarden locked: `--password --format bitwarden` · in: `sec import FILE --format F` — [export-import.md](export-import.md) |
| a program there reads a file / .env / folder | `sec push NAME WHERE` (`./app/.env`, `ssh://h/etc/app/certs`, `docker://c/run/secrets`) |
| no connection at all | owner: `sec export --only A,B --for <their sec id> --out x.sec` (or `--password` instead of `--for`: no key swap, importable for 15 minutes; add `--offline` when the other side has no internet); there: `sec import x.sec` |
| GitHub / GCP secret | `sec push NAME gh://owner/repo[:env]` · `sec push NAME gcp://project` |
| **team hub** (one ssh server, roles per project/env) | owner: `sec login ssh://hub` or `https://hub` once per machine (kept in the sec home, never in the repo) · `sec load` (team copy → .env, and every file/folder in `.sec.toml` files put back) · `sec add PATH…` keeps a repo file or folder (service-account JSON, certs/) in sec + hub, git-ignored · owner edits .env then `sec save` (merged into the hub) · `sec hub pull [ENV]` · owner: `sec hub push [ENV]`, `sec hub user add NAME KEY.pub --role read --project P [--env E]` · `sec logs --hub` |
| CI pulling from the hub | `SEC_HUB_KEY` = a read user's private key, `SEC_ENV=E`: `sec run` / `sec exec` pull in memory (no `sec init`) |
