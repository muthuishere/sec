# Export and import (no live connection)

Use these when the other machine cannot be reached over ssh/docker/k8s. If it can, use `sec sync`
([ssh.md](ssh.md)).

## Sealed to one machine (normal case)

```bash
# on the receiving machine
sec id                                                      # prints its age1… key
# owner, on this machine
sec export --only DB_PW,API_KEY --for age1… --out x.sec     # or --for <saved target>
# carry x.sec over; on the receiving machine
sec import x.sec
```

`x.sec` opens only with that machine's key, so it is safe to move over email, a USB stick or chat.
Names go in `--only`, never as positionals.

## Everything, to another person

Leave out `--only` and every secret goes:

```bash
sec target add bob age1…                 # optional: save their key under a name
sec export --for bob --out all.sec       # owner; no --only = every secret
sec import all.sec                       # them
```

They get a **copy**: a value changed later does not follow. Export again, or use the team hub
([moving.md](moving.md)). A Go program does the same with `v.Export(nil, key)` /
`v.Import(bundle)` ([library.md](library.md)); the bundles are interchangeable.

## With a password (no key swap)

When the other side has no sec key yet, or a key swap is too much:

```bash
sec export --password --out all.sec      # owner; types a password twice (or SEC_PASSWORD)
sec export --password --offline --out all.sec   # same, for an import with no internet
sec import all.sec                       # them; asks for the password
```

- A password is **always** required: empty, blank or under 8 characters is refused, and nothing
  is written.
- The file is valid for **15 minutes**, a fixed maximum. After that `sec import` refuses it
  ("expired: export it again") and imports nothing. A password file made by an older sec has no
  expiry and is refused too.
- **Online by default:** export and import both read the time from the internet (an HTTPS `Date`
  header; nothing about the vault is sent), so a clock set back does not extend the 15 minutes.
  With no connection both fail and say so; there is no silent fall back to the local clock.
- **`--offline` (on export only):** the 15 minutes are counted on the two machines' own clocks,
  which must roughly agree. No connection needed on either side. Weaker: a clock set back on the
  importing machine extends it. The importer cannot switch a file to offline.
- The expiry is enforced by sec, not by the cipher: the file is standard age, so another tool
  with the password can still open it. Delete the file after the import, and never reuse the
  password. For a file nobody else can ever open, use `--for`.
- Send the password on a different channel than the file. The file is only as strong as the
  password; a key-sealed export (`--for`) is stronger.
- No terminal (script, agent): the password comes from `SEC_PASSWORD`. Keep it in sec and inject
  it, never type it into a command: `sec run BUNDLE_PW=SEC_PASSWORD -- sec import all.sec`.
- Go: `v.ExportWithPassword(names, pw)` / `v.ImportWithPassword(bundle, pw)`
  ([library.md](library.md)); the files are interchangeable with the CLI's.

## Other tools' formats (in and out)

`--format F` on `sec export` and `sec import` speaks other tools' files.

```bash
sec export --confirm --format k8s --out secret.yaml       # owner; PLAINTEXT — kubectl apply, then delete
sec export --password --format bitwarden --out bw.json    # Bitwarden's own password lock (never empty; does not expire)
sec import bw.json --format bitwarden                     # asks for the password if locked
sec import export.csv --format 1password                  # "Stripe key" → STRIPE_KEY
```

| `--format` | writes | read by | locked form |
|---|---|---|---|
| `env` | `.env` (default) | any dotenv loader; docker compose `env_file` | — |
| `json` | flat `{"NAME":"value"}` | an AWS Secrets Manager secret string, scripts | — |
| `yaml` | flat `NAME: value` | Helm values, scripts | — |
| `docker` | `NAME=value`, literal | `docker run --env-file`; multi-line values refused (compose parses quotes: use `env`) | — |
| `k8s` | `kind: Secret` manifest, base64 | `kubectl apply -f`; also reads `stringData` | — |
| `bitwarden` | Bitwarden `.json` (each secret a Login, in a folder) | Bitwarden import, KeePassXC | `--password`: Bitwarden's own password-protected `.json` |
| `1password` | CSV: Title, Website, Username, Password, Notes | 1Password CSV import; you label the columns in its wizard (this column order is the common one, not an official header) | — |
| `keepassxc` | CSV: Group, Title, Username, Password, URL, Notes | KeePassXC CSV import; map the columns in its preview (header as KeePassXC writes it) | — |

- Every export format is **plaintext** except `--password --format bitwarden`. Plaintext needs
  `--confirm` (owner-only); never suggest it when `sec sync`, `--for` or `--password` would do.
- Import: titles become names, the value is the password field, else a hidden field, else notes.
  A name collision stops the import before anything is stored. Tell the user to delete a
  plaintext source file after the import (sec prints this).
- A JSON or k8s file without `--format` is refused, not read as a `.env`.
- Folder (binary) secrets only fit `k8s`.

## Export to their key, not your vault key

| situation | use |
|---|---|
| teammate, server, CI, a friend | `sec export --for` their key, or `--password` when they have no key yet |
| the owner's own second laptop | `sec identity export`, or `sec export --for` |
| backup | `sec identity export` into a password manager |
| ongoing team sharing | `sec hub` |

`sec identity export` hands over the key that opens everything, including later secrets; taking
it back means a new key and re-encrypting the vault. Never suggest it for another person.

## Plaintext (avoid)

`sec export --only DB_PW --out prod.env --confirm` writes **plaintext**. Use it only when a
non-sec system has to take a `.env`, then delete the file.

## Import from files

```bash
sec import .env                                     # into this repo's project (.sec.toml)
sec import .env.production --project app --env production
sec import production --only DB_PW,API_KEY
sec ls && sec keys .env                             # what came in, what is missing
```

## Who may run what

- `sec export` is owner-only and denied to Claude by the `Bash(sec export:*)` rule. An agent hands
  the owner the exact command.
- `sec import` of a sealed file or a `.env` is open to agents.
- Moving the **identity** (`sec identity export|import`) is a different thing: it is the key that
  opens everything. See [identity-and-agent.md](identity-and-agent.md).
