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
