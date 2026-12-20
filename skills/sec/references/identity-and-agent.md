# Identity and how you were started

## The hook

A `sec hook` refusal ("sec: refused — … would print .env …") is the guard working: don't look for
another way to read the file. Use the command it suggests (`sec env ls`, `sec exec`, `sec run`).
The hook guards reading secret files and writing `.env` / the vault only; what you write into
other files is not scanned — so keep rule 2: references (`{{NAME}}`, `sec:NAME`, `$NAME`), never values.

## Identity

`sec identity` shows where the key lives (never the key). A keyring key is filed under the vault's
public key, so a moved or renamed vault still opens on the same machine (older vaults' path-named
entries still work). "no usable identity" → report the
commands it prints and stop. **Never run `sec init` to fix it** — on a synced vault that orphans
every secret.
