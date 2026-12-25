# Changelog

Releases before 0.11.0 are described on the
[GitHub releases page](https://github.com/muthuishere/sec/releases).

## 0.11.0 (2026-12-25)

### Password exports expire after 15 minutes

`sec export --password` now makes a file that `sec import` accepts for 15 minutes only. After
that it is refused and nothing is imported; export it again. The limit is fixed: there is no
flag to make it longer, and a file claiming more is refused.

- **Online by default.** Export and import both read the time from the internet (the `Date` of
  an HTTPS response; nothing about the vault is sent), so setting a clock back does not extend
  the 15 minutes. With no connection both stop and say so; there is no silent fall back.
- **`sec export --password --offline`** counts the 15 minutes on the two machines' own clocks,
  for an import with no internet. Only the exporter can choose it. It is weaker: whoever has the
  file and the password can set their clock back and import it later. sec prints this when you
  use it.
- **Go library:** `ExportWithPassword` / `ImportWithPassword` follow the same rule and return
  `vault.ErrExpired` or `vault.ErrNoNetTime`. New: `ExportWithPasswordOffline`,
  `vault.PasswordBundleTTL`, `vault.ErrNoExpiry`.

What the limit is not: sec enforces it, not the encryption. The file is standard age, so
another tool with the password can still open it. Delete the file after the import and do not
reuse the password. For a file only one vault can ever open, use `sec export --for KEY`.

### Breaking

- A password export made by 0.10.0 or earlier has no expiry and is refused. Import it with the
  old version, or export it again.
- Both sides need 0.11.0. An older sec fails on a new password export with "not a sec share".
- Go programs: `ExportWithPassword` and `ImportWithPassword` now need a connection; use
  `ExportWithPasswordOffline` where there is none.

### Unchanged

`sec export --for`, `sec sync`, plaintext `--confirm` exports and
`--password --format bitwarden` (Bitwarden opens that file, so it cannot expire).
