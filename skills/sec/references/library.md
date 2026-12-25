# The Go library: pkg/vault

Use this when you are **writing Go code** that needs secrets, or needs its own encrypted store.
For running a command with secrets, use the CLI (`sec run` / `sec exec`) instead: the library
gives the calling program the value, and the CLI keeps it from you.

```bash
go get github.com/muthuishere/sec/pkg/vault
```

## Use a vault

```go
import "github.com/muthuishere/sec/pkg/vault"

v, err := vault.Create("./myvault")   // first time: new vault, new key (vault.ErrExists if one is there)
v, err := vault.OpenDir("./myvault")  // every time after
v, err := vault.Open()                // or the user's own sec vault, the one the CLI uses
defer v.Close()                       // later calls return vault.ErrClosed

v.Set("API_KEY", value)               // value comes from the program, never a literal in code
key, err := v.Get("API_KEY")          // vault.ErrNotFound if missing; hand it to a client, never log it
names, _ := v.List()
ok := v.Has("API_KEY")
e, _ := v.Info("API_KEY")             // version, kind, created, updated, retired versions
v.Delete("API_KEY")
```

Options for `Create` / `OpenDir`:

| option | effect |
|---|---|
| `vault.WithBackend(vault.File)` | key kept in the vault folder (`identity.txt`, 0400): copy the folder and the vault moves; works on servers and CI |
| `vault.WithBackend(vault.Keyring)` | key in the OS keyring (macOS/Windows default), filed under the vault's public key: still opens after a move or rename on the same machine |
| `vault.WithIdentity(key)` | open with a key the program holds (e.g. from the platform's secret store) |
| `vault.WithCaller("myapp")` | name recorded in the audit log (`vault.OpenAs("myapp")` for the user vault) |

## Export and import between vaults

```go
pub := bob.PublicKey()                 // age1…, safe to share
bundle, _ := alice.Export(nil, pub)    // nil = every entry, or []string{"API_KEY"}
names, _ := bob.Import(bundle)         // only bob's vault can open the bundle
```

With a password instead of a key swap (a password is always required: empty or under 8
characters is refused):

```go
bundle, _ := alice.ExportWithPassword(nil, pw)   // pw from the program, never a literal
names, _ := bob.ImportWithPassword(bundle, pw)   // vault.ErrWrongPassword on a wrong one
```

`Import` of a password bundle returns `vault.ErrNeedsPassword`. A password bundle can be imported
for `vault.PasswordBundleTTL` (15 minutes) by the internet's time (`vault.ErrNoNetTime` with no
connection; `ExportWithPasswordOffline` uses the machines' own clocks instead); after that `ImportWithPassword` returns
`vault.ErrExpired`, and `vault.ErrNoExpiry` for one written by an older sec.

Same formats as `sec export --for` / `--password` and `sec import`, so the CLI and the library
read each other's bundles. Library `Export` is **not** owner-gated like `sec export`: the program already holds the
vault. Every get, set, delete, export and import is audited (`lib.*` in `sec logs`).

## Keep values out of output

```go
clean := vault.Redact(out, map[string]string{"API_KEY": key})  // also base64, hex, url forms
w := vault.NewRedactor(os.Stdout, secrets)                      // a scrubbing writer
```

## Tests

Use a temp dir and the file backend so a test never touches the OS keyring:

```go
v, err := vault.Create(t.TempDir(), vault.WithBackend(vault.File))
```

Use an obvious fake value (`"fake-value-123"`), never a real secret.

## Library or CLI?

| you are | use |
|---|---|
| running a command, script, deploy | CLI: `sec run NAME -- cmd`, `sec exec -- cmd {{NAME}}` |
| writing a Go service that reads a secret at start | library: `vault.Open()` / `OpenDir` + `Get` |
| building an app with its own encrypted store | library: `vault.Create(dir)` |
| moving secrets to a server, pod, GitHub | CLI: `sec sync` / `sec push` ([moving.md](moving.md)) |
