// Package vault is sec as a Go library: create, open and close encrypted
// vaults, keep entries in them, and move entries between vaults.
//
//	v, err := vault.Create("/srv/app/vault")   // new vault, new key
//	v, err := vault.OpenDir("/srv/app/vault")  // an existing one
//	v, err := vault.Open()                     // the user's own sec vault (same as the CLI)
//	defer v.Close()
//
//	v.Set("DB_PASSWORD", pw)
//	pw, err := v.Get("DB_PASSWORD")
//	names, err := v.List()
//
//	bundle, err := v.Export([]string{"DB_PASSWORD"}, otherVault.PublicKey())
//	imported, err := otherVault.Import(bundle)
//
//	bundle, err := v.ExportWithPassword(nil, password)  // nil = every entry
//	imported, err := anyVault.ImportWithPassword(bundle, password)  // within 15 minutes, by the internet's time
//	bundle, err := v.ExportWithPasswordOffline(nil, password)       // no connection: the machines' own clocks
//
// Every value is age-encrypted on disk, one file per entry, and old versions
// are kept until purged. Export is always sealed, to a recipient's public key
// or to a password that is never empty: there is no plaintext dump. Every
// read and write goes to the vault's audit log under the caller's label
// (WithCaller / OpenAs).
//
// A vault opened by path (Create, OpenDir) is self-contained: names mean
// exactly what you pass, and the CLI owner's environment (SEC_IDENTITY,
// SEC_HOME, project context, hub) is not consulted. Open() is the opposite:
// it is the user's own sec vault, resolved exactly as the sec CLI does.
//
// The on-disk format and the export bundles are the CLI's own, so
// `sec import` reads a bundle from Export or ExportWithPassword, and Import /
// ImportWithPassword read `sec export --for` / `sec export --password`.
package vault

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/muthuishere/sec/internal/redact"
	"github.com/muthuishere/sec/internal/store"
)

// ErrClosed is returned by every call on a vault after Close.
var ErrClosed = errors.New("vault is closed")

// ErrNotFound is returned when an entry does not exist.
var ErrNotFound = errors.New("no such entry")

// ErrNeedsPassword is returned by Import for a password-locked bundle.
var ErrNeedsPassword = store.ErrNeedsPassword

// ErrWrongPassword is returned by ImportWithPassword when the password does
// not open the bundle.
var ErrWrongPassword = store.ErrWrongPassword

// ErrExpired is returned by ImportWithPassword for a bundle older than
// PasswordBundleTTL.
var ErrExpired = store.ErrExpired

// ErrNoNetTime is returned by ExportWithPassword and ImportWithPassword when
// the time cannot be read from the internet.
var ErrNoNetTime = store.ErrNoNetTime

// ErrNoExpiry is returned by ImportWithPassword for a bundle that carries no
// expiry (written by an older sec). Export it again.
var ErrNoExpiry = store.ErrNoExpiry

// PasswordBundleTTL is how long a password bundle can be imported after
// ExportWithPassword made it: 15 minutes, a fixed maximum.
const PasswordBundleTTL = store.PasswordBundleTTL

// ErrExists is returned by Create when dir already holds a vault.
var ErrExists = errors.New("already exists")

// Backend is where a vault's private key is kept.
type Backend string

const (
	// Auto: the OS credential store on a macOS/Windows desktop, otherwise a
	// file. The default.
	Auto Backend = ""
	// File: identity.txt (0400) inside the vault directory. Works everywhere,
	// never prompts; whoever can read the directory can open the vault.
	File Backend = Backend(store.BackendFile)
	// Keyring: the OS credential store (macOS Keychain, Windows Credential
	// Manager, Secret Service). Fails where there is no desktop session.
	Keyring Backend = Backend(store.BackendKeyring)
)

// Option configures Create and OpenDir.
type Option func(*options)

type options struct {
	backend  Backend
	identity string
	caller   string
}

// WithBackend picks where Create keeps the new key. Ignored by OpenDir.
func WithBackend(b Backend) Option { return func(o *options) { o.backend = b } }

// WithIdentity supplies the vault's age private key (AGE-SECRET-KEY-1…).
// With Create, the vault uses this key instead of generating one; with
// OpenDir, it is tried before the key stored with the vault — the way to open
// a vault on a server that holds only the key, e.g. from an env var.
func WithIdentity(key string) Option { return func(o *options) { o.identity = key } }

// WithCaller labels this program in the vault's audit log, e.g. "billing-api".
func WithCaller(name string) Option { return func(o *options) { o.caller = name } }

// Vault is safe for concurrent use. Each call reads from disk, so a change
// made by another process (or the sec CLI) is seen on the next call.
type Vault struct {
	mu     sync.Mutex
	s      *store.Store
	caller string
	home   string
}

// Entry describes one secret — never its value.
type Entry struct {
	Name    string    `json:"name"`
	Version int       `json:"version"`        // current version, from 1
	Kind    string    `json:"kind,omitempty"` // "" value · "file" · "dir"
	Created time.Time `json:"created"`
	Updated time.Time `json:"updated"`
	Retired []int     `json:"retired,omitempty"` // older versions kept on disk
}

func build(o []Option) options {
	var opts options
	for _, f := range o {
		f(&opts)
	}
	if opts.caller == "" {
		opts.caller = "lib"
	}
	return opts
}

// Create makes a new vault in dir (created if missing) with a fresh key, or
// with WithIdentity's key. It fails with ErrExists if dir already holds one.
func Create(dir string, o ...Option) (*Vault, error) {
	opts := build(o)
	if _, err := os.Stat(filepath.Join(dir, "recipients.txt")); err == nil {
		return nil, fmt.Errorf("%s: %w", dir, ErrExists)
	}
	s, err := store.InitAt(dir, store.Backend(opts.backend), opts.identity)
	if err != nil {
		return nil, err
	}
	return &Vault{s: s, caller: opts.caller, home: s.Home}, nil
}

// OpenDir opens the existing vault in dir.
func OpenDir(dir string, o ...Option) (*Vault, error) {
	opts := build(o)
	s, err := store.OpenAt(dir, opts.identity)
	if err != nil {
		return nil, err
	}
	return &Vault{s: s, caller: opts.caller, home: s.Home}, nil
}

// Exists reports whether dir holds a vault.
func Exists(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, "recipients.txt"))
	return err == nil
}

// Open opens the user's own sec vault exactly as the sec CLI does (SEC_HOME,
// keyring or file identity, project context). It fails if `sec init` has not
// been run.
func Open() (*Vault, error) { return OpenAs("lib") }

// OpenAs is Open with a caller label recorded in the audit log, e.g. "karya".
func OpenAs(caller string) (*Vault, error) {
	if _, err := os.Stat(store.Home()); err != nil {
		return nil, errors.New("no sec vault at " + store.Home() + " — run `sec init`")
	}
	s, err := store.Open()
	if err != nil {
		return nil, err
	}
	if caller == "" {
		caller = "lib"
	}
	return &Vault{s: s, caller: caller, home: s.Home}, nil
}

// Close drops the vault's key from this handle; every later call returns
// ErrClosed. Closing twice is fine. (Go cannot promise the key bytes are
// wiped from memory, only that this handle no longer reaches them.)
func (v *Vault) Close() error {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.s = nil
	return nil
}

// lock takes the mutex and returns the store, or ErrClosed. Callers must
// defer v.mu.Unlock() when err is nil.
func (v *Vault) lock() (*store.Store, error) {
	v.mu.Lock()
	if v.s == nil {
		v.mu.Unlock()
		return nil, ErrClosed
	}
	return v.s, nil
}

// Home is the vault directory.
func (v *Vault) Home() string { return v.home }

// PublicKey is this vault's age public key (age1…): give it to whoever
// should Export entries to this vault.
func (v *Vault) PublicKey() string {
	s, err := v.lock()
	if err != nil {
		return ""
	}
	defer v.mu.Unlock()
	return s.PublicKey()
}

// Get returns the current value of name. Never print or log it; pass it
// straight to whatever consumes it.
func (v *Vault) Get(name string) (string, error) { return v.GetFor(name, v.caller) }

// GetFor is Get with a per-call caller label for the audit log.
func (v *Vault) GetFor(name, caller string) (string, error) {
	s, err := v.lock()
	if err != nil {
		return "", err
	}
	defer v.mu.Unlock()
	b, err := v.get(s, name, 0, caller)
	return string(b), err
}

func (v *Vault) get(s *store.Store, name string, version int, caller string) ([]byte, error) {
	if !s.Exists(name) && s.Exact() {
		return nil, fmt.Errorf("%s: %w", name, ErrNotFound)
	}
	b, err := s.GetVersion(name, version)
	if err != nil {
		if !s.Exists(name) { // the user vault: checked after, since a hub copy may hold it
			return nil, fmt.Errorf("%s: %w", name, ErrNotFound)
		}
		return nil, err
	}
	s.Audit("lib.get", caller, []string{name}, nil)
	return b, nil
}

// Set stores value as the current version of name; a previous value is
// retired, not lost (Info lists the retired versions).
func (v *Vault) Set(name, value string) error {
	s, err := v.lock()
	if err != nil {
		return err
	}
	defer v.mu.Unlock()
	if _, err := s.Set(name, []byte(value), "set by "+v.caller); err != nil {
		return err
	}
	s.Audit("lib.set", v.caller, []string{name}, nil)
	return nil
}

// Delete removes name and all its versions.
func (v *Vault) Delete(name string) error {
	s, err := v.lock()
	if err != nil {
		return err
	}
	defer v.mu.Unlock()
	if !s.Exists(name) {
		return fmt.Errorf("%s: %w", name, ErrNotFound)
	}
	if err := s.Delete(name); err != nil {
		return err
	}
	s.Audit("lib.delete", v.caller, []string{name}, nil)
	return nil
}

// List returns the entry names, sorted. Never values.
func (v *Vault) List() ([]string, error) {
	s, err := v.lock()
	if err != nil {
		return nil, err
	}
	defer v.mu.Unlock()
	names, err := s.List()
	sort.Strings(names)
	return names, err
}

// Has reports whether name exists.
func (v *Vault) Has(name string) bool {
	s, err := v.lock()
	if err != nil {
		return false
	}
	defer v.mu.Unlock()
	_, err = s.Meta(name)
	return err == nil
}

// Info describes name: version, kind, dates, retired versions. Never the value.
func (v *Vault) Info(name string) (Entry, error) {
	s, err := v.lock()
	if err != nil {
		return Entry{}, err
	}
	defer v.mu.Unlock()
	m, err := s.Meta(name)
	if err != nil {
		return Entry{}, fmt.Errorf("%s: %w", name, ErrNotFound)
	}
	e := Entry{Name: m.Name, Version: m.Version, Kind: m.Kind, Created: m.Created, Updated: m.Updated}
	for _, r := range m.Retired {
		e.Retired = append(e.Retired, r.Version)
	}
	return e, nil
}

// Export seals the current values of names to recipient, another vault's
// PublicKey (age1…). Only that vault can open the result, so it is safe to
// send over any channel. No names means every entry.
func (v *Vault) Export(names []string, recipient string) ([]byte, error) {
	return v.export(names, "to", recipient, func(items []store.SharedItem) ([]byte, error) {
		return store.Seal(recipient, items)
	})
}

// ExportWithPassword locks the current values of names with a password, so
// anyone given the password can import them, with no key exchange. A password
// is always required: an empty, blank or short one (under
// store.MinPasswordLen characters) is refused. No names means every entry.
// The bundle can be imported for PasswordBundleTTL (15 minutes); after that
// ImportWithPassword returns ErrExpired. The time is read from the internet
// here and on import (ErrNoNetTime with no connection), so a clock set back
// does not extend it; ExportWithPasswordOffline uses the machines' clocks.
func (v *Vault) ExportWithPassword(names []string, password string) ([]byte, error) {
	if err := store.CheckPassword(password); err != nil {
		return nil, err
	}
	return v.export(names, "with", "password", func(items []store.SharedItem) ([]byte, error) {
		return store.SealPassword(password, items)
	})
}

// ExportWithPasswordOffline is ExportWithPassword for machines with no
// connection: the 15 minutes are counted on this machine's clock and checked
// against the importing machine's. Weaker: a clock set back there extends it.
func (v *Vault) ExportWithPasswordOffline(names []string, password string) ([]byte, error) {
	if err := store.CheckPassword(password); err != nil {
		return nil, err
	}
	return v.export(names, "with", "password (offline)", func(items []store.SharedItem) ([]byte, error) {
		return store.SealPasswordOffline(password, items)
	})
}

func (v *Vault) export(names []string, auditKey, auditVal string, seal func([]store.SharedItem) ([]byte, error)) ([]byte, error) {
	s, err := v.lock()
	if err != nil {
		return nil, err
	}
	defer v.mu.Unlock()
	if len(names) == 0 {
		if names, err = s.List(); err != nil {
			return nil, err
		}
	}
	items := make([]store.SharedItem, 0, len(names))
	for _, n := range names {
		m, err := s.Meta(n)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", n, ErrNotFound)
		}
		val, err := s.Get(n)
		if err != nil {
			return nil, err
		}
		items = append(items, store.SharedItem{Name: m.Name, Kind: m.Kind, Value: val})
	}
	out, err := seal(items)
	if err != nil {
		return nil, err
	}
	s.Audit("lib.export", v.caller, names, map[string]string{auditKey: auditVal})
	return out, nil
}

// Import opens a bundle sealed to this vault (by Export, or `sec export
// --for`) and stores each entry as its new current version. It returns the
// names stored. A password-locked bundle returns ErrNeedsPassword: use
// ImportWithPassword.
func (v *Vault) Import(bundle []byte) ([]string, error) {
	return v.importItems("key", func(s *store.Store) ([]store.SharedItem, error) { return s.Open(bundle) })
}

// ImportWithPassword opens a password-locked bundle (from ExportWithPassword
// or `sec export --password`) and stores each entry. A wrong password returns
// ErrWrongPassword, a bundle older than PasswordBundleTTL ErrExpired.
func (v *Vault) ImportWithPassword(bundle []byte, password string) ([]string, error) {
	return v.importItems("password", func(*store.Store) ([]store.SharedItem, error) {
		return store.OpenPassword(bundle, password)
	})
}

func (v *Vault) importItems(how string, open func(*store.Store) ([]store.SharedItem, error)) ([]string, error) {
	s, err := v.lock()
	if err != nil {
		return nil, err
	}
	defer v.mu.Unlock()
	items, err := open(s)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, it := range items {
		if err := store.ValidName(it.Name); err != nil {
			return names, err
		}
		m, err := s.Set(it.Name, it.Value, "import by "+v.caller)
		if err != nil {
			return names, err
		}
		if it.Kind != "" && m.Kind != it.Kind {
			m.Kind = it.Kind
			if err := s.SaveMeta(m); err != nil {
				return names, err
			}
		}
		names = append(names, m.Name)
	}
	s.Audit("lib.import", v.caller, names, map[string]string{"with": how})
	return names, nil
}

// ValidName reports whether name is an acceptable entry name.
func ValidName(name string) error { return store.ValidName(name) }

// Redactor scrubs secret values (and their base64, hex and url forms) from a
// stream, replacing each with [REDACTED:NAME]. Call Flush when done.
type Redactor = redact.Redactor

// NewRedactor wraps w. secrets maps NAME to value.
func NewRedactor(w io.Writer, secrets map[string]string) *Redactor {
	return redact.New(w, secrets)
}

// Redact returns b with every known value replaced by [REDACTED:NAME].
func Redact(b []byte, secrets map[string]string) []byte {
	var out bytes.Buffer
	r := redact.New(&out, secrets)
	r.Write(b)
	r.Flush()
	return out.Bytes()
}
