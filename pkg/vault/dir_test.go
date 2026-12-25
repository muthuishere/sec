package vault

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// dirVault makes a vault in a fresh folder with the key kept in that folder,
// so a test never touches the OS keyring or the user's own vault.
func dirVault(t *testing.T, name string) (*Vault, string) {
	t.Helper()
	t.Setenv("SEC_HOME", t.TempDir()) // the user vault, which must stay untouched
	t.Setenv("SEC_HEADLESS", "1")
	dir := filepath.Join(t.TempDir(), name)
	v, err := Create(dir, WithBackend(File), WithCaller("test"))
	if err != nil {
		t.Fatal(err)
	}
	return v, dir
}

func TestCreateCloseReopen(t *testing.T) {
	v, dir := dirVault(t, "a")
	if !Exists(dir) {
		t.Fatal("Exists is false right after Create")
	}
	if err := v.Set("API_KEY", "fake-value-123"); err != nil {
		t.Fatal(err)
	}
	if err := v.Close(); err != nil {
		t.Fatal(err)
	}
	if err := v.Close(); err != nil {
		t.Fatal("closing twice must be fine:", err)
	}
	if _, err := v.Get("API_KEY"); !errors.Is(err, ErrClosed) {
		t.Fatalf("Get after Close: want ErrClosed, got %v", err)
	}
	if err := v.Set("X", "y"); !errors.Is(err, ErrClosed) {
		t.Fatalf("Set after Close: want ErrClosed, got %v", err)
	}

	r, err := OpenDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	got, err := r.Get("API_KEY")
	if err != nil || got != "fake-value-123" {
		t.Fatalf("reopen: got %q, %v", got, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "identity.txt")); err != nil {
		t.Fatal("file backend must keep the key in the vault folder:", err)
	}
}

func TestCreateRefusesExisting(t *testing.T) {
	_, dir := dirVault(t, "a")
	if _, err := Create(dir, WithBackend(File)); !errors.Is(err, ErrExists) {
		t.Fatalf("want ErrExists, got %v", err)
	}
}

func TestOpenDirMissing(t *testing.T) {
	if _, err := OpenDir(filepath.Join(t.TempDir(), "none")); err == nil {
		t.Fatal("OpenDir on an empty folder must fail")
	}
	if Exists(filepath.Join(t.TempDir(), "none")) {
		t.Fatal("Exists must be false for an empty folder")
	}
}

func TestNotFoundInfoDelete(t *testing.T) {
	v, _ := dirVault(t, "a")
	defer v.Close()
	if _, err := v.Get("MISSING"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
	if v.Has("MISSING") {
		t.Fatal("Has(MISSING) is true")
	}
	v.Set("A", "one")
	v.Set("A", "two")
	e, err := v.Info("A")
	if err != nil {
		t.Fatal(err)
	}
	if e.Name != "A" || e.Version != 2 {
		t.Fatalf("Info: %+v", e)
	}
	if err := v.Delete("A"); err != nil {
		t.Fatal(err)
	}
	if v.Has("A") {
		t.Fatal("A still there after Delete")
	}
}

func TestExportImportBetweenVaults(t *testing.T) {
	a, _ := dirVault(t, "alice")
	defer a.Close()
	b, err := Create(filepath.Join(t.TempDir(), "bob"), WithBackend(File))
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	a.Set("API_KEY", "fake-value-123")
	a.Set("DB_PW", "fake-db-pw")
	a.Set("OTHER", "fake-other")

	// some
	bundle, err := a.Export([]string{"API_KEY"}, b.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	names, err := b.Import(bundle)
	if err != nil || len(names) != 1 || names[0] != "API_KEY" {
		t.Fatalf("import some: %v %v", names, err)
	}
	if b.Has("DB_PW") {
		t.Fatal("a name that was not exported arrived")
	}

	// all
	bundle, err = a.Export(nil, b.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Import(bundle); err != nil {
		t.Fatal(err)
	}
	for n, want := range map[string]string{"API_KEY": "fake-value-123", "DB_PW": "fake-db-pw", "OTHER": "fake-other"} {
		if got, err := b.Get(n); err != nil || got != want {
			t.Fatalf("%s: got %q, %v", n, got, err)
		}
	}

	// sealed to bob: alice cannot open her own export for bob
	if _, err := a.Import(bundle); err == nil {
		t.Fatal("a bundle sealed to bob opened in alice's vault")
	}
	// and a missing name is refused
	if _, err := a.Export([]string{"MISSING"}, b.PublicKey()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("export of a missing name: want ErrNotFound, got %v", err)
	}
}

func TestDirVaultIgnoresUserVault(t *testing.T) {
	v, _ := dirVault(t, "a")
	defer v.Close()
	v.Set("ONLY_HERE", "fake")
	if _, err := os.Stat(filepath.Join(os.Getenv("SEC_HOME"), "vault", "ONLY_HERE.age")); err == nil {
		t.Fatal("a folder vault wrote into the user vault")
	}
}

func TestWithIdentityOpensElsewhere(t *testing.T) {
	v, dir := dirVault(t, "a")
	v.Set("K", "fake")
	key, err := os.ReadFile(filepath.Join(dir, "identity.txt"))
	if err != nil {
		t.Fatal(err)
	}
	v.Close()
	// the key held outside the folder (e.g. a platform secret store): remove it from the folder
	if err := os.Chmod(filepath.Join(dir, "identity.txt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "identity.txt")); err != nil {
		t.Fatal(err)
	}
	r, err := OpenDir(dir, WithIdentity(string(key)))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if got, err := r.Get("K"); err != nil || got != "fake" {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestReadOnlyRefusesDeleteAndImport(t *testing.T) {
	a, _ := dirVault(t, "a")
	defer a.Close()
	b, err := Create(filepath.Join(t.TempDir(), "b"), WithBackend(File))
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	a.Set("K", "fake")
	bundle, err := a.Export(nil, b.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("SEC_READONLY", "1")
	if err := a.Delete("K"); err == nil {
		t.Fatal("Delete must be refused on a read-only vault")
	}
	if _, err := b.Import(bundle); err == nil {
		t.Fatal("Import must be refused on a read-only vault")
	}
	if b.Has("K") {
		t.Fatal("a refused import still wrote")
	}
	if got, err := a.Get("K"); err != nil || got != "fake" {
		t.Fatalf("reads still work: %q, %v", got, err)
	}
}

func TestNotFoundOnUserVault(t *testing.T) {
	v := newVault(t)
	if _, err := v.Get("MISSING"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("user vault: want ErrNotFound, got %v", err)
	}
}

// A vault made by the library opens as the CLI's vault (SEC_HOME), and the other way round.
func TestFolderAndUserVaultAreTheSameFormat(t *testing.T) {
	v, dir := dirVault(t, "a")
	v.Set("FROM_LIB", "fake-lib")
	v.Close()
	t.Setenv("SEC_HOME", dir)
	u, err := Open()
	if err != nil {
		t.Fatal(err)
	}
	if got, err := u.Get("FROM_LIB"); err != nil || got != "fake-lib" {
		t.Fatalf("folder vault as user vault: %q, %v", got, err)
	}
	u.Close()

	w := newVault(t) // a user vault, as `sec init --backend file` makes it
	w.Set("FROM_CLI", "fake-cli")
	home := w.Home()
	w.Close()
	r, err := OpenDir(home)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if got, err := r.Get("FROM_CLI"); err != nil || got != "fake-cli" {
		t.Fatalf("user vault as folder vault: %q, %v", got, err)
	}
}

func TestExportImportWithPassword(t *testing.T) {
	a, _ := dirVault(t, "alice")
	defer a.Close()
	b, err := Create(filepath.Join(t.TempDir(), "bob"), WithBackend(File))
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	a.Set("API_KEY", "fake-value-123")
	a.Set("DB_PW", "fake-db-pw")

	bundle, err := a.ExportWithPasswordOffline(nil, "correct horse") // no network in tests
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Import(bundle); !errors.Is(err, ErrNeedsPassword) {
		t.Fatalf("Import of a password bundle: want ErrNeedsPassword, got %v", err)
	}
	if _, err := b.ImportWithPassword(bundle, "wrong horse!"); !errors.Is(err, ErrWrongPassword) {
		t.Fatalf("want ErrWrongPassword, got %v", err)
	}
	if b.Has("API_KEY") {
		t.Fatal("a wrong password still imported")
	}
	names, err := b.ImportWithPassword(bundle, "correct horse")
	if err != nil || len(names) != 2 {
		t.Fatalf("import: %v %v", names, err)
	}
	if got, _ := b.Get("DB_PW"); got != "fake-db-pw" {
		t.Fatalf("DB_PW: %q", got)
	}
	// any vault with the password opens it, including the sender's own
	if _, err := a.ImportWithPassword(bundle, "correct horse"); err != nil {
		t.Fatal(err)
	}
}

func TestPasswordExportNeverWithoutPassword(t *testing.T) {
	v, _ := dirVault(t, "a")
	defer v.Close()
	v.Set("K", "fake")
	for _, pw := range []string{"", "   ", "short"} {
		if _, err := v.ExportWithPassword(nil, pw); err == nil {
			t.Fatalf("ExportWithPassword(%q) must be refused", pw)
		}
		if _, err := v.ExportWithPasswordOffline(nil, pw); err == nil {
			t.Fatalf("ExportWithPasswordOffline(%q) must be refused", pw)
		}
	}
	key, _ := v.Export(nil, v.PublicKey())
	if _, err := v.ImportWithPassword(key, "correct horse"); err == nil {
		t.Fatal("ImportWithPassword must refuse a key-sealed bundle")
	}
}
