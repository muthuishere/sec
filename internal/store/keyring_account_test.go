package store

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/zalando/go-keyring"
)

// A keyring vault must still open after its folder is moved or renamed: the
// entry is named after the public key, not the path.
func TestKeyringVaultSurvivesMove(t *testing.T) {
	if !KeyringAvailable() {
		t.Skip("no OS credential store here")
	}
	parent := t.TempDir()
	home := filepath.Join(parent, "before")
	t.Setenv("SEC_HOME", home)
	t.Setenv("SEC_OWNER", "1")
	s, err := Init("", BackendKeyring)
	if err != nil {
		t.Fatal(err)
	}
	pub := s.PublicKey()
	t.Cleanup(func() { keyringDeleteForTest(keyringAccountFor(pub)) })
	if _, err := s.Set("K", []byte("v1"), "set"); err != nil {
		t.Fatal(err)
	}
	moved := filepath.Join(parent, "after")
	if err := os.Rename(home, moved); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SEC_HOME", moved)
	s2, err := Open()
	if err != nil {
		t.Fatalf("moved vault must open: %v", err)
	}
	if v, _ := s2.Get("K"); string(v) != "v1" {
		t.Fatalf("got %q", v)
	}
	if s2.BackendName() != BackendKeyring {
		t.Fatalf("backend %s", s2.BackendName())
	}
}

// A vault from before v0.10 (key under the folder path) must keep opening,
// gain the new entry, and keep the old one.
func TestKeyringLegacyEntryMigrates(t *testing.T) {
	if !KeyringAvailable() {
		t.Skip("no OS credential store here")
	}
	home := t.TempDir()
	t.Setenv("SEC_HOME", home)
	t.Setenv("SEC_OWNER", "1")
	s, err := Init("", BackendKeyring)
	if err != nil {
		t.Fatal(err)
	}
	pub := s.PublicKey()
	key := s.identity.String()
	t.Cleanup(func() {
		keyringDeleteForTest(keyringAccountFor(pub))
		keyringDeleteForTest(s.legacyKeyringAccount())
	})
	if _, err := s.Set("K", []byte("v1"), "set"); err != nil {
		t.Fatal(err)
	}
	// make it look like an old vault: key only under the path
	if err := keyring.Set(keyringService, s.legacyKeyringAccount(), key); err != nil {
		t.Fatal(err)
	}
	if err := keyringDeleteForTest(keyringAccountFor(pub)); err != nil {
		t.Fatal(err)
	}
	s2, err := Open()
	if err != nil {
		t.Fatalf("old vault must open: %v", err)
	}
	if v, _ := s2.Get("K"); string(v) != "v1" {
		t.Fatalf("got %q", v)
	}
	if got, err := keyringGet(keyringAccountFor(pub)); err != nil || got != key {
		t.Fatal("the key must be copied to the public-key entry")
	}
	if got, err := keyringGet(s.legacyKeyringAccount()); err != nil || got != key {
		t.Fatal("the old entry must be kept")
	}
}

// A key under the right name but for another vault is refused, not used.
func TestKeyringRefusesWrongKey(t *testing.T) {
	if !KeyringAvailable() {
		t.Skip("no OS credential store here")
	}
	other := t.TempDir()
	t.Setenv("SEC_HOME", other)
	o, err := Init("", BackendFile)
	if err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	t.Setenv("SEC_HOME", home)
	s, err := Init("", BackendKeyring)
	if err != nil {
		t.Fatal(err)
	}
	pub := s.PublicKey()
	t.Cleanup(func() { keyringDeleteForTest(keyringAccountFor(pub)) })
	if err := keyring.Set(keyringService, keyringAccountFor(pub), o.identity.String()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.loadKeyring(pub); err == nil {
		t.Fatal("a key for another vault must be refused")
	}
}
