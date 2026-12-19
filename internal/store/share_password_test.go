package store

import (
	"errors"
	"strings"
	"testing"

	"filippo.io/age"
)

func TestPasswordBundleRoundTrip(t *testing.T) {
	items := []SharedItem{{Name: "API_KEY", Value: []byte("fake-value-123")}, {Name: "TLS", Kind: "dir", Value: []byte("tarbytes")}}
	b, err := SealPassword("correct horse", items)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "fake-value-123") {
		t.Fatal("value visible in the bundle")
	}
	if !IsPasswordBundle(b) {
		t.Fatal("not recognised as a password bundle")
	}
	got, err := OpenPassword(b, "correct horse")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || string(got[0].Value) != "fake-value-123" || got[1].Kind != "dir" {
		t.Fatalf("round trip: %+v", got)
	}
	if _, err := OpenPassword(b, "wrong horse!"); !errors.Is(err, ErrWrongPassword) {
		t.Fatalf("want ErrWrongPassword, got %v", err)
	}
	// with Windows line endings
	if _, err := OpenPassword([]byte(strings.ReplaceAll(string(b), "\n", "\r\n")), "correct horse"); err != nil {
		t.Fatal("CRLF bundle:", err)
	}
}

func TestPasswordAlwaysRequired(t *testing.T) {
	for _, pw := range []string{"", "        ", "short"} {
		if _, err := SealPassword(pw, []SharedItem{{Name: "A", Value: []byte("x")}}); err == nil {
			t.Fatalf("SealPassword(%q) must be refused", pw)
		}
	}
	b, _ := SealPassword("correct horse", []SharedItem{{Name: "A", Value: []byte("x")}})
	if _, err := OpenPassword(b, ""); err == nil {
		t.Fatal("OpenPassword with no password must fail")
	}
}

func TestKeyBundleIsNotPasswordBundle(t *testing.T) {
	id, _ := age.GenerateX25519Identity()
	b, err := Seal(id.Recipient().String(), []SharedItem{{Name: "A", Value: []byte("x")}})
	if err != nil {
		t.Fatal(err)
	}
	if IsPasswordBundle(b) {
		t.Fatal("a key-sealed bundle was taken for a password one")
	}
	if _, err := OpenPassword(b, "correct horse"); err == nil {
		t.Fatal("OpenPassword must refuse a key-sealed bundle")
	}
	if IsPasswordBundle([]byte("KEY=value\n")) {
		t.Fatal("a .env was taken for a password bundle")
	}
}
