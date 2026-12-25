package store

import (
	"errors"
	"os"
	"strings"
	"testing"
	"time"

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

// Tests never touch the network: the internet's time is this machine's.
func init() { netTime = func() (time.Time, error) { return now(), nil } }

// at moves this machine's clock, and the internet's with it, for one test.
func at(t *testing.T, when time.Time) {
	t.Helper()
	old := now
	now = func() time.Time { return when }
	t.Cleanup(func() { now = old })
}

// internet sets what the internet's time is for one test; a zero time means
// no connection.
func internet(t *testing.T, when time.Time) {
	t.Helper()
	old := netTime
	netTime = func() (time.Time, error) {
		if when.IsZero() {
			return when, errors.New("no route to host")
		}
		return when, nil
	}
	t.Cleanup(func() { netTime = old })
}

func TestPasswordBundleUsesInternetTime(t *testing.T) {
	items := []SharedItem{{Name: "A", Value: []byte("x")}}
	t0 := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	at(t, t0.Add(-3*time.Hour)) // the exporter's own clock is wrong: it does not matter
	internet(t, t0)
	b, err := SealPassword("correct horse", items)
	if err != nil {
		t.Fatal(err)
	}
	// 20 minutes on, with the importer's clock set back to the export time
	at(t, t0)
	internet(t, t0.Add(20*time.Minute))
	if _, err := OpenPassword(b, "correct horse"); !errors.Is(err, ErrExpired) {
		t.Fatalf("a clock set back must not extend the bundle: got %v", err)
	}
	internet(t, t0.Add(10*time.Minute))
	if _, err := OpenPassword(b, "correct horse"); err != nil {
		t.Fatalf("inside the 15 minutes: %v", err)
	}
	// no connection: neither import nor export, and never a fall back to the local clock
	internet(t, time.Time{})
	if _, err := OpenPassword(b, "correct horse"); !errors.Is(err, ErrNoNetTime) {
		t.Fatalf("import with no connection: want ErrNoNetTime, got %v", err)
	}
	if _, err := SealPassword("correct horse", items); !errors.Is(err, ErrNoNetTime) {
		t.Fatalf("export with no connection: want ErrNoNetTime, got %v", err)
	}
}

func TestPasswordBundleOffline(t *testing.T) {
	items := []SharedItem{{Name: "A", Value: []byte("x")}}
	t0 := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	at(t, t0)
	internet(t, time.Time{}) // no connection on either side
	b, err := SealPasswordOffline("correct horse", items)
	if err != nil {
		t.Fatal(err)
	}
	at(t, t0.Add(14*time.Minute))
	internet(t, time.Time{})
	if got, err := OpenPassword(b, "correct horse"); err != nil || len(got) != 1 {
		t.Fatalf("an offline bundle must open with no connection: %v", err)
	}
	at(t, t0.Add(15*time.Minute))
	internet(t, time.Time{})
	if _, err := OpenPassword(b, "correct horse"); !errors.Is(err, ErrExpired) {
		t.Fatalf("an offline bundle still expires: got %v", err)
	}
}

// Against the real internet; run with SEC_TEST_NET=1.
func TestNetTimeLive(t *testing.T) {
	if os.Getenv("SEC_TEST_NET") == "" {
		t.Skip("set SEC_TEST_NET=1 to reach the internet")
	}
	got, err := NetTime()
	if err != nil {
		t.Fatal(err)
	}
	if d := time.Since(got); d < -time.Minute || d > time.Minute {
		t.Fatalf("internet time %v is %v from this machine's", got, d)
	}
}

func TestPasswordBundleExpires(t *testing.T) {
	items := []SharedItem{{Name: "A", Value: []byte("x")}}
	t0 := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	at(t, t0)
	b, err := SealPassword("correct horse", items)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []time.Duration{0, 14*time.Minute + 59*time.Second} {
		at(t, t0.Add(d))
		if _, err := OpenPassword(b, "correct horse"); err != nil {
			t.Fatalf("after %v it must still open: %v", d, err)
		}
	}
	for _, d := range []time.Duration{15 * time.Minute, 16 * time.Minute, 24 * time.Hour} {
		at(t, t0.Add(d))
		if _, err := OpenPassword(b, "correct horse"); !errors.Is(err, ErrExpired) {
			t.Fatalf("after %v: want ErrExpired, got %v", d, err)
		}
	}
	// a wrong password says so, not "expired"
	if _, err := OpenPassword(b, "wrong horse!"); !errors.Is(err, ErrWrongPassword) {
		t.Fatalf("want ErrWrongPassword, got %v", err)
	}
	// this machine's clock set back: the expiry is then beyond the maximum
	at(t, t0.Add(-time.Hour))
	if _, err := OpenPassword(b, "correct horse"); err == nil {
		t.Fatal("an expiry over 15 minutes ahead must be refused")
	}
}

func TestPasswordBundleNeverMoreThanMax(t *testing.T) {
	r, _ := age.NewScryptRecipient("correct horse")
	r.SetWorkFactor(10)
	items := []SharedItem{{Name: "A", Value: []byte("x")}}
	far, err := sealPayload(r, passwordPayload{V: 2, Expires: time.Now().Add(time.Hour), Items: items})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenPassword(far, "correct horse"); err == nil {
		t.Fatal("a bundle valid for an hour must be refused")
	}
	// written by sec before bundles expired: a bare list, no expiry
	r2, _ := age.NewScryptRecipient("correct horse")
	r2.SetWorkFactor(10)
	legacy, err := sealWith(r2, items)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenPassword(legacy, "correct horse"); !errors.Is(err, ErrNoExpiry) {
		t.Fatalf("a bundle with no expiry: want ErrNoExpiry, got %v", err)
	}
	none, _ := sealPayload(r2, passwordPayload{V: 2, Items: items})
	if _, err := OpenPassword(none, "correct horse"); !errors.Is(err, ErrNoExpiry) {
		t.Fatalf("a zero expiry: want ErrNoExpiry, got %v", err)
	}
}
