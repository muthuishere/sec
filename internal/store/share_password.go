package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf8"

	"filippo.io/age"
)

// Password bundles: the same armored share as Seal, locked with a password
// (age scrypt) instead of a public key, so nobody has to swap keys first.
// A password is always required; there is no unlocked export.
//
// A password bundle is short-lived: the expiry time is written inside the
// encrypted payload and OpenPassword refuses the bundle after it. By default
// the time comes from the internet on both sides (NetTime), so setting a
// machine's clock back does not extend it. SealPasswordOffline makes a bundle
// that is checked against the importing machine's own clock instead, for
// machines with no connection; only the exporter can choose that.
//
// This is enforced by sec, not by the cipher: the file is still standard
// age, so the password must be treated as spent, and the file deleted, once
// it is used.

// PasswordBundleTTL is how long a password bundle can be imported after it
// is made. It is a fixed maximum: no bundle is accepted with more.
const PasswordBundleTTL = 15 * time.Minute

// passwordClockSkew is how far ahead of the importer's time the exporter's
// may be before the bundle's expiry is taken as beyond the maximum.
const passwordClockSkew = 2 * time.Minute

// now is this machine's clock and netTime the internet's, both replaced in
// tests. There is deliberately no flag or environment variable that moves
// either, or that points netTime at another server.
var (
	now     = time.Now
	netTime = NetTime
)

// ErrNoNetTime is returned when the time cannot be read from the internet.
var ErrNoNetTime = errors.New("can't get the time from the internet, which a password export's 15-minute limit is checked against")

// ErrExpired is returned when a password bundle is past its expiry.
var ErrExpired = errors.New("this password export has expired (they last 15 minutes): export it again")

// ErrNoExpiry is returned for a password bundle that carries no expiry, as
// written by sec before password bundles expired.
var ErrNoExpiry = errors.New("this password export has no expiry (made by an older sec): export it again with this version")

// passwordPayload is what a password bundle encrypts.
type passwordPayload struct {
	V       int          `json:"v"`
	Expires time.Time    `json:"expires"`
	Offline bool         `json:"offline,omitempty"` // checked against the importer's own clock
	Items   []SharedItem `json:"items"`
}

// MinPasswordLen is the shortest password a password bundle accepts.
const MinPasswordLen = 8

// ErrNeedsPassword is returned when a bundle is password-locked and was
// opened as a key-sealed one.
var ErrNeedsPassword = errors.New("this export is locked with a password")

// ErrWrongPassword is returned when the password does not open the bundle.
var ErrWrongPassword = errors.New("wrong password for this export")

// CheckPassword refuses an empty, blank or too-short password.
func CheckPassword(password string) error {
	if strings.TrimSpace(password) == "" {
		return errors.New("a password is required")
	}
	if utf8.RuneCountInString(password) < MinPasswordLen {
		return fmt.Errorf("password too short: at least %d characters", MinPasswordLen)
	}
	return nil
}

// SealPassword encrypts items with a password. Anyone with the password, and
// only them, can open the result, for PasswordBundleTTL from now by the
// internet's time. With no connection it returns ErrNoNetTime, and so will
// OpenPassword on the other side: see SealPasswordOffline.
func SealPassword(password string, items []SharedItem) ([]byte, error) {
	return sealPassword(password, items, false)
}

// SealPasswordOffline is SealPassword for machines with no connection: the
// expiry is set from this machine's clock and checked against the importing
// machine's. Weaker: a clock set back on the importing machine extends it.
func SealPasswordOffline(password string, items []SharedItem) ([]byte, error) {
	return sealPassword(password, items, true)
}

func sealPassword(password string, items []SharedItem, offline bool) ([]byte, error) {
	if err := CheckPassword(password); err != nil {
		return nil, err
	}
	r, err := age.NewScryptRecipient(password)
	if err != nil {
		return nil, err
	}
	t := now()
	if !offline {
		if t, err = netTime(); err != nil {
			return nil, fmt.Errorf("%w: connect and try again, or make an offline export (sec export --password --offline)", ErrNoNetTime)
		}
	}
	return sealPayload(r, passwordPayload{V: 2, Expires: t.Add(PasswordBundleTTL).UTC().Truncate(time.Second), Offline: offline, Items: items})
}

// OpenPassword decrypts a password bundle. It needs no vault key. A bundle
// past its expiry returns ErrExpired, one with no expiry ErrNoExpiry. The
// time is the internet's (ErrNoNetTime with no connection) unless the bundle
// was made with SealPasswordOffline.
func OpenPassword(bundle []byte, password string) ([]SharedItem, error) {
	if password == "" {
		return nil, errors.New("a password is required")
	}
	if !IsPasswordBundle(bundle) {
		return nil, errors.New("this export is sealed for a sec key, not a password: open it with sec import / Import")
	}
	id, err := age.NewScryptIdentity(password)
	if err != nil {
		return nil, err
	}
	r, err := age.Decrypt(dearmor(bundle), id)
	if err != nil {
		return nil, ErrWrongPassword
	}
	plain, err := io.ReadAll(r)
	if err != nil {
		return nil, ErrWrongPassword
	}
	if bytes.HasPrefix(bytes.TrimSpace(plain), []byte("[")) {
		return nil, ErrNoExpiry
	}
	var p passwordPayload
	if err := json.Unmarshal(plain, &p); err != nil {
		return nil, fmt.Errorf("not a sec share: %w", err)
	}
	if p.Expires.IsZero() {
		return nil, ErrNoExpiry
	}
	t, clock := now(), "this machine's clock"
	if !p.Offline {
		if t, err = netTime(); err != nil {
			return nil, fmt.Errorf("%w: connect and try again (only an export made with --offline imports without a connection)", ErrNoNetTime)
		}
		clock = "the exporting machine"
	}
	if !t.Before(p.Expires) {
		return nil, ErrExpired
	}
	if p.Expires.Sub(t) > PasswordBundleTTL+passwordClockSkew {
		return nil, fmt.Errorf("this password export expires more than %d minutes from now: check %s, or export it again", int(PasswordBundleTTL.Minutes()), clock)
	}
	return p.Items, nil
}

// IsPasswordBundle reports whether a bundle is locked with a password rather
// than sealed for a public key.
func IsPasswordBundle(bundle []byte) bool {
	head := make([]byte, 256)
	n, _ := io.ReadFull(dearmor(bundle), head)
	head = head[:n]
	if !bytes.HasPrefix(head, []byte("age-encryption.org/v1\n")) {
		return false
	}
	return bytes.Contains(head, []byte("\n-> scrypt "))
}
