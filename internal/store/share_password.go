package store

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"filippo.io/age"
)

// Password bundles: the same armored share as Seal, locked with a password
// (age scrypt) instead of a public key, so nobody has to swap keys first.
// A password is always required; there is no unlocked export.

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
// only them, can open the result.
func SealPassword(password string, items []SharedItem) ([]byte, error) {
	if err := CheckPassword(password); err != nil {
		return nil, err
	}
	r, err := age.NewScryptRecipient(password)
	if err != nil {
		return nil, err
	}
	return sealWith(r, items)
}

// OpenPassword decrypts a password bundle. It needs no vault key.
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
	return decodeItems(r)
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
