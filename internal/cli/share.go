package cli

import (
	"bytes"
	"errors"
	"fmt"
	"os"

	"golang.org/x/term"

	"github.com/muthuishere/sec/internal/owner"
	"github.com/muthuishere/sec/internal/store"
)

// Moving secrets to another sec without ssh: `sec export --for KEY` seals
// them for that vault's public key, `sec import FILE` there opens them.
// With ssh, `sec sync NAMES ssh://host` does both halves in one step.

func init() {
	register("id", "print this vault's public key — the other side of: sec export --for KEY", cmdID)
}

func cmdID(args []string) error {
	fs := flags("id")
	installed := fs.String("record-install", "", "internal: audit that sec sync --install put this binary here")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	s, err := open()
	if err != nil {
		return err
	}
	if *installed != "" {
		s.Audit("installed", owner.Agent(), nil, map[string]string{"by": "sec sync --install / sec remote", "detail": *installed})
	}
	fmt.Println(s.PublicKey())
	return nil
}

// exportSealed writes names sealed for another sec's key (age1… or a saved
// target name). The file is safe to copy anywhere.
func exportSealed(s *store.Store, names []string, to, out string) error {
	label := to
	if t, ok := loadTargets(s)[to]; ok {
		to = t
	}
	sealed, err := sealNames(s, names, to)
	if err != nil {
		return err
	}
	if out == "-" {
		// sec sync --from: the blob streams over ssh, the note goes to stderr
		os.Stdout.Write(sealed)
		s.Audit("export.sealed", owner.Agent(), names, map[string]string{"for": to, "file": "-"})
		fmt.Fprintf(os.Stderr, "✓ %d secret(s) sealed for %s → stdout\n", len(names), label)
		return nil
	}
	if err := os.WriteFile(out, sealed, 0o600); err != nil {
		return err
	}
	s.Audit("export.sealed", owner.Agent(), names, map[string]string{"for": to, "file": out})
	fmt.Printf("✓ %d secret(s) sealed for %s → %s\n  on the other machine: sec import %s\n", len(names), label, out, out)
	return nil
}

func isSealed(b []byte) bool {
	return bytes.HasPrefix(bytes.TrimSpace(b), []byte("-----BEGIN AGE ENCRYPTED FILE-----"))
}

// exportPassword writes names locked with a password: whoever has the
// password, and only them, can import the file. No key exchange.
func exportPassword(s *store.Store, names []string, out string, offline bool) error {
	pw, err := readBundlePassword(true)
	if err != nil {
		return err
	}
	items, err := collectItems(s, names)
	if err != nil {
		return err
	}
	seal, mode, check := store.SealPassword, "online", "by the internet's time: the other machine needs a connection to import it"
	if offline {
		seal, mode, check = store.SealPasswordOffline, "offline", "by the other machine's own clock (--offline): no connection needed\n  weaker than the default: whoever has the file and the password can set that clock back and import it later"
	}
	locked, err := seal(pw, items)
	if err != nil {
		return err
	}
	if err := os.WriteFile(out, locked, 0o600); err != nil {
		return err
	}
	s.Audit("export.password", owner.Agent(), names, map[string]string{"file": out, "time": mode})
	fmt.Printf("✓ %d secret(s) locked with your password → %s\n  valid for %d minutes, %s\n  on the other machine: sec import %s   (asks for the password)\n  send the password on a different channel than the file\n", len(names), out, int(store.PasswordBundleTTL.Minutes()), check, out)
	return nil
}

// readBundlePassword gets the password for a password export or import:
// SEC_PASSWORD if set (scripts: sec run MY_PW=SEC_PASSWORD -- sec import x.sec),
// else a masked prompt at a terminal, typed twice when creating. Never empty.
func readBundlePassword(create bool) (string, error) {
	if pw := os.Getenv("SEC_PASSWORD"); pw != "" {
		if create {
			return pw, store.CheckPassword(pw)
		}
		return pw, nil
	}
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return "", errors.New("this needs a password: type it at a terminal, or set SEC_PASSWORD (from sec: sec run MY_PW=SEC_PASSWORD -- sec import FILE)")
	}
	b, err := readMasked(fd, os.Stdin, os.Stderr, "password (input masked): ")
	if err != nil {
		return "", err
	}
	pw := string(b)
	if !create {
		if pw == "" {
			return "", errors.New("a password is required")
		}
		return pw, nil
	}
	if err := store.CheckPassword(pw); err != nil {
		return "", err
	}
	again, err := readMasked(fd, os.Stdin, os.Stderr, "again (input masked): ")
	if err != nil {
		return "", err
	}
	if string(again) != pw {
		return "", errors.New("the two passwords differ; nothing written")
	}
	return pw, nil
}

func collectItems(s *store.Store, names []string) ([]store.SharedItem, error) {
	items := make([]store.SharedItem, 0, len(names))
	for _, n := range names {
		m, err := s.Meta(n)
		if err != nil {
			return nil, fmt.Errorf("%s: no such secret", n)
		}
		val, err := s.Get(n)
		if err != nil {
			return nil, err
		}
		items = append(items, store.SharedItem{Name: m.Name, Kind: m.Kind, Value: val})
	}
	return items, nil
}

// importSealed stores every secret in a sealed export addressed to this
// vault, or in a password-locked one (asking for the password).
func importSealed(s *store.Store, path string, b []byte) error {
	var items []store.SharedItem
	var err error
	how := "key"
	if store.IsPasswordBundle(b) {
		how = "password"
		pw, perr := readBundlePassword(false)
		if perr != nil {
			return perr
		}
		items, err = store.OpenPassword(b, pw)
	} else {
		items, err = s.Open(b)
	}
	if err != nil {
		if errors.Is(err, store.ErrExpired) || errors.Is(err, store.ErrNoExpiry) || errors.Is(err, store.ErrNoNetTime) {
			return fmt.Errorf("%s: %w — nothing imported", path, err)
		}
		return err
	}
	var names []string
	for _, it := range items {
		if err := store.ValidName(it.Name); err != nil {
			return err
		}
		m, err := s.Set(it.Name, it.Value, "import")
		if err != nil {
			return err
		}
		m.Kind = it.Kind
		if err := s.SaveMeta(m); err != nil {
			return err
		}
		names = append(names, it.Name)
		fmt.Printf("✓ %s stored (v%d)\n", it.Name, m.Version)
	}
	s.Audit("import.sealed", owner.Agent(), names, map[string]string{"file": path, "with": how})
	return nil
}
