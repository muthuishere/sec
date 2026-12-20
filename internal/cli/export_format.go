package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/muthuishere/sec/internal/exportfmt"
	"github.com/muthuishere/sec/internal/owner"
	"github.com/muthuishere/sec/internal/store"
)

func formatNames() string {
	var n []string
	for _, f := range exportfmt.All() {
		n = append(n, f.Name)
	}
	return strings.Join(n, ", ")
}

// exportFormat writes names in another tool's format: plaintext (the caller
// has checked --confirm and the owner), or that tool's own password lock.
func exportFormat(s *store.Store, names []string, f exportfmt.Format, withPassword bool, out string) error {
	vals, err := s.Resolve(names)
	if err != nil {
		return err
	}
	seen := map[string]string{}
	items := make([]exportfmt.Item, 0, len(vals))
	for n, v := range vals {
		k := store.BareName(n)
		if prev, dup := seen[k]; dup {
			return fmt.Errorf("%s and %s both export as %s — export one scope at a time", prev, n, k)
		}
		seen[k] = n
		items = append(items, exportfmt.Item{Name: k, Value: v})
	}
	label := strings.TrimSuffix(filepath.Base(out), filepath.Ext(out))
	var body []byte
	how := "plaintext"
	if withPassword {
		pw, perr := readBundlePassword(true)
		if perr != nil {
			return perr
		}
		if body, err = f.EncodeWithPassword(items, label, pw); err != nil {
			return err
		}
		how = "password"
	} else if body, err = f.Encode(items, label); err != nil {
		return err
	}
	if err := os.WriteFile(out, body, 0o600); err != nil {
		return err
	}
	if err := os.Chmod(out, 0o600); err != nil { // WriteFile keeps an existing file's mode
		return err
	}
	s.Audit("export.format", owner.Agent(), names, map[string]string{"file": out, "format": f.Name, "with": how})
	if withPassword {
		fmt.Printf("✓ %d secret(s) → %s (%s format, locked with your password)\n  send the password on a different channel than the file\n", len(items), out, f.Name)
	} else {
		fmt.Printf("✓ %d secret(s) → %s (%s format, PLAINTEXT, 0600) — import it, then delete the file\n", len(items), out, f.Name)
	}
	return nil
}

// looksLikeOtherFormat spots files that a .env parse would turn into junk.
func looksLikeOtherFormat(b []byte) string {
	t := strings.TrimSpace(strings.TrimPrefix(string(b), "\xef\xbb\xbf"))
	switch {
	case exportfmt.IsBitwardenLocked(b):
		return "a password-protected Bitwarden export (--format bitwarden)"
	case strings.HasPrefix(t, "{"):
		return "JSON (--format json or bitwarden)"
	case strings.HasPrefix(t, "apiVersion:") || strings.Contains(t, "\nkind: Secret"):
		return "a Kubernetes manifest (--format k8s)"
	}
	return ""
}

// importFormat stores every secret in another tool's export file.
func importFormat(path, format string, only []string) error {
	f, err := exportfmt.Lookup(format)
	if err != nil {
		return err
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	locked := f.Name == "bitwarden" && exportfmt.IsBitwardenLocked(b)
	items, err := f.Decode(b, func() (string, error) { return readBundlePassword(false) })
	if errors.Is(err, exportfmt.ErrWrongPassword) {
		return fmt.Errorf("%s: wrong password — nothing imported", path)
	}
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	want := map[string]bool{}
	for _, n := range only {
		want[n] = true
	}
	type entry struct{ name, from, value string }
	var todo []entry
	from := map[string]string{}
	for _, it := range items {
		n := it.Name
		if f.Titles || store.ValidName(n) != nil {
			n = exportfmt.NormalizeName(n)
		}
		if n == "" || store.ValidName(n) != nil {
			fmt.Printf("  skip %q: no usable name\n", it.Name)
			continue
		}
		if len(want) > 0 && !want[n] {
			continue
		}
		if prev, dup := from[n]; dup {
			return fmt.Errorf("%q and %q both become %s — rename one in the source, or pick with --only; nothing imported", prev, it.Name, n)
		}
		from[n] = it.Name
		todo = append(todo, entry{n, it.Name, it.Value})
	}
	if len(todo) == 0 {
		return fmt.Errorf("%s: no secrets found to import", path)
	}
	s, err := open()
	if err != nil {
		return err
	}
	var names []string
	for _, e := range todo {
		m, err := s.Set(s.WriteKey(e.name), []byte(e.value), "import")
		if err != nil {
			return err
		}
		if err := s.SaveMeta(m); err != nil {
			return err
		}
		names = append(names, m.Name)
		if e.from != e.name {
			fmt.Printf("  %s ← %q\n", m.Name, e.from)
		}
	}
	how := "plaintext"
	if locked {
		how = "password"
	}
	s.Audit("import.format", owner.Agent(), names, map[string]string{"file": path, "format": f.Name, "with": how})
	fmt.Printf("✓ imported %d secret(s) from %s (%s format)\n", len(names), path, f.Name)
	if !locked {
		fmt.Printf("  %s holds them in plaintext — delete it now\n", path)
	}
	return nil
}
