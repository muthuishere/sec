package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// End to end: sec export --format F in one vault, sec import --format F in
// another, for every format; Bitwarden also through its password lock.
func TestExportImportOtherFormats(t *testing.T) {
	bin := filepath.Join(buildSec(t), "sec")
	alice, work := t.TempDir(), t.TempDir()
	run := func(home string, env []string, args ...string) (string, error) {
		cmd := exec.Command(bin, args...)
		cmd.Dir = work
		cmd.Env = append(os.Environ(), "SEC_HOME="+home, "SEC_OWNER=1", "SEC_HEADLESS=1", "SEC_PASSWORD=")
		cmd.Env = append(cmd.Env, env...)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	must := func(out string, err error) string {
		t.Helper()
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return out
	}
	set := func(home, name, val string) {
		t.Helper()
		cmd := exec.Command(bin, "set", name)
		cmd.Dir = work
		cmd.Env = append(os.Environ(), "SEC_HOME="+home, "SEC_OWNER=1", "SEC_HEADLESS=1")
		cmd.Stdin = strings.NewReader(val)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
	}
	must(run(alice, nil, "init", "--backend", "file"))
	set(alice, "API_KEY", "fake-value-123")
	set(alice, "QUOTED", `a "b", c=d # e`)

	for _, f := range []string{"json", "yaml", "docker", "k8s", "bitwarden", "1password", "keepassxc"} {
		file := filepath.Join(work, "out."+f)
		if out, err := run(alice, nil, "export", "--format", f, "--out", file); err == nil {
			t.Fatalf("%s without --confirm must be refused:\n%s", f, out)
		}
		must(run(alice, nil, "export", "--confirm", "--format", f, "--out", file))
		if st, _ := os.Stat(file); st.Mode().Perm() != 0o600 {
			t.Fatalf("%s: mode %v, want 0600", f, st.Mode().Perm())
		}
		bob := t.TempDir()
		must(run(bob, nil, "init", "--backend", "file"))
		out := must(run(bob, nil, "import", file, "--format", f))
		if !strings.Contains(out, "delete it now") {
			t.Errorf("%s: plaintext import must say to delete the file:\n%s", f, out)
		}
		if got := must(run(bob, nil, "get", "QUOTED", "--print")); strings.TrimSpace(got) != `a "b", c=d # e` {
			t.Errorf("%s: QUOTED came back as %q", f, got)
		}
	}

	// a .json passed without --format is refused, not parsed as a .env
	if out, err := run(alice, nil, "import", filepath.Join(work, "out.json")); err == nil || !strings.Contains(out, "--format") {
		t.Fatalf("JSON without --format must be refused:\n%s", out)
	}

	// formats with no password form refuse --password
	if out, err := run(alice, []string{"SEC_PASSWORD=correct horse"}, "export", "--password", "--format", "json", "--out", filepath.Join(work, "x")); err == nil {
		t.Fatalf("--password --format json must be refused:\n%s", out)
	}

	// Bitwarden password-protected: never without a password, wrong one fails
	locked := filepath.Join(work, "bw-locked.json")
	for _, bad := range [][]string{nil, {"SEC_PASSWORD=short"}, {"SEC_PASSWORD=        "}} {
		if out, err := run(alice, bad, "export", "--password", "--format", "bitwarden", "--out", locked); err == nil {
			t.Fatalf("bitwarden --password with %v must fail:\n%s", bad, out)
		}
	}
	if _, err := os.Stat(locked); err == nil {
		t.Fatal("a refused export wrote a file")
	}
	pw := []string{"SEC_PASSWORD=correct horse"}
	must(run(alice, pw, "export", "--password", "--format", "bitwarden", "--out", locked))
	if b, _ := os.ReadFile(locked); strings.Contains(string(b), "fake-value-123") || strings.Contains(string(b), "API_KEY") {
		t.Fatal("locked Bitwarden file shows a name or value")
	}
	bob := t.TempDir()
	must(run(bob, nil, "init", "--backend", "file"))
	if out, err := run(bob, nil, "import", locked); err == nil || !strings.Contains(out, "bitwarden") {
		t.Fatalf("locked Bitwarden file without --format must point at it:\n%s", out)
	}
	if out, err := run(bob, []string{"SEC_PASSWORD=wrong horse!"}, "import", locked, "--format", "bitwarden"); err == nil || !strings.Contains(out, "wrong password") {
		t.Fatalf("wrong password must fail:\n%s", out)
	}
	out := must(run(bob, pw, "import", locked, "--format", "bitwarden"))
	if strings.Contains(out, "delete it now") {
		t.Errorf("a locked file is not plaintext:\n%s", out)
	}
	if got := must(run(bob, nil, "get", "API_KEY", "--print")); strings.TrimSpace(got) != "fake-value-123" {
		t.Errorf("API_KEY came back as %q", got)
	}

	// human titles become sec names
	csv := filepath.Join(work, "from-1password.csv")
	os.WriteFile(csv, []byte("Title,Website,Username,Password,Notes\nStripe test key,,,sk_test_FAKE,\n"), 0o600)
	out = must(run(bob, nil, "import", csv, "--format", "1password"))
	if !strings.Contains(out, "STRIPE_TEST_KEY") {
		t.Errorf("want STRIPE_TEST_KEY in:\n%s", out)
	}
}
