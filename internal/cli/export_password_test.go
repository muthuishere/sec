package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// End to end through the binary: sec export --password in one vault,
// sec import in another, password from SEC_PASSWORD (no terminal in tests).
func TestExportImportWithPassword(t *testing.T) {
	bin := filepath.Join(buildSec(t), "sec")
	alice, bob, work := t.TempDir(), t.TempDir(), t.TempDir()
	run := func(home, stdin string, env []string, args ...string) (string, error) {
		cmd := exec.Command(bin, args...)
		cmd.Dir = work
		cmd.Env = append(os.Environ(), "SEC_HOME="+home, "SEC_OWNER=1", "SEC_HEADLESS=1", "SEC_PASSWORD=")
		cmd.Env = append(cmd.Env, env...)
		cmd.Stdin = strings.NewReader(stdin)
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
	must(run(alice, "", nil, "init", "--backend", "file"))
	must(run(bob, "", nil, "init", "--backend", "file"))
	must(run(alice, "fake-value-123", nil, "set", "API_KEY"))
	must(run(alice, "fake-db-pw", nil, "set", "DB_PW"))
	file := filepath.Join(work, "all.sec")
	pw := []string{"SEC_PASSWORD=correct horse"}

	// never without a password
	for _, bad := range [][]string{nil, {"SEC_PASSWORD=short"}, {"SEC_PASSWORD=        "}} {
		if out, err := run(alice, "", bad, "export", "--password", "--out", file); err == nil {
			t.Fatalf("export with %v must fail:\n%s", bad, out)
		}
		if _, err := os.Stat(file); err == nil {
			t.Fatalf("a refused export wrote %s", file)
		}
	}
	if out, err := run(alice, "", pw, "export", "--password", "--for", "age1x", "--out", file); err == nil {
		t.Fatalf("--password with --for must be refused:\n%s", out)
	}

	must(run(alice, "", pw, "export", "--password", "--out", file))
	b, _ := os.ReadFile(file)
	if strings.Contains(string(b), "fake-value-123") || !isSealed(b) {
		t.Fatal("the export must be armored ciphertext")
	}
	if st, _ := os.Stat(file); st.Mode().Perm() != 0o600 {
		t.Fatalf("export mode %v, want 0600", st.Mode().Perm())
	}

	if out, err := run(bob, "", nil, "import", file); err == nil || !strings.Contains(out, "password") {
		t.Fatalf("import with no password must fail and say so:\n%s", out)
	}
	if out, err := run(bob, "", []string{"SEC_PASSWORD=wrong horse!"}, "import", file); err == nil {
		t.Fatalf("wrong password must fail:\n%s", out)
	}
	must(run(bob, "", pw, "import", file))
	out := must(run(bob, "", nil, "ls"))
	if !strings.Contains(out, "API_KEY") || !strings.Contains(out, "DB_PW") {
		t.Fatalf("bob's vault after import:\n%s", out)
	}
	// and over stdin, as a pipe would
	must(run(bob, string(b), pw, "import", "-"))
}
