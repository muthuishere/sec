package cli

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"
	"filippo.io/age/armor"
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
		if out, err := run(alice, "", bad, "export", "--password", "--offline", "--out", file); err == nil {
			t.Fatalf("export with %v must fail:\n%s", bad, out)
		}
		if _, err := os.Stat(file); err == nil {
			t.Fatalf("a refused export wrote %s", file)
		}
	}
	if out, err := run(alice, "", pw, "export", "--password", "--for", "age1x", "--out", file); err == nil {
		t.Fatalf("--password with --for must be refused:\n%s", out)
	}

	// --offline: the tests reach no network; the internet's time is covered in internal/store
	if out, err := run(alice, "", pw, "export", "--for", "age1x", "--offline", "--out", file); err == nil || !strings.Contains(out, "--offline goes with") {
		t.Fatalf("--offline without --password must be refused:\n%s", out)
	}
	if out := must(run(alice, "", pw, "export", "--password", "--offline", "--out", file)); !strings.Contains(out, "valid for 15 minutes") {
		t.Fatalf("export must say how long the file is valid:\n%s", out)
	}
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

	// a password export with no expiry, as sec wrote before they expired:
	// refused, nothing stored
	r, _ := age.NewScryptRecipient("correct horse")
	r.SetWorkFactor(10)
	var old bytes.Buffer
	aw := armor.NewWriter(&old)
	w, err := age.Encrypt(aw, r)
	if err != nil {
		t.Fatal(err)
	}
	w.Write([]byte(`[{"name":"OLD_KEY","value":"ZmFrZQ=="}]`))
	w.Close()
	aw.Close()
	legacy := filepath.Join(work, "old.sec")
	os.WriteFile(legacy, old.Bytes(), 0o600)
	if out, err := run(bob, "", pw, "import", legacy); err == nil || !strings.Contains(out, "no expiry") || !strings.Contains(out, "nothing imported") {
		t.Fatalf("a password export with no expiry must be refused:\n%s", out)
	}
	if out := must(run(bob, "", nil, "ls")); strings.Contains(out, "OLD_KEY") {
		t.Fatalf("a refused export was imported:\n%s", out)
	}
}
