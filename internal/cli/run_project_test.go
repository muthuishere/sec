//go:build !windows

package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func runProjectEnv(t *testing.T) (bin, home, work string, run func(env []string, stdin string, args ...string) (string, error)) {
	t.Helper()
	bin = filepath.Join(buildSec(t), "sec")
	home, work = t.TempDir(), t.TempDir()
	tmp := t.TempDir()
	run = func(env []string, stdin string, args ...string) (string, error) {
		cmd := exec.Command(bin, args...)
		cmd.Dir = work
		cmd.Env = append(os.Environ(), "SEC_HOME="+home, "SEC_OWNER=1", "SEC_HEADLESS=1", "SEC_PROJECT=", "SEC_ENV=", "SEC_HUB=", "SEC_HUB_KEY=", "TMPDIR="+tmp)
		cmd.Env = append(cmd.Env, env...)
		cmd.Stdin = strings.NewReader(stdin)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	if out, err := run(nil, "", "init", "--backend", "file"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	return
}

func readFile(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestRunWholeProject(t *testing.T) {
	_, _, work, run := runProjectEnv(t)
	must := func(out string, err error) string {
		t.Helper()
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return out
	}
	must(run(nil, "fake-project-a", "set", "billing:A_KEY"))
	must(run(nil, "fake-dev-a", "set", "billing@dev:A_KEY"))
	must(run(nil, "fake-dev-b", "set", "billing@dev:B_KEY"))
	must(run(nil, "fake-global", "set", "G_KEY"))
	must(run(nil, "fake-other", "set", "other@dev:O_KEY"))
	ctx := []string{"SEC_PROJECT=billing", "SEC_ENV=dev"}
	out := filepath.Join(work, "out")
	must(run(ctx, "", "run", "--", "sh", "-c", `printf '%s|%s|%s|%s' "$A_KEY" "$B_KEY" "${G_KEY:-none}" "${O_KEY:-none}" > `+out))
	if got := readFile(t, out); got != "fake-dev-a|fake-dev-b|none|none" {
		t.Fatalf("env overrides project, no global, no other project: got %q", got)
	}
	// stdout is scrubbed
	if o := must(run(ctx, "", "run", "--", "sh", "-c", `echo "$B_KEY"`)); strings.Contains(o, "fake-dev-b") {
		t.Fatalf("value leaked to output:\n%s", o)
	}
	// outside a project: refuse, never the global vault
	if o, err := run(nil, "", "run", "--", "sh", "-c", "true"); err == nil || !strings.Contains(o, "no project") {
		t.Fatalf("no project must refuse:\n%s", o)
	}
	// a first word is still a NAME
	if o, err := run(ctx, "", "run", "sh", "-c", "true"); err == nil || !strings.Contains(o, "unknown secret") {
		t.Fatalf("sec run sh … must still read sh as a NAME:\n%s", o)
	}
}

func TestRunFilesFolder(t *testing.T) {
	_, _, work, run := runProjectEnv(t)
	cert := filepath.Join(work, "tls.pem")
	os.WriteFile(cert, []byte("-----BEGIN FAKE-----\nAAAA\n-----END FAKE-----\n"), 0o600)
	certs := filepath.Join(work, "certs")
	os.MkdirAll(certs, 0o700)
	os.WriteFile(filepath.Join(certs, "ca.pem"), []byte("fake-ca-bundle"), 0o600)
	for _, args := range [][]string{{"set", "billing:TLS", "--from", cert}, {"set", "billing:CERTS", "--from", certs}} {
		if o, err := run(nil, "", args...); err != nil {
			t.Fatalf("%v\n%s", err, o)
		}
	}
	if o, err := run(nil, "fake-token-1", "set", "billing:TOKEN"); err != nil {
		t.Fatalf("%v\n%s", err, o)
	}
	ctx := []string{"SEC_PROJECT=billing"}
	out := filepath.Join(work, "out")
	copyTo := filepath.Join(work, "copied")
	os.MkdirAll(copyTo, 0o700)
	// the program copies what it got, so the test can compare it off stdout
	script := `echo "$SEC_FILES" > ` + out + ` && cp -R "$SEC_FILES/." ` + copyTo + ` && printf '%s' "${TLS:-noenv}" > ` + copyTo + `/env-TLS`
	if o, err := run(ctx, "", "run", "--files", "--", "sh", "-c", script); err != nil {
		t.Fatalf("%v\n%s", err, o)
	}
	dir := strings.TrimSpace(readFile(t, out))
	if !strings.Contains(dir, filesDirPrefix) {
		t.Fatalf("SEC_FILES = %q", dir)
	}
	for f, want := range map[string]string{
		"TOKEN":        "fake-token-1",
		"TLS":          "-----BEGIN FAKE-----\nAAAA\n-----END FAKE-----\n",
		"CERTS/ca.pem": "fake-ca-bundle",
		"env-TLS":      "noenv", // files and folders are not env vars
	} {
		if got := readFile(t, filepath.Join(copyTo, f)); got != want {
			t.Errorf("%s: got %q want %q", f, got, want)
		}
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("%s must be removed after the run", dir)
	}
	// without --files, file secrets are named on stderr, not put in env
	if o, _ := run(ctx, "", "run", "--", "sh", "-c", "true"); !strings.Contains(o, "--files") {
		t.Fatalf("want a hint about --files:\n%s", o)
	}
	// named secrets work with --files too
	named := filepath.Join(work, "named")
	if o, err := run(nil, "", "run", "--files", "billing:TOKEN", "--", "sh", "-c", `cp "$SEC_FILES/TOKEN" `+named); err != nil || readFile(t, named) != "fake-token-1" {
		t.Fatalf("named --files: %v\n%s", err, o)
	}
}

// The folder goes away when sec is told to stop, and when the run is
// interrupted from the terminal (the whole process group gets SIGINT).
func TestRunFilesCleanedOnSignal(t *testing.T) {
	bin, home, work, run := runProjectEnv(t)
	if o, err := run(nil, "fake-token-2", "set", "billing:TOKEN"); err != nil {
		t.Fatalf("%v\n%s", err, o)
	}
	tmp := t.TempDir()
	for _, tc := range []struct {
		name string
		kill func(p *os.Process) error
	}{
		{"SIGTERM to sec", func(p *os.Process) error { return p.Signal(syscall.SIGTERM) }},
		{"SIGINT to the group", func(p *os.Process) error { return syscall.Kill(-p.Pid, syscall.SIGINT) }},
		{"SIGINT to sec alone (no terminal: a supervisor, timeout -s INT)", func(p *os.Process) error { return p.Signal(syscall.SIGINT) }},
	} {
		marker := filepath.Join(work, "dir-"+strconv.Itoa(len(tc.name)))
		cmd := exec.Command(bin, "run", "--files", "--", "sh", "-c", `echo "$SEC_FILES" > `+marker+`; exec sleep 30`)
		cmd.Dir = work
		cmd.Env = append(os.Environ(), "SEC_HOME="+home, "SEC_HEADLESS=1", "SEC_PROJECT=billing", "SEC_ENV=", "SEC_HUB=", "SEC_HUB_KEY=", "TMPDIR="+tmp)
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		var dir string
		for i := 0; i < 100 && dir == ""; i++ {
			time.Sleep(50 * time.Millisecond)
			if b, err := os.ReadFile(marker); err == nil && strings.HasSuffix(string(b), "\n") {
				dir = strings.TrimSpace(string(b))
			}
		}
		if dir == "" {
			syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			t.Fatalf("%s: run never started", tc.name)
		}
		if err := tc.kill(cmd.Process); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			t.Fatalf("%s: sec did not exit", tc.name)
		}
		if _, err := os.Stat(dir); !os.IsNotExist(err) {
			t.Errorf("%s: %s left behind", tc.name, dir)
		}
	}
}

// A folder from a sec that was SIGKILLed is swept by the next --files run.
func TestRunFilesSweepsLeftovers(t *testing.T) {
	_, _, work, run := runProjectEnv(t)
	if o, err := run(nil, "fake-token-3", "set", "billing:TOKEN"); err != nil {
		t.Fatalf("%v\n%s", err, o)
	}
	dead := exec.Command("true")
	if err := dead.Run(); err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	base := tmp
	if filesBase() == "/dev/shm" {
		base = "/dev/shm"
	}
	stale := filepath.Join(base, filesDirPrefix+strconv.Itoa(dead.Process.Pid)+"-stale")
	os.MkdirAll(stale, 0o700)
	t.Cleanup(func() { os.RemoveAll(stale) })
	if o, err := run([]string{"SEC_PROJECT=billing", "TMPDIR=" + tmp}, "", "run", "--files", "--", "sh", "-c", "true"); err != nil {
		t.Fatalf("%v\n%s", err, o)
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatalf("stale %s not swept", stale)
	}
	_ = work
}

// --files may come before or after --project / --env.
func TestRunFilesWithScopeFlags(t *testing.T) {
	_, _, work, run := runProjectEnv(t)
	if o, err := run(nil, "fake-token-4", "set", "billing@dev:TOKEN"); err != nil {
		t.Fatalf("%v\n%s", err, o)
	}
	for i, args := range [][]string{
		{"run", "--files", "--project", "billing", "--env", "dev", "--"},
		{"run", "--project", "billing", "--files", "--env", "dev", "--"},
		{"run", "--project", "billing", "--env", "dev", "--files", "--"},
	} {
		got := filepath.Join(work, "got"+strconv.Itoa(i))
		argv := append(args, "sh", "-c", `cp "$SEC_FILES/TOKEN" `+got)
		if o, err := run(nil, "", argv...); err != nil || readFile(t, got) != "fake-token-4" {
			t.Fatalf("%v: %v\n%s", args, err, o)
		}
	}
}
