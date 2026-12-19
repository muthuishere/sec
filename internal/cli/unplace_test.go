package cli

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/muthuishere/sec/internal/store"
)

func TestFileDrifted(t *testing.T) {
	dir := t.TempDir()
	envPath := filepath.Join(dir, ".env.production")
	if err := os.WriteFile(envPath, []byte("PLIVO_AUTH_TOKEN=prod-value\nOTHER=x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p := store.Placement{Type: "file", Path: envPath, Var: "PLIVO_AUTH_TOKEN"}
	if fileDrifted(p, "prod-value", "") {
		t.Fatal("file holds the expected value: not drift")
	}
	if !fileDrifted(p, "dev-value", "") {
		t.Fatal("file holds another value: drift")
	}
	if fileDrifted(store.Placement{Type: "file", Path: envPath, Var: "MISSING"}, "v", "") {
		t.Fatal("var absent: rotate creates it, not drift")
	}
	if fileDrifted(store.Placement{Type: "file", Path: filepath.Join(dir, "nope"), Var: "X"}, "v", "") {
		t.Fatal("file absent: not drift")
	}

	raw := filepath.Join(dir, "token.txt")
	os.WriteFile(raw, []byte("prod-value"), 0o600)
	pp := store.Placement{Type: "path", Path: raw}
	if fileDrifted(pp, "prod-value", "") || !fileDrifted(pp, "dev-value", "") {
		t.Fatal("whole-file placement compares content")
	}
	if fileDrifted(pp, "dev-value", "file") {
		t.Fatal("bundled kinds are never compared")
	}
}

func TestPlacementMatches(t *testing.T) {
	dir := t.TempDir()
	envPath := filepath.Join(dir, ".env.production")
	os.WriteFile(envPath, nil, 0o600)
	f := store.Placement{Type: "file", Path: envPath, Var: "A"}
	gh := store.Placement{Type: "gh", Repo: "o/r", Env: "prod", Secret: "A"}

	wd, _ := os.Getwd()
	defer os.Chdir(wd)
	os.Chdir(dir)
	for _, c := range []struct {
		p      store.Placement
		target string
		want   bool
	}{
		{f, envPath, true},
		{f, ".env.production", true}, // relative, and through /var → /private/var on macOS
		{f, "/elsewhere/.env.production", false},
		{gh, "o/r", true},
		{gh, "gh://o/r", true},
		{gh, "gh://o/r:prod", true},
		{gh, "o/x", false},
	} {
		if got := placementMatches(c.p, c.target); got != c.want {
			t.Errorf("placementMatches(%s, %q) = %v, want %v", c.p, c.target, got, c.want)
		}
	}
}

// The Plivo case: the global name was repointed to a dev value but still has a
// placement on the production .env, which liveconv@production:NAME also
// places into. Rotating the global must refuse; the scoped owner must not.
func TestRotateRefusesAnotherScopesCopy(t *testing.T) {
	t.Setenv("SEC_OWNER", "1")
	s := scopedVault(t) // POSTGRES_PASSWORD global + reqsume@production: + reqsume@dev:
	dir := t.TempDir()
	prod := filepath.Join(dir, ".env.production")
	for _, n := range []string{"POSTGRES_PASSWORD", "reqsume@production:POSTGRES_PASSWORD"} {
		if code := Main([]string{"push", n, prod}); code != 0 {
			t.Fatalf("push %s exit %d", n, code)
		}
	}
	want := mustRead(t, prod) // holds the production value now

	if code := Main([]string{"rotate", "POSTGRES_PASSWORD", "--gen"}); code == 0 {
		t.Fatal("rotating the global name must refuse: production owns that copy")
	}
	if code := Main([]string{"ok"}); mustRead(t, prod) != want {
		t.Fatalf("sec ok (exit %d) overwrote production's copy", code)
	}
	if mustRead(t, prod) != want {
		t.Fatal("production copy changed")
	}
	if code := Main([]string{"rotate", "reqsume@production:POSTGRES_PASSWORD", "--gen"}); code != 0 {
		t.Fatal("the owner (env matches) must still rotate")
	}
	if mustRead(t, prod) == want {
		t.Fatal("owner's rotate did not reach its copy")
	}

	if code := Main([]string{"unplace", "POSTGRES_PASSWORD", prod, "--var", "POSTGRES_PASSWORD"}); code != 0 {
		t.Fatal("unplace failed")
	}
	m, _ := s.Meta("POSTGRES_PASSWORD")
	if len(m.Placements) != 0 {
		t.Fatalf("record not dropped: %v", m.Placements)
	}
	if _, err := s.Get("POSTGRES_PASSWORD"); err != nil {
		t.Fatal("unplace must never delete the secret")
	}
	before := mustRead(t, prod)
	if code := Main([]string{"rotate", "POSTGRES_PASSWORD", "--gen"}); code != 0 {
		t.Fatal("after unplace the global rotates")
	}
	if mustRead(t, prod) != before {
		t.Fatal("rotate still wrote to the unplaced file")
	}
}
