package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/muthuishere/sec/internal/envfile"
	"github.com/muthuishere/sec/internal/owner"
	"github.com/muthuishere/sec/internal/store"
)

func init() {
	register("unplace", "unplace NAME TARGET — forget a placement record so rotate stops pushing there (the secret and the copy are untouched)", cmdUnplace)
}

// cmdUnplace drops placement records. It never deletes the secret, and it
// never edits the placed copy: it only stops rotate / ok from writing there.
func cmdUnplace(args []string) error {
	fs := flags("unplace")
	varName := fs.String("var", "", "only the record for this env var (file placements)")
	all := fs.Bool("all", false, "drop every record TARGET matches when it matches more than one")
	dry := fs.Bool("dry", false, "show what would be dropped, change nothing")
	global := fs.Bool("global", false, "the global NAME, even inside a project whose project@env:NAME exists")
	rest, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(rest) != 2 {
		return fmt.Errorf("usage: sec unplace NAME TARGET [--var VAR] [--all] [--dry] [--global]   (TARGET: a path, owner/repo, gcp project, or remote host as `sec where NAME` shows it)")
	}
	s, err := open()
	if err != nil {
		return err
	}
	var m *store.Meta
	if *global {
		if strings.Contains(rest[0], ":") {
			return fmt.Errorf("--global takes a bare NAME, not %s", rest[0])
		}
		m, err = s.MetaExact(rest[0])
	} else {
		m, err = s.Meta(rest[0])
	}
	if err != nil {
		return fmt.Errorf("no such secret: %s", rest[0])
	}
	if m.Name != rest[0] {
		fmt.Printf("%s here means %s (this project@env). For the global one: --global\n", rest[0], m.Name)
	}
	var hit, keep []store.Placement
	for _, p := range m.Placements {
		if placementMatches(p, rest[1]) && (*varName == "" || p.Var == *varName) {
			hit = append(hit, p)
		} else {
			keep = append(keep, p)
		}
	}
	switch {
	case len(hit) == 0:
		return fmt.Errorf("%s has no placement matching %q — `sec where %s` lists them", m.Name, rest[1], m.Name)
	case len(hit) > 1 && !*all:
		var b strings.Builder
		for _, p := range hit {
			fmt.Fprintf(&b, "\n  %s", p)
		}
		return fmt.Errorf("%q matches %d placements of %s — narrow with --var VAR, or pass --all:%s", rest[1], len(hit), m.Name, b.String())
	}
	verb := "dropped"
	if *dry {
		verb = "would drop"
	}
	for _, p := range hit {
		fmt.Printf("%s %s  %s\n", verb, m.Name, p)
	}
	if *dry {
		return nil
	}
	m.Placements = keep
	if err := s.SaveMeta(m); err != nil {
		return err
	}
	for _, p := range hit {
		s.Audit("unplace", owner.Agent(), []string{m.Name}, map[string]string{"placement": p.String()})
	}
	fmt.Printf("✓ %s keeps its value; rotate no longer writes there. The copy itself was not changed.\n", m.Name)
	return nil
}

// placementMatches compares TARGET with the fields `sec where` prints.
func placementMatches(p store.Placement, target string) bool {
	t := strings.TrimSuffix(strings.TrimPrefix(target, "gh://"), "/")
	t = strings.TrimPrefix(t, "gcp://")
	for _, f := range []string{p.Path, p.Repo, p.Project, p.Secret, strings.Join(p.Via, " ")} {
		if f != "" && (f == target || f == t) {
			return true
		}
	}
	if p.Path != "" && len(p.Via) == 0 && realPath(target) == realPath(p.Path) {
		return true
	}
	if p.Repo != "" && p.Env != "" && t == p.Repo+":"+p.Env {
		return true
	}
	return false
}

// driftedFiles lists file placements whose file now holds a different value
// for the placed var than this secret's current one — someone else (another
// scope, a hand edit) owns that copy now, and a rotate would overwrite it.
// A missing file or var is not drift: rotate creates it.
func driftedFiles(m *store.Meta, current string) []store.Placement {
	var out []store.Placement
	for _, p := range m.Placements {
		if fileDrifted(p, current, m.Kind) {
			out = append(out, p)
		}
	}
	return out
}

// fileDrifted: a file placement whose var holds something other than
// expected (the value sec last put there). A missing file or var is not drift.
func fileDrifted(p store.Placement, expected, kind string) bool {
	switch {
	case p.Type == "file" && p.Var != "":
		vals, _, err := envfile.Parse(p.Path)
		if err != nil {
			return false
		}
		v, ok := vals[p.Var]
		return ok && v != "" && v != expected
	case p.Type == "path" && len(p.Via) == 0 && kind == "": // file/dir secrets are written as bundles: not compared
		fi, err := os.Stat(p.Path)
		if err != nil || !fi.Mode().IsRegular() {
			return false // missing, or a folder bundle: not compared
		}
		b, err := os.ReadFile(p.Path)
		return err == nil && len(b) > 0 && string(b) != expected
	}
	return false
}

// realPath: absolute, symlinks resolved (macOS /var is /private/var), so a
// relative or differently spelled TARGET still finds its placement.
func realPath(p string) string {
	a, err := filepath.Abs(p)
	if err != nil {
		return p
	}
	if r, err := filepath.EvalSymlinks(a); err == nil {
		return r
	}
	return a
}

func driftError(m *store.Meta, drifted []store.Placement) error {
	var b strings.Builder
	fmt.Fprintf(&b, "%s: refusing to rotate — %d placed file(s) hold a different value than %s's current one (another scope, or edited by hand), and rotate would overwrite it:", m.Name, len(drifted), m.Name)
	for _, p := range drifted {
		fmt.Fprintf(&b, "\n  %s", p)
	}
	fmt.Fprintf(&b, "\nVault unchanged, nothing pushed. If that copy is no longer %s's: sec unplace %s %s --var %s", m.Name, m.Name, drifted[0].Path, drifted[0].Var)
	fmt.Fprintf(&b, "\nIf it really should get the new value: sec rotate %s --overwrite-drifted", m.Name)
	return fmt.Errorf("%s", b.String())
}

// scopeConflicts finds m's placements that belong to a same-named secret in
// another scope: that secret places into the same file/var, or the placement
// is tagged env=E and a project@E:NAME exists. Pushing m there would put one
// scope's value (say the global dev value) into another's copy (production).
func scopeConflicts(s *store.Store, m *store.Meta) map[string]string {
	bare := store.BareName(m.Name)
	names, err := s.List()
	if err != nil {
		return nil
	}
	var others []*store.Meta
	for _, n := range names {
		if n == m.Name || store.BareName(n) != bare {
			continue
		}
		if o, err := s.Meta(n); err == nil {
			others = append(others, o)
		}
	}
	out := map[string]string{}
	for _, p := range m.Placements {
		owns := func(x *store.Meta) bool { return p.Env != "" && x.Env == p.Env }
		if owns(m) {
			continue // the copy is tagged with m's own env: m is its owner
		}
		for _, o := range others {
			if owns(o) {
				out[p.Key()] = o.Name
				continue
			}
			for _, q := range o.Placements {
				shared := q.Type == p.Type && q.Var == p.Var && q.Path != "" && len(q.Via) == 0 && len(p.Via) == 0 &&
					(q.Path == p.Path || realPath(q.Path) == realPath(p.Path))
				// both place there and neither env matches: a scoped secret
				// beats the global one; two scoped ones are ambiguous.
				if shared && (o.Env != "" || o.Project != "") {
					out[p.Key()] = o.Name
				}
			}
		}
	}
	return out
}

func conflictError(m *store.Meta, c map[string]string) error {
	var b strings.Builder
	fmt.Fprintf(&b, "%s: refusing — %d placement(s) belong to the same name in another scope; pushing would put %s's value into their copy:", m.Name, len(c), m.Name)
	var first store.Placement
	for _, p := range m.Placements {
		if o, ok := c[p.Key()]; ok {
			if first.Type == "" {
				first = p
			}
			fmt.Fprintf(&b, "\n  %s   (owned by %s)", p, o)
		}
	}
	fmt.Fprintf(&b, "\nVault copies unchanged, nothing pushed. Drop the stale record: sec unplace %s %s", m.Name, first.Path)
	if first.Var != "" {
		fmt.Fprintf(&b, " --var %s", first.Var)
	}
	fmt.Fprintf(&b, "\nOr, if %s really should own it: sec rotate %s --overwrite-drifted", m.Name, m.Name)
	return fmt.Errorf("%s", b.String())
}
