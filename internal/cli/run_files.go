package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/muthuishere/sec/internal/bundle"
	"github.com/muthuishere/sec/internal/execx"
	"github.com/muthuishere/sec/internal/store"
)

// runEntry is one secret handed to a program by sec run.
type runEntry struct {
	qualified string // as stored (project@env:NAME), for the audit line
	name      string // NAME the program sees
	kind      string // "" value | file | dir
	data      []byte
}

// projectEntries is what `sec run -- CMD` (no names) hands over: every secret
// of the current project, then project@env on top, then the hub's team copy
// on top — the same set `sec load` writes, plus files and folders. Never the
// global scope: outside a project it refuses.
func projectEntries() (project, env string, entries []runEntry, err error) {
	c := store.CurrentContext()
	project, env = c.Project, c.Env
	if project == "" {
		return "", "", nil, fmt.Errorf("no project here, so no names to pick: sec run -- CMD hands a program every secret of this repo's project@env.\n  Run it inside a repo with .sec.toml, add --project P [--env E], or name the secrets: sec run A,B -- CMD")
	}
	byName := map[string]runEntry{}
	var order []string
	put := func(e runEntry) {
		if _, seen := byName[e.name]; !seen {
			order = append(order, e.name)
		}
		byName[e.name] = e
	}
	if s, oerr := open(); oerr == nil {
		names, lerr := s.List()
		if lerr != nil {
			return "", "", nil, lerr
		}
		scopes := []string{project}
		if env != "" {
			scopes = append(scopes, store.Scope(project, env)) // env overrides project
		}
		for _, scope := range scopes {
			for _, q := range names {
				sc, n := store.SplitName(q)
				if sc != scope {
					continue
				}
				m, merr := s.MetaExact(q)
				if merr != nil {
					continue
				}
				b, gerr := s.Get(q)
				if gerr != nil {
					return "", "", nil, gerr
				}
				put(runEntry{qualified: q, name: n, kind: m.Kind, data: b})
			}
		}
	} else if os.Getenv("SEC_HUB_KEY") == "" {
		return "", "", nil, oerr
	}
	if hubURL() != "" && env != "" {
		m, herr := hubFetch(project, env)
		switch {
		case herr != nil && os.Getenv("SEC_HUB_KEY") != "":
			return "", "", nil, herr // CI pulling from the hub must not run with half its secrets
		case herr != nil:
			fmt.Fprintf(os.Stderr, "sec: hub not reachable (%v) — using the local vault\n", herr)
		default:
			for n, v := range m {
				if store.ValidName(n) != nil {
					continue
				}
				e := runEntry{qualified: store.QualifiedName(store.Scope(project, env), n), name: n, data: []byte(v)}
				if kind, data, ok := decodeBundle(v); ok {
					e.kind, e.data = kind, data
				}
				put(e)
			}
		}
	}
	for _, n := range order {
		entries = append(entries, byName[n])
	}
	if len(entries) == 0 {
		return "", "", nil, fmt.Errorf("nothing stored for %s — sec import .env, or sec ls --project %s", store.Scope(project, env), project)
	}
	return project, env, entries, nil
}

const filesDirPrefix = "sec-files-"

// filesBase is where --files folders go: RAM (/dev/shm) on Linux when it is
// there, else the per-user temp folder (macOS $TMPDIR, Windows %TEMP%).
func filesBase() string {
	if runtime.GOOS == "linux" {
		if st, err := os.Stat("/dev/shm"); err == nil && st.IsDir() {
			if f, err := os.CreateTemp("/dev/shm", ".sec-probe-"); err == nil {
				f.Close()
				os.Remove(f.Name())
				return "/dev/shm"
			}
		}
	}
	return os.TempDir()
}

// makeFilesDir writes one file per secret (a folder secret as a folder) into
// a new private folder and returns it. The caller removes it.
func makeFilesDir(entries []runEntry) (string, error) {
	base := filesBase()
	sweepFilesDirs(base)
	dir, err := os.MkdirTemp(base, fmt.Sprintf("%s%d-", filesDirPrefix, os.Getpid()))
	if err != nil {
		return "", err
	}
	os.Chmod(dir, 0o700)
	for _, e := range entries {
		p := filepath.Join(dir, e.name)
		kind := e.kind
		if kind == "" {
			kind = bundle.KindFile
		}
		if err := bundle.Write(p, kind, e.data, 0o600); err != nil {
			os.RemoveAll(dir)
			return "", fmt.Errorf("--files: %s: %w", e.name, err)
		}
	}
	return dir, nil
}

// sweepFilesDirs removes --files folders left by a sec that was killed before
// it could clean up (SIGKILL, power loss): the pid in the name is gone.
func sweepFilesDirs(base string) {
	ents, err := os.ReadDir(base)
	if err != nil {
		return
	}
	for _, e := range ents {
		rest, ok := strings.CutPrefix(e.Name(), filesDirPrefix)
		if !ok || !e.IsDir() {
			continue
		}
		pidStr, _, ok := strings.Cut(rest, "-")
		pid, err := strconv.Atoi(pidStr)
		if !ok || err != nil || pid == os.Getpid() || execx.ProcessAlive(pid) {
			continue
		}
		os.RemoveAll(filepath.Join(base, e.Name())) // someone else's fails on permissions: fine
	}
}
