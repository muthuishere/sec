package cli

import (
	"fmt"
	"os"
	"strings"

	"github.com/muthuishere/sec/internal/bundle"
	"github.com/muthuishere/sec/internal/execx"
	"github.com/muthuishere/sec/internal/owner"
	"github.com/muthuishere/sec/internal/place"
	"github.com/muthuishere/sec/internal/store"
	"github.com/muthuishere/sec/internal/tmpl"
)

func init() {
	register("exec", "run a command/script with {{NAME}} placeholders filled; output scrubbed", cmdExec)
	register("run", "run a command with secrets as env vars (named, or the whole project@env with no names; --files also as files); output scrubbed", cmdRun)
	register("render", "fill a template file with secrets → 0600 output; placement recorded", cmdRender)
}

func cmdExec(args []string) error {
	fs := flags("exec")
	file := fs.String("f", "", "script/template file to render and execute (args after -- are passed to it)")
	unsafe := fs.Bool("allow-output-only", false, "owner-only: allow echo/cat/env style commands")
	rest, err := parse(fs, args)
	if err != nil {
		return err
	}
	if *unsafe {
		if err := requireOwner("--allow-output-only"); err != nil {
			return err
		}
	}
	s, err := openForUse()
	if err != nil {
		return err
	}
	ag := owner.Agent()
	if *file != "" {
		body, err := os.ReadFile(*file)
		if err != nil {
			return err
		}
		names := tmpl.NamesIn(append([]string{string(body)}, rest...)...)
		vals, err := s.Resolve(names)
		if err != nil {
			return err
		}
		filledArgs, err := execx.FillArgv(rest, vals)
		if err != nil {
			return err
		}
		s.Audit("exec.file", ag, names, map[string]string{"file": *file})
		code, err := execx.RunScript(*file, filledArgs, vals)
		if err != nil {
			return err
		}
		if code != 0 {
			return exitCode(code)
		}
		return nil
	}
	if err := execx.CheckArgv(rest, *unsafe); err != nil {
		return err
	}
	names := tmpl.NamesIn(rest...)
	if len(names) == 0 {
		return fmt.Errorf("no {{NAME}} placeholders in the command — nothing to fill (use `sec run` for env injection)")
	}
	vals, err := s.Resolve(names)
	if err != nil {
		return err
	}
	argv, err := execx.FillArgv(rest, vals)
	if err != nil {
		return err
	}
	s.Audit("exec", ag, names, map[string]string{"cmd": redactTemplate(strings.Join(rest, " "))})
	code, err := execx.Run(argv, nil, vals)
	if err != nil {
		return err
	}
	if code != 0 {
		return exitCode(code)
	}
	return nil
}

// redactTemplate keeps the audit line short and free of anything that is not
// the template the caller wrote (placeholders are names, so safe).
func redactTemplate(s string) string {
	if len(s) > 300 {
		return s[:300] + "…"
	}
	return s
}

func cmdRun(args []string) error {
	// no flag package: the spec is positional and the command follows it.
	// --files is the one flag, and only before the spec.
	files := false
	for len(args) > 0 && args[0] == "--files" {
		files, args = true, args[1:]
	}
	if len(args) >= 1 && args[0] == "--" {
		return runProject(args[1:], files)
	}
	rest := args
	if len(rest) >= 2 && rest[1] == "--" {
		rest = append(rest[:1:1], rest[2:]...)
	}
	if len(rest) < 2 {
		return fmt.Errorf("usage: sec run NAME[,NAME2][=ENVVAR] -- CMD args…\n       sec run [--files] -- CMD args…   every secret of this repo's project@env")
	}
	cmd := rest[1:]
	env := map[string]string{} // ENVVAR -> secret name
	var names []string
	for _, spec := range splitList(rest[0]) {
		n, v, ok := strings.Cut(spec, "=")
		if !ok {
			v = store.BareName(n) // reqsume@production:DB_PW → $DB_PW
		}
		env[v] = n
		names = append(names, n)
	}
	s, err := openForUse()
	if err != nil {
		return err
	}
	vals, err := s.Resolve(names)
	if err != nil {
		return err
	}
	extra := map[string]string{}
	for v, n := range env {
		extra[v] = vals[n]
	}
	var entries []runEntry
	if files {
		for _, n := range names {
			e := runEntry{qualified: n, name: store.BareName(n), data: []byte(vals[n])}
			if m, merr := s.Meta(n); merr == nil {
				e.kind = m.Kind
			}
			entries = append(entries, e)
		}
	}
	return runWith(s, names, cmd, extra, vals, entries, files, nil)
}

// runProject is `sec run [--files] -- CMD`: every secret of the current
// project@env, values as env vars, files and folders only in --files.
func runProject(cmd []string, files bool) error {
	if len(cmd) == 0 {
		return fmt.Errorf("usage: sec run [--files] -- CMD args…")
	}
	project, env, entries, err := projectEntries()
	if err != nil {
		return err
	}
	extra, vals := map[string]string{}, map[string]string{}
	var names, skipped []string
	for _, e := range entries {
		names = append(names, e.qualified)
		if e.kind == "" || (files && e.kind != bundle.KindDir) {
			vals[e.qualified] = string(e.data) // scrub what the program was given (a file's text too; a folder's tarball never prints)
		}
		if e.kind == "" {
			extra[e.name] = string(e.data)
		} else if !files {
			skipped = append(skipped, e.name)
		}
	}
	if len(skipped) > 0 {
		fmt.Fprintf(os.Stderr, "sec: %s are files/folders — add --files to get them as $SEC_FILES/NAME\n", strings.Join(skipped, ", "))
	}
	s, _ := open()
	if s == nil {
		s = store.OverlayOnly()
	}
	return runWith(s, names, cmd, extra, vals, entries, files, map[string]string{"scope": store.Scope(project, env)})
}

// runWith runs cmd with the env vars, and with --files a private folder of
// one file per secret ($SEC_FILES) that is removed when cmd exits — also on
// Ctrl-C or SIGTERM, because execx.Run waits for the child.
func runWith(s *store.Store, names, cmd []string, extra, vals map[string]string, entries []runEntry, files bool, audit map[string]string) error {
	if audit == nil {
		audit = map[string]string{}
	}
	audit["cmd"] = redactTemplate(strings.Join(cmd, " "))
	if files {
		audit["files"] = "yes"
	}
	if err := execx.CheckClipboard(cmd); err != nil {
		return err
	}
	if files {
		dir, err := makeFilesDir(entries)
		if err != nil {
			return err
		}
		defer os.RemoveAll(dir)
		extra["SEC_FILES"] = dir
	}
	s.Audit("run", owner.Agent(), names, audit)
	code, err := execx.Run(cmd, extra, vals)
	if err != nil {
		return err
	}
	if code != 0 {
		return exitCode(code)
	}
	return nil
}

func cmdRender(args []string) error {
	fs := flags("render")
	out := fs.String("out", "", "output path (0600)")
	rest, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(rest) != 1 || *out == "" {
		return fmt.Errorf("usage: sec render TEMPLATE --out FILE")
	}
	s, err := open()
	if err != nil {
		return err
	}
	body, err := os.ReadFile(rest[0])
	if err != nil {
		return err
	}
	names := tmpl.Names(string(body))
	if len(names) == 0 {
		return fmt.Errorf("no {{NAME}} placeholders in %s", rest[0])
	}
	if err := place.Render(rest[0], *out, s.Resolve); err != nil {
		return err
	}
	for _, n := range names {
		m, err := s.Meta(n)
		if err != nil {
			continue
		}
		m.AddPlacement(store.Placement{Type: "render", Template: rest[0], Path: *out})
		s.SaveMeta(m)
	}
	s.Audit("render", owner.Agent(), names, map[string]string{"template": rest[0], "out": *out})
	fmt.Printf("✓ rendered %s → %s (0600; %d secret(s), placement recorded)\n", rest[0], *out, len(names))
	return nil
}
