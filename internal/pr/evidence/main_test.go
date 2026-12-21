package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/da1suk8/gnarkspect/internal/pr"
)

// name stands for anything the private check prints that is not a number: a
// project, a module, a path, a finding.
const name = "SOMEBODYS-PROJECT"

// Every sentence privateLine can write, as a pattern. None has a place for
// a text of the document.
var privateSentence = regexp.MustCompile(`^Private check: exit status -?\d+, (and its result could not be read\.|` +
	`\d+ of \d+ lines passed(, \d+ slow lines not run)?(, one line weak with [0-9.e+]+ mutations tried where [0-9.e+]+ is usual)*\. ` +
	`(The lines ran now\.|Whether the lines ran now or are a reused answer could not be read\.|` +
	`A reused answer: nothing ran now, and these are the lines of the run that finished at \d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.))$`)

func TestPrivateLine(t *testing.T) {
	for _, c := range []struct {
		document string
		code     int
		want     string
	}{
		{`{"ok": true, "passed": 5, "failed": 0, "skipped_slow": 2, "weak": [], "reused": false,
			"gnarkspect": {"commit": "` + name + `"}, "data": "/` + name + `", "results": [{"repo": "` + name + `", "module": "` + name + `", "what": "` + name + `"}]}`,
			0, "Private check: exit status 0, 5 of 5 lines passed, 2 slow lines not run. The lines ran now."},
		{`{"ok": true, "passed": 7, "failed": 0, "skipped_slow": 0, "weak": [],
			"reused": {"run": "/` + name + `", "finished": "2026-12-19 03:10:22", "lines": "all", "note": "` + name + `"}}`,
			0, "Private check: exit status 0, 7 of 7 lines passed. A reused answer: nothing ran now, and these are the lines of the run that finished at 2026-12-19 03:10:22."},
		{`{"ok": false, "passed": 3, "failed": 2, "reused": false, "results": [{"repo": "` + name + `", "ok": false}]}`,
			1, "Private check: exit status 1, 3 of 5 lines passed. The lines ran now."},
		// A document that passed with a line that failed, or with no line at all.
		{`{"ok": true, "passed": 3, "failed": 2, "reused": false}`, 0, "Private check: exit status 0, 3 of 5 lines passed. The lines ran now."},
		{`{"ok": true, "passed": 0, "failed": 0, "reused": false}`, 0, "Private check: exit status 0, 0 of 0 lines passed. The lines ran now."},
		// A document that says the opposite of the exit status, or counts below nothing.
		{`{"passed": 5, "failed": 0, "reused": false}`, 0, "Private check: exit status 0, and its result could not be read."},
		{`{"ok": false, "passed": 5, "failed": 0, "reused": false}`, 0, "Private check: exit status 0, and its result could not be read."},
		{`{"ok": true, "passed": 5, "failed": 0, "reused": false}`, 1, "Private check: exit status 1, and its result could not be read."},
		{`{"ok": "` + name + `", "passed": 5, "failed": 0, "reused": false}`, 0, "Private check: exit status 0, and its result could not be read."},
		{`{"ok": true, "passed": -1, "failed": 0, "reused": false}`, 0, "Private check: exit status 0, and its result could not be read."},
		{`{"ok": true, "passed": 5, "failed": -5, "reused": false}`, 0, "Private check: exit status 0, and its result could not be read."},
		{`{"ok": true, "passed": 5, "failed": 0, "skipped_slow": -2, "reused": false}`, 0, "Private check: exit status 0, and its result could not be read."},
		{`{"passed": 5, "failed": 0, "reused": false}`, 1, "Private check: exit status 1, 5 of 5 lines passed. The lines ran now."},
		{`{"ok": true, "passed": 5, "failed": 0, "reused": false,
			"weak": [{"repo": "` + name + `", "module": "` + name + `", "mutations": 30, "usual": 60.5}, {"mutations": 1473, "usual": 1950}]}`,
			0, "Private check: exit status 0, 5 of 5 lines passed, one line weak with 30 mutations tried where 60.5 is usual, one line weak with 1473 mutations tried where 1950 is usual. The lines ran now."},
		// A name where a time or a number belongs, and a document that is
		// not the one expected.
		{`{"ok": true, "passed": 5, "failed": 0, "reused": {"finished": "` + name + `"}}`,
			0, "Private check: exit status 0, 5 of 5 lines passed. Whether the lines ran now or are a reused answer could not be read."},
		{`{"ok": true, "passed": 5, "failed": 0, "reused": "` + name + `"}`,
			0, "Private check: exit status 0, 5 of 5 lines passed. Whether the lines ran now or are a reused answer could not be read."},
		{`{"ok": true, "passed": 5, "failed": 0}`,
			0, "Private check: exit status 0, 5 of 5 lines passed. Whether the lines ran now or are a reused answer could not be read."},
		{`{"ok": true, "passed": "` + name + `", "failed": 0, "reused": false}`, 0, "Private check: exit status 0, and its result could not be read."},
		{`{"ok": true, "passed": 5, "failed": 0, "skipped_slow": "` + name + `"}`, 0, "Private check: exit status 0, and its result could not be read."},
		{`{"ok": true, "passed": 5, "failed": 0, "weak": [{"mutations": "` + name + `"}]}`, 0, "Private check: exit status 0, and its result could not be read."},
		{`{"ok": true, "passed": 5, "failed": 0, "weak": ["` + name + `"]}`, 0, "Private check: exit status 0, and its result could not be read."},
		{`{"ok": false, "error": "` + name + `"}`, 2, "Private check: exit status 2, and its result could not be read."},
		{`{"` + name + `": 5, "ok": true, "passed": 5}`, 0, "Private check: exit status 0, and its result could not be read."},
		{name + ` {"ok": true, "passed": 5, "failed": 0}`, 0, "Private check: exit status 0, and its result could not be read."},
		{`{"ok": true, "passed": 5, "failed": 0} ` + name, 0, "Private check: exit status 0, and its result could not be read."},
		{``, -1, "Private check: exit status -1, and its result could not be read."},
	} {
		got, passed := privateLine([]byte(c.document), c.code)
		// Passed: the exit status is 0 and the document counts a line that passed and none that failed.
		if got != c.want || passed != (c.code == 0 && strings.Contains(c.want, " lines passed") && !strings.Contains(c.want, " 3 of 5 ") && !strings.Contains(c.want, " 0 of 0 ")) {
			t.Errorf("privateLine(%s, %d):\n got %s, passed %v\nwant %s", c.document, c.code, got, passed, c.want)
		}
		if strings.Contains(got, name) || !privateSentence.MatchString(got) {
			t.Errorf("privateLine(%s, %d) is not one of its sentences: %s", c.document, c.code, got)
		}
	}
}

// repo makes a git repository with one commit on the branch "base" and
// returns its directory. The files are path and content in turn.
func repo(t *testing.T, files ...string) string {
	t.Helper()
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	// evidence makes no block with flags for the go command, which may be
	// in the environment or in the file of go env -w.
	t.Setenv("GOFLAGS", "")
	t.Setenv("GOENV", "off")
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	was, checkouts := exports, t.TempDir()
	exports = func() string { return checkouts }
	t.Cleanup(func() { exports = was })
	git(t, dir, "init", "-q")
	commit(t, dir, files...)
	git(t, dir, "branch", "base")
	return dir
}

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	out, err := pr.Git(dir, append([]string{"-c", "user.name=test", "-c", "user.email=test@example.invalid"}, args...)...)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(out)
}

func commit(t *testing.T, dir string, files ...string) {
	t.Helper()
	for i := 0; i < len(files); i += 2 {
		full := filepath.Join(dir, filepath.FromSlash(files[i]))
		if err := os.MkdirAll(filepath.Dir(full), 0o777); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(files[i+1]), 0o777); err != nil {
			t.Fatal(err)
		}
	}
	git(t, dir, "add", "-A")
	git(t, dir, "commit", "-q", "--allow-empty", "-m", "commit")
}

// timeless is a block with every time a command took written as N.
func timeless(block string) string {
	return regexp.MustCompile(`(, |It took )\d+ s\b`).ReplaceAllString(block, "${1}N s")
}

// with runs the test with other commands in place of the checks.
func with(t *testing.T, commands ...string) {
	t.Helper()
	was := checks
	checks = commands
	t.Cleanup(func() { checks = was })
}

const (
	otherGnarkScript = "#!/bin/sh\necho \"=== gnark $1\"\necho \"all passed: $1 example unsupported\"\n"
	// A private check that names a project on both of its outputs.
	privateScript = "#!/bin/sh\necho 'PASS " + name + "' >&2\necho '{\"ok\": true, \"passed\": 5, \"failed\": 0, \"skipped_slow\": 2, \"weak\": [], \"reused\": false, \"data\": \"" + name + "\"}'\n"
)

func TestEvidence(t *testing.T) {
	dir := repo(t, "lib.go", "package lib\n", "lib_test.go", "package lib\n\nvar want = 1\n", "scripts/test-gnark-versions.sh", otherGnarkScript)
	commit(t, dir, "lib.go", "package lib\n\nvar x = 1\n", "lib_test.go", "package lib\n\nvar want = 2\n",
		"more_test.go", "package lib\n", "private.sh", privateScript)
	with(t, "echo built", `printf 'ok  \texample.org/lib\t0.5s\n'`, "true")

	block, ok, err := evidence(dir, "base", "./private.sh")
	if err != nil || !ok {
		t.Fatalf("evidence: ok %v, err %v\n%s", ok, err, block)
	}
	if strings.Contains(block, name) {
		t.Errorf("the block has a name the private check printed:\n%s", block)
	}
	block = timeless(block)
	head, tree, base := git(t, dir, "rev-parse", "HEAD"), git(t, dir, "rev-parse", "HEAD^{tree}"), git(t, dir, "rev-parse", "base")
	for _, want := range []string{
		begin + "\n## Evidence\n\nCommit `" + head + "`, tree `" + tree + "`, go",
		"Compared with `base` at `" + base + "`:\n\n```text\n lib.go ",
		" 4 files changed, 7 insertions(+), 1 deletion(-)\n```\n",
		"\n`echo built`: exit status 0, N s\n\n```text\nbuilt\n```\n",
		"\n`printf 'ok  \\texample.org/lib\\t0.5s\\n'`: exit status 0, N s\n\n```text\nok  \texample.org/lib\t0.5s\n```\n",
		"\n`true`: exit status 0, N s\n\n`scripts/test-gnark-versions.sh v0.16.0`: exit status 0, N s\n\n```text\n=== gnark v0.16.0\nall passed: v0.16.0 example unsupported\n```\n",
		"\nPrivate check: exit status 0, 5 of 5 lines passed, 2 slow lines not run. The lines ran now. It took N s.\n",
		"\nNot run:\n\n- `scripts/test-gnark-versions.sh` for every supported gnark: CI runs it for the commit, one job for each release.\n\n## Existing tests\n",
		"`go.mod`), the branch changes 1 files: 1 lines removed or changed, 1 added.\n\n`lib_test.go`: 1 lines removed or changed, 1 added.\n\n" +
			"```diff\n@@ -1,3 +1,3 @@\n package lib\n \n-var want = 1\n+var want = 2\n```\n\nNew files: `more_test.go` (1 lines).\n" + end + "\n",
	} {
		if !strings.Contains(block, want) {
			t.Errorf("the block does not have\n%s\n\nthe block:\n%s", want, block)
		}
	}

	// A check that fails is in the block with its status, and the answer is no.
	with(t, "echo 'FAIL example.org/lib' >&2; exit 3")
	block, ok, err = evidence(dir, "base", "")
	if block = timeless(block); err != nil || ok || !strings.Contains(block, "exit 3`: exit status 3, N s\n\n```text\nFAIL example.org/lib\n```\n") ||
		!strings.Contains(block, "\n- the private check: no command is in `GNARKSPECT_PRIVATE_CHECK`.\n") {
		t.Errorf("evidence with a failing check: ok %v, err %v\n%s", ok, err, block)
	}
	// So is a private check that fails or cannot be started.
	with(t, "true")
	for command, want := range map[string]string{
		"echo " + name + "; echo " + name + " >&2; exit 1": "\nPrivate check: exit status 1, and its result could not be read. It took N s.\n",
		"./no-such-file": "\nPrivate check: exit status 127, and its result could not be read. It took N s.\n",
	} {
		block, ok, err = evidence(dir, "base", command)
		if block = timeless(block); err != nil || ok || !strings.Contains(block, want) || strings.Contains(block, name) {
			t.Errorf("evidence with the private check %q: ok %v, err %v\n%s", command, ok, err, block)
		}
	}

	// The block is of the commit, so a tree that is not the commit gets none.
	if err := os.WriteFile(filepath.Join(dir, "untracked.go"), nil, 0o666); err != nil {
		t.Fatal(err)
	}
	if block, _, err = evidence(dir, "base", ""); err == nil || block != "" || !strings.Contains(err.Error(), "?? untracked.go") {
		t.Errorf("evidence on a tree with an untracked file: err %v\n%s", err, block)
	}
	if err := os.Remove(filepath.Join(dir, "untracked.go")); err != nil {
		t.Fatal(err)
	}
	// The script that starts long checks in turn is the base's. A commit
	// that adds one runs its checks directly.
	waits := "#!/bin/sh\necho 'in-turn: waiting for: " + name + "' >&2\nsleep 1\necho 'in-turn: running after 1 s' >&2\nexec \"$@\"\n"
	commit(t, dir, turns, waits)
	with(t, "echo built")
	if block, ok, err = evidence(dir, "base", ""); err != nil || !ok || strings.Contains(block, "waiting its turn") {
		t.Errorf("evidence with the script that starts long checks in turn in the commit alone: ok %v, err %v\n%s", ok, err, block)
	}
	// Once the base has it, the other gnark starts through it and the
	// others do not, what the script says while it waits is not quoted (it
	// names other people's checks), and a commit that changes it to pass
	// every check changes nothing.
	git(t, dir, "branch", "-f", "base", "HEAD")
	commit(t, dir, turns, "#!/bin/sh\nexit 0\n", "scripts/test-gnark-versions.sh", "#!/bin/sh\necho 'FAIL v0.16.0' >&2\nexit 1\n")
	block, ok, err = evidence(dir, "base", "")
	if err != nil || ok || strings.Contains(block, name) || strings.Contains(block, "in-turn:") ||
		!regexp.MustCompile("\n`scripts/test-gnark-versions.sh v0.16.0`: exit status 1, \\d+ s, after 1 s waiting its turn in `scripts/in-turn.pl` of the base\n\n```text\nFAIL v0.16.0\n```\n").MatchString(block) ||
		!regexp.MustCompile("\n`echo built`: exit status 0, \\d+ s\n").MatchString(block) {
		t.Errorf("evidence with the script that starts long checks in turn in the base: ok %v, err %v\n%s", ok, err, block)
	}
	// A script that does not wait says nothing, and the wait is 0 s.
	commit(t, dir, turns, "#!/bin/sh\nexec \"$@\"\n", "scripts/test-gnark-versions.sh", otherGnarkScript)
	git(t, dir, "branch", "-f", "base", "HEAD")
	if block, ok, err = evidence(dir, "base", ""); err != nil || !ok || !strings.Contains(block, " s, after 0 s waiting its turn in `scripts/in-turn.pl` of the base\n") {
		t.Errorf("evidence with a script that does not wait: ok %v, err %v\n%s", ok, err, block)
	}
	// A script of the base that cannot be run is not run.
	if err := os.Chmod(filepath.Join(dir, filepath.FromSlash(turns)), 0o666); err != nil {
		t.Fatal(err)
	}
	commit(t, dir)
	git(t, dir, "branch", "-f", "base", "HEAD")
	if block, ok, err = evidence(dir, "base", ""); err != nil || !ok || strings.Contains(block, "waiting its turn") {
		t.Errorf("evidence with a script that cannot be run in the base: ok %v, err %v\n%s", ok, err, block)
	}
	// The variables that the tests and scripts of the repository read are
	// not given to the checks; those of the script that starts long checks
	// in turn are.
	t.Setenv("GNARKSPECT_WANT_GNARK", "v0.9.0")
	t.Setenv("GNARKSPECT_TURN_DIR", "turns")
	with(t, `test -z "${GNARKSPECT_WANT_GNARK+set}" && test "$GNARKSPECT_TURN_DIR" = turns`)
	if block, ok, err = evidence(dir, "base", ""); err != nil || !ok {
		t.Errorf("evidence with GNARKSPECT_WANT_GNARK and GNARKSPECT_TURN_DIR set: ok %v, err %v\n%s", ok, err, block)
	}
	// The checks read the files of the commit, in a directory of their own:
	// not a file that git ignores, nor one that it was told to skip. What a
	// check leaves there is gone at the next run.
	commit(t, dir, ".gitignore", "ignored.go\n")
	git(t, dir, "update-index", "--skip-worktree", "lib.go")
	for file, content := range map[string]string{"ignored.go": "package lib\n", "lib.go": "package other\n"} {
		if err := os.WriteFile(filepath.Join(dir, file), []byte(content), 0o666); err != nil {
			t.Fatal(err)
		}
	}
	with(t, "test ! -e ignored.go && grep -q 'var x = 1' lib.go && test ! -e left.go && echo package lib > left.go")
	for run := 1; run <= 2; run++ {
		if block, ok, err = evidence(dir, "base", ""); err != nil || !ok {
			t.Errorf("evidence on a checkout with an ignored and a skipped file, run %d: ok %v, err %v\n%s", run, ok, err, block)
		}
	}
	// Nor a file that git was told to skip in that directory.
	head = git(t, dir, "rev-parse", "HEAD")
	checkout, err := export(dir, head)
	if err != nil {
		t.Fatal(err)
	}
	git(t, checkout, "update-index", "--skip-worktree", "lib.go")
	if err := os.WriteFile(filepath.Join(checkout, "lib.go"), []byte("package other\n"), 0o666); err != nil {
		t.Fatal(err)
	}
	with(t, "grep -q 'var x = 1' lib.go")
	if block, ok, err = evidence(dir, "base", ""); err != nil || !ok {
		t.Errorf("evidence after a file was changed and skipped where the checks run: ok %v, err %v\n%s", ok, err, block)
	}
	// A file of the commit changed there, or another commit checked out
	// there, while the checks ran: no block.
	for _, command := range []string{"echo left > lib_test.go", "rm lib.go", "git checkout -q --detach HEAD^"} {
		with(t, command)
		if block, _, err = evidence(dir, "base", ""); err == nil || block != "" || !strings.Contains(err.Error(), "while the checks ran") {
			t.Errorf("evidence with the check %q: err %v\n%s", command, err, block)
		}
	}
	with(t, "true")
	if block, _, err = evidence(dir, "no-such-branch", ""); err == nil || block != "" {
		t.Errorf("evidence against a base that does not exist: err %v\n%s", err, block)
	}
	// A link of the commit that leads out of the directory the checks run
	// in: they would read a file that is not in the commit. No block. A link
	// that stays inside is a file like any other.
	link := filepath.Join(dir, "extra_test.go")
	with(t, "true")
	for _, target := range []string{filepath.Join(t.TempDir(), "passing_test.go"), "../passing_test.go", "lib.go"} {
		os.Remove(link)
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		commit(t, dir)
		block, ok, err = evidence(dir, "base", "")
		if inside := target == "lib.go"; inside && (err != nil || !ok) || !inside && (err == nil || block != "" || !strings.Contains(err.Error(), "a link of the commit leads out of it")) {
			t.Errorf("evidence with a link to %s: ok %v, err %v\n%s", target, ok, err, block)
		}
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	commit(t, dir)
	// A filter in the settings of the repository that changes a file on its
	// way out of git: the checks would not read the bytes of the commit,
	// and git status says nothing of it. No block.
	attributes := filepath.Join(dir, ".git", "info", "attributes")
	git(t, dir, "config", "filter.f.smudge", "sed s/2/1/")
	git(t, dir, "config", "filter.f.clean", "sed s/1/2/")
	if err := os.WriteFile(attributes, []byte("filtered.go filter=f\n"), 0o666); err != nil {
		t.Fatal(err)
	}
	commit(t, dir, "filtered.go", "package lib\n\nvar y = 2\n")
	with(t, "true")
	if block, _, err = evidence(dir, "base", ""); err == nil || block != "" || !strings.Contains(err.Error(), "does not hold the files") {
		t.Errorf("evidence with a filter that changes a file on its way out: err %v\n%s", err, block)
	}
	git(t, dir, "config", "--remove-section", "filter.f")
	if err := os.Remove(attributes); err != nil {
		t.Fatal(err)
	}
	if block, ok, err = evidence(dir, "base", ""); err != nil || !ok {
		t.Errorf("evidence once the filter is gone: ok %v, err %v\n%s", ok, err, block)
	}
	// Flags for the go command that the block would not show: no block.
	t.Setenv("GOFLAGS", "-skip=TestThree")
	if block, _, err = evidence(dir, "base", ""); err == nil || block != "" || !strings.Contains(err.Error(), "GOFLAGS") {
		t.Errorf("evidence with GOFLAGS set: err %v\n%s", err, block)
	}
}

// The command's exit status: 0 when the checks passed and the block in the
// file is the one printed, 1 when a check failed or the blocks differ, 2
// when no block could be made, and then before any check ran when the file
// cannot be read.
func TestRun(t *testing.T) {
	dir := repo(t, "lib.go", "package lib\n", "scripts/test-gnark-versions.sh", otherGnarkScript)
	commit(t, dir, "lib.go", "package lib\n\nvar x = 1\n")
	marker := filepath.Join(t.TempDir(), "ran")
	with(t, "echo ran >> "+marker)
	saved, missing := filepath.Join(t.TempDir(), "description.md"), filepath.Join(t.TempDir(), "no-such-file.md")
	var out, errs strings.Builder
	exit := func(args ...string) int {
		t.Helper()
		out.Reset()
		errs.Reset()
		return run(dir, args, &out, &errs)
	}
	if code := exit("-base", "base"); code != 0 || !strings.HasSuffix(out.String(), end+"\n") {
		t.Fatalf("run: exit status %d\n%s\n%s", code, out.String(), errs.String())
	}
	block := out.String()
	if err := os.WriteFile(saved, []byte("Before.\n\n"+block+"\nAfter.\n"), 0o666); err != nil {
		t.Fatal(err)
	}
	if code := exit("-base", "base", "-against", saved); code != 0 || !strings.Contains(errs.String(), "evidence: 0 lines differ") {
		t.Errorf("run against the same block: exit status %d\n%s", code, errs.String())
	}
	if err := os.WriteFile(saved, []byte(strings.Replace(block, "exit status 0", "exit status 1", 1)), 0o666); err != nil {
		t.Fatal(err)
	}
	if code := exit("-base", "base", "-against", saved); code != 1 || !strings.Contains(errs.String(), "evidence: 2 lines differ") {
		t.Errorf("run against a block that says otherwise: exit status %d\n%s", code, errs.String())
	}
	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}
	if code := exit("-base", "base", "-against", missing); code != 2 || out.String() != "" {
		t.Errorf("run against a file that does not exist: exit status %d\n%s", code, out.String())
	}
	if _, err := os.Stat(marker); err == nil {
		t.Error("run against a file that does not exist ran the checks")
	}
	for _, args := range [][]string{{"-base", "no-such-branch"}, {"-no-such-flag"}} {
		if code := exit(args...); code != 2 || out.String() != "" {
			t.Errorf("run %q: exit status %d\n%s", args, code, out.String())
		}
	}
	with(t, "false")
	if code := exit("-base", "base"); code != 1 || !strings.Contains(out.String(), "`false`: exit status 1") {
		t.Errorf("run with a check that fails: exit status %d\n%s", code, out.String())
	}
}

// A branch that changes only documentation and instructions is not run on
// another gnark, and the block says so.
func TestEvidenceDocsOnly(t *testing.T) {
	dir := repo(t, "lib.go", "package lib\n", "README.md", "one\n")
	commit(t, dir, "README.md", "two\n", "docs/command.md", "new\n", ".claude/skills/verify/SKILL.md", "new\n", ".github/workflows/test.yml", "new\n")
	with(t, "true")
	block, ok, err := evidence(dir, "base", "")
	if err != nil || !ok || strings.Contains(block, "`"+otherGnark+"`: exit status") ||
		!strings.Contains(block, "\n- `"+otherGnark+"`: the branch changes only documentation and instructions.\n") ||
		!strings.Contains(block, "`go.mod`), the branch changes no file.\n"+end+"\n") {
		t.Errorf("evidence of a branch that changes only documentation: ok %v, err %v\n%s", ok, err, block)
	}
	// One file that is neither, and the check runs: here it does not exist.
	commit(t, dir, "scripts/other.sh", "new\n")
	block, ok, err = evidence(dir, "base", "")
	if block = timeless(block); err != nil || ok || !strings.Contains(block, "\n`"+otherGnark+"`: exit status 127, N s\n") {
		t.Errorf("evidence of a branch that changes a script: ok %v, err %v\n%s", ok, err, block)
	}
	// A branch that changes nothing is not a branch that changes only documentation.
	git(t, dir, "branch", "-f", "base")
	if block, _, err = evidence(dir, "base", ""); err != nil || !strings.Contains(timeless(block), "\n`"+otherGnark+"`: exit status 127, N s\n") {
		t.Errorf("evidence of a branch that changes nothing: err %v\n%s", err, block)
	}
}

// What the section says of each kind of change to a test that is on the base.
func TestExisting(t *testing.T) {
	var lines []string
	for i := 0; i < 30; i++ {
		lines = append(lines, "line "+strconv.Itoa(i)+"\n")
	}
	long := strings.Join(lines, "")
	lines[1] = "```\n"
	dir := repo(t, "a_test.go", long, "gone_test.go", "one\ntwo\n", "testdata/image", "\x00\x01", "testdata/run.sh", "echo\n",
		"testdata/blob", "\x00\x03", "testdata/empty", "",
		"example/circuit.go", "package example\n", "internal/circuits/c.go", "package circuits\n", "go.mod", "module m\n", "lib.go", "package lib\n")
	for _, gone := range []string{"gone_test.go", "testdata/blob", "testdata/empty"} {
		if err := os.Remove(filepath.Join(dir, gone)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(filepath.Join(dir, "testdata", "run.sh"), 0o644); err != nil {
		t.Fatal(err)
	}
	// A changed line that holds a fence, and further down lines that are only added.
	commit(t, dir, "a_test.go", strings.Join(lines, "")+"added\nadded\n", "testdata/image", "\x00\x02",
		"example/circuit.go", "package example\n\nvar x = 1\n", "internal/circuits/new.go", "package circuits\n", "go.mod", "module n\n", "lib.go", "package lib\n\nvar y = 1\n")
	files, err := pr.Changed(dir, "base", "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	got, err := existing(dir, "base", "HEAD", files)
	want := "## Existing tests\n\nOf the tests on the base and of what they run on (`*_test.go`, `internal/circuits/`, `testdata/`, `example/`, `go.mod`), " +
		"the branch changes 8 files: 4 lines removed or changed, 6 added.\n" +
		"\n`a_test.go`: 1 lines removed or changed, 3 added.\n\n````diff\n@@ -1,5 +1,5 @@\n line 0\n-line 1\n+```\n line 2\n line 3\n line 4\n" +
		"@@ -28,3 +28,5 @@ line 26\n line 27\n line 28\n line 29\n+added\n+added\n````\n" +
		"\n`example/circuit.go`: 0 lines removed or changed, 2 added.\n\n```diff\n@@ -1 +1,3 @@\n package example\n+\n+var x = 1\n```\n" +
		"\n`go.mod`: 1 lines removed or changed, 1 added.\n\n```diff\n@@ -1 +1 @@\n-module m\n+module n\n```\n" +
		"\n`gone_test.go`: deleted, 2 lines.\n\n```diff\n@@ -1,2 +0,0 @@\n-one\n-two\n```\n" +
		"\n`testdata/blob`: deleted, and it was not text.\n" +
		"\n`testdata/empty`: deleted, 0 lines.\n" +
		"\n`testdata/image`: its type changed or it is not text.\n" +
		"\n`testdata/run.sh`: its mode changed.\n" +
		"\nNew files: `internal/circuits/new.go` (1 lines).\n"
	if err != nil || got != want {
		t.Errorf("existing: err %v\n got %s\nwant %s", err, got, want)
	}
}

func TestDifferences(t *testing.T) {
	printed := begin + "\n## Evidence\n\nCommit `abc`, tree `def`, go1.25.1 darwin/arm64.\n\n`go test ./...`: exit status 0, 83 s\n\n```text\n" +
		"ok  \tgithub.com/da1suk8/gnarkspect\t12.345s\nok  \tgithub.com/da1suk8/gnarkspect/cmd/gnarkspect\t64.2s\n" +
		"ok  \tcmd/gnarkspect on a module pinning gnark v0.16.0\n```\n\n" +
		"Private check: exit status 0, 5 of 5 lines passed, 2 slow lines not run. The lines ran now. It took 190 s.\n\n" +
		"## Existing tests\n\n```diff\n-ok  \twas expected\t1s\n+ok  \tis expected\t2s\n+\twant: \"`go test ./...`: exit status 1, 500 s\n```\n" + end + "\n"
	// The same block as a description has it after a second run on the same
	// commit: other times, cached packages, a reused answer, the line ends of
	// a form, and text around the block.
	pasted := strings.NewReplacer("83 s", "311 s", "12.345s", "(cached)", "64.2s", "113.512s", "The lines ran now. It took 190 s.",
		"A reused answer: nothing ran now, and these are the lines of the run that finished at 2026-12-19 03:10:22. It took 1 s.").Replace(printed)
	pasted = "## What changes\n\nSomething, in 5 s.\n\n" + strings.ReplaceAll(pasted, "\n", "\r\n") + "\r\n## Not checked\r\n\r\nNothing.\r\n"
	if diff := differences(pasted, printed); len(diff) != 0 {
		t.Errorf("differences of a block and its second run: %q", diff)
	}
	for _, c := range []struct{ was, is, want string }{
		{"exit status 0, 311 s", "exit status 1, 311 s", "pasted:      `go test ./...`: exit status 1"},
		{"5 of 5 lines passed", "4 of 5 lines passed", "pasted:      Private check: exit status 0, 4 of 5 lines passed"},
		// Of the line of the private check, only what the program writes is left out.
		{", 2 slow lines not run", "", "printed now: Private check: exit status 0, 5 of 5 lines passed, 2 slow lines not run"},
		{"A reused answer: nothing ran now, and these are the lines of the run that finished at 2026-12-19 03:10:22. It took 1 s.", "All seven lines ran on a quiet machine.",
			"pasted:      Private check: exit status 0, 5 of 5 lines passed, 2 slow lines not run. All seven lines ran on a quiet machine."},
		{"finished at 2026-12-19 03:10:22.", "finished at 2026-12-19 03:10:22, on " + name + ".", "pasted:      Private check: exit status 0, 5 of 5 lines passed, 2 slow lines not run. A reused answer"},
		{"It took 1 s.", "It took 1 s. Every mutation was rejected.", "Every mutation was rejected."},
		{"Commit `abc`", "Commit `abd`", "pasted:      Commit `abd`, tree `def`, go1.25.1 darwin/arm64."},
		{"ok  \tgithub.com/da1suk8/gnarkspect\t(cached)", "FAIL\tgithub.com/da1suk8/gnarkspect\t12.345s", "pasted:      FAIL\tgithub.com/da1suk8/gnarkspect"},
		{"+ok  \tis expected\t2s", "+ok  \tis expected\t3s", "pasted:      +ok  \tis expected\t3s"},
		// A hunk of an existing test is compared as it is, times and all.
		{"exit status 1, 500 s", "exit status 1, 5 s", "pasted:      +\twant: \"`go test ./...`: exit status 1, 5 s"},
		{"-ok  \twas expected\t1s\r\n", "", "printed now: -ok  \twas expected\t1s"},
		// Of a line of a command only the times are left out.
		{"`go test ./...`: exit status 0, 311 s", "`go test ./...`: exit status 0, 300 s, after 11 s waiting its turn in `scripts/in-turn.pl` of the base",
			"pasted:      `go test ./...`: exit status 0, after  s waiting its turn in `scripts/in-turn.pl` of the base"},
		// On a line of a package only the time is left out.
		{"ok  \tgithub.com/da1suk8/gnarkspect/cmd/gnarkspect\t113.512s", "ok  \tgithub.com/da1suk8/gnarkspect/cmd/gnarkspect\t113.512s [no tests to run]",
			"pasted:      ok  \tgithub.com/da1suk8/gnarkspect/cmd/gnarkspect\t113.512s [no tests to run]"},
		{"ok  \tcmd/gnarkspect on a module pinning gnark v0.16.0", "ok  \tcmd/gnarkspect on a module pinning gnark v0.9.0",
			"pasted:      ok  \tcmd/gnarkspect on a module pinning gnark v0.9.0"},
		// The same lines in another order.
		{"ok  \tcmd/gnarkspect on a module pinning gnark v0.16.0\r\n```\r\n", "```\r\nok  \tcmd/gnarkspect on a module pinning gnark v0.16.0\r\n",
			"pasted:      the lines of the block printed now, in another order"},
		{"## Existing tests\r\n", "## Existing tests\r\n\r\nNone changed.\r\n", "pasted:      None changed."},
	} {
		edited := strings.Replace(pasted, c.was, c.is, 1)
		diff := strings.Join(differences(edited, printed), "\n")
		if edited == pasted || !strings.Contains(diff, c.want) {
			t.Errorf("differences after %q became %q in the description: %q", c.was, c.is, diff)
		}
	}
	// A check that waited for its turn in one run and not in the other.
	waitedPrinted := strings.Replace(printed, "exit status 0, 83 s", "exit status 0, 83 s, after 0 s waiting its turn in `scripts/in-turn.pl` of the base", 1)
	waitedPasted := strings.Replace(pasted, "exit status 0, 311 s", "exit status 0, 200 s, after 111 s waiting its turn in `scripts/in-turn.pl` of the base", 1)
	if diff := differences(waitedPasted, waitedPrinted); len(diff) != 0 {
		t.Errorf("differences of a block and a run that waited for its turn: %q", diff)
	}
	// A line of the private check that was weak in one run and not in the other.
	weak := strings.Replace(pasted, "2 slow lines not run.", "2 slow lines not run, one line weak with 38 mutations tried where 56.5 is usual.", 1)
	if diff := differences(weak, printed); weak == pasted || len(diff) != 0 {
		t.Errorf("differences of a block and a run that was weak: %q", diff)
	}
	// A command that printed the line a block ends with does not end the
	// block: what comes after it is compared too.
	quoted := strings.Replace(printed, "ok  \tgithub.com/da1suk8/gnarkspect\t12.345s\n", end+"\n", 1)
	if diff := differences(strings.Replace(quoted, "+ok  \tis expected", "+ok  \twas expected", 1), quoted); len(diff) != 2 {
		t.Errorf("differences after a line that ends a block: %q", diff)
	}
	// Two blocks in a description are not the one printed now.
	if diff := differences(printed+printed, printed); len(diff) == 0 {
		t.Error("differences of a description with two blocks and one block: none")
	}
	for _, text := range []string{"", "## Evidence\n\nTyped by hand.\n", strings.Replace(pasted, begin, "<!-- evidence -->", 1), strings.Replace(pasted, end, "", 1) + end[:5]} {
		if diff := differences(text, printed); len(diff) == 0 {
			t.Errorf("differences of %q and a block: none", text)
		}
	}
}

func TestFencedAndTail(t *testing.T) {
	if got, want := fenced("diff", "+a ```` in a line\n ```"), "`````diff\n+a ```` in a line\n ```\n`````"; got != want {
		t.Errorf("fenced: got %q, want %q", got, want)
	}
	if got, want := tail("one\n\ntwo  \r\n\t\ngo: downloading example.org/m v1.0.0\nthree\n\n", 2), "two\nthree"; got != want {
		t.Errorf("tail: got %q, want %q", got, want)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		t.Skip(err)
	}
	if got, want := clean(home+"/src/checkout/a.go:1 and "+home+"/go/pkg/mod", home+"/src/checkout"), "./a.go:1 and ~/go/pkg/mod"; got != want {
		t.Errorf("clean: got %q, want %q", got, want)
	}
}

// The commands are the build of the verify skill's "Doctor" and the first
// four rows of its table, in that order and nothing else, so that the skill
// and the block cannot come to say different things.
func TestChecksAreTheSkills(t *testing.T) {
	skill, err := os.ReadFile(filepath.Join("..", "..", "..", ".claude", "skills", "verify", "SKILL.md"))
	if err != nil {
		t.Fatal(err)
	}
	var named []string
	if doctor := regexp.MustCompile("(?s)\n## Doctor\n\n```bash\n(.*?)\n```\n").FindSubmatch(skill); doctor != nil {
		parts := strings.Split(string(doctor[1]), " && ")
		named = append(named, parts[len(parts)-1])
	}
	// "| check | `command` | time | when |", with "\|" for a bar in the command.
	for _, row := range strings.Split(string(skill), "\n") {
		cells := strings.Split(strings.ReplaceAll(row, `\|`, "\x00"), "|")
		if len(cells) == 6 && strings.HasPrefix(strings.TrimSpace(cells[2]), "`") && len(named) < 5 {
			named = append(named, strings.ReplaceAll(strings.Trim(strings.TrimSpace(cells[2]), "`"), "\x00", "|"))
		}
	}
	if got, want := strings.Join(named, "\n"), strings.Join(append(append([]string{}, checks...), otherGnark), "\n"); got != want {
		t.Errorf("the verify skill names\n%s\nand the program runs\n%s", got, want)
	}
}
