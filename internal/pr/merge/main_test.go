package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/da1suk8/gnarkspect/internal/pr"
)

// repo makes a git repository with one commit on the branch "base" and
// returns its directory. The files are path and content in turn.
func repo(t *testing.T, files ...string) string {
	t.Helper()
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	dir := t.TempDir()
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
		if err := os.WriteFile(full, []byte(files[i+1]), 0o666); err != nil {
			t.Fatal(err)
		}
	}
	git(t, dir, "add", "-A")
	git(t, dir, "commit", "-q", "--allow-empty", "-m", "commit")
}

func TestVerdict(t *testing.T) {
	dir := repo(t, "lib.go", "package lib\n", "lib_test.go", "package lib\n\nvar want = 1\n", "CLAUDE.md", "rules\n")
	if got, want := verdict(dir, "base", "HEAD", nil), "author may merge"; got != want {
		t.Errorf("a branch that changes nothing: %s", got)
	}
	commit(t, dir, "lib.go", "package lib\n\nvar x = 1\n")
	if got, want := verdict(dir, "base", "HEAD", nil), "author may merge"; got != want {
		t.Errorf("a branch that changes the library: %s", got)
	}
	commit(t, dir, "more_test.go", "package lib\n")
	if got, want := verdict(dir, "base", "HEAD", nil), "author may merge if they ask for no less: 1 lines added to tests or to what they run on"; got != want {
		t.Errorf("a branch that changes the library and adds a test: %s", got)
	}
	if got, want := verdict(dir, "base", "HEAD", []string{"an exit status differs\nfrom the last release", "a key differs"}),
		"owner: an exit status differs from the last release; a key differs"; got != want {
		t.Errorf("with reasons of another check: %s", got)
	}
	commit(t, dir, "lib_test.go", "package lib\n\nvar want = 1\n\nvar more = 2\n")
	if got, want := verdict(dir, "base", "HEAD", nil), "author may merge if they ask for no less: 3 lines added to tests or to what they run on"; got != want {
		t.Errorf("a branch that adds lines to a test: %s", got)
	}
	// The base moved on after the branch left it: what the base changed
	// since is not the branch's.
	git(t, dir, "checkout", "-q", "base")
	commit(t, dir, "CLAUDE.md", "other rules\n", "lib_test.go", "package lib\n\nvar want = 3\n")
	git(t, dir, "checkout", "-q", "-")
	if got, want := verdict(dir, "base", "HEAD", nil), "author may merge if they ask for no less: 3 lines added to tests or to what they run on"; got != want {
		t.Errorf("after the base moved on: %s", got)
	}
	commit(t, dir, "lib_test.go", "package lib\n\nvar want = 2\n\nvar more = 2\n", "CLAUDE.md", "rules\nand more\n", "a\nb_test.go", "new\n")
	if got, want := verdict(dir, "base", "HEAD", []string{"a key differs"}),
		"owner: 1 lines of an existing test or of what one runs on removed or changed (lib_test.go); touches what judges a change (CLAUDE.md); a key differs"; got != want {
		t.Errorf("a branch that changes a line of a test and a rule: %s", got)
	}
	// An init function or a call that ends the process, added outside the
	// tests, is named for the verifier; one in a test file counts as lines.
	git(t, dir, "checkout", "-q", "-b", "quiet", "base")
	commit(t, dir, "quiet.go", "package lib\n\nimport \"os\"\n\nfunc init() {\n\tif len(os.Args) > 0 {\n\t\tos.Exit(0)\n\t}\n}\n", "lib.go", "package lib\n\nfunc F() int { return 1 }\n")
	if got, want := verdict(dir, "base", "HEAD", nil), "author may merge if they ask for no less: an init function or a call that ends the process added outside the tests (quiet.go)"; got != want {
		t.Errorf("a branch that adds an init outside the tests: %s", got)
	}
	git(t, dir, "checkout", "-q", "-")
	// A change that cannot be read is the owner's.
	for _, c := range [][2]string{{"no-such-branch", "HEAD"}, {"base", "no-such-commit"}} {
		if got := verdict(dir, c[0], c[1], nil); !strings.HasPrefix(got, "owner: the check could not read the change: git merge-base ") || strings.Contains(got, "\n") {
			t.Errorf("verdict(%s, %s): %s", c[0], c[1], got)
		}
	}
	if got := verdict(t.TempDir(), "base", "HEAD", nil); !strings.HasPrefix(got, "owner: the check could not read the change: ") {
		t.Errorf("outside a repository: %s", got)
	}
	// A change whose files git cannot read, here a file that is gone from
	// the repository, though its commit is there.
	commit(t, dir, "lost.go", "package lib\n\nvar lost = 1\n")
	blob := git(t, dir, "rev-parse", "HEAD:lost.go")
	if err := os.Remove(filepath.Join(dir, ".git", "objects", blob[:2], blob[2:])); err != nil {
		t.Fatal(err)
	}
	if got := verdict(dir, "base", "HEAD", nil); !strings.HasPrefix(got, "owner: the check could not read the change: git diff ") || strings.Contains(got, "\n") {
		t.Errorf("with a file git cannot read: %s", got)
	}
}

// What a workflow step gets: the state of the status and its one line.
func TestPublish(t *testing.T) {
	long := "owner: touches what judges a change (" + strings.Repeat("é", 200) + ")"
	// A description holds 140 characters, not bytes.
	fits := "owner: " + strings.Repeat("é", 133)
	for line, want := range map[string]string{
		"author may merge": "state=success\ndescription=author may merge\n",
		"author may merge if they ask for no less: 2 lines added to tests or to what they run on": "state=success\ndescription=author may merge if they ask for no less: 2 lines added to tests or to what they run on\n",
		"owner: a key differs": "state=failure\ndescription=owner: a key differs\n",
		long:                   "state=failure\ndescription=" + string([]rune(long)[:139]) + "…\n",
		fits:                   "state=failure\ndescription=" + fits + "\n",
		fits + "x":             "state=failure\ndescription=" + fits[:len(fits)-len("é")] + "…\n",
		// Only a line the program made starts with the words that let the author merge.
		"owner: author may merge": "state=failure\ndescription=owner: author may merge\n",
	} {
		output, summary := filepath.Join(t.TempDir(), "output"), filepath.Join(t.TempDir(), "summary")
		t.Setenv("GITHUB_OUTPUT", output)
		t.Setenv("GITHUB_STEP_SUMMARY", summary)
		if err := os.WriteFile(output, []byte("earlier=1\n"), 0o666); err != nil {
			t.Fatal(err)
		}
		if err := publish(line); err != nil {
			t.Fatal(err)
		}
		got, _ := os.ReadFile(output)
		said, _ := os.ReadFile(summary)
		if string(got) != "earlier=1\n"+want || string(said) != "who merges: "+line+"\n" {
			t.Errorf("publish(%q):\n got %q and %q\nwant %q", line, got, said, want)
		}
	}
	t.Setenv("GITHUB_OUTPUT", filepath.Join(t.TempDir(), "no-such-directory", "output"))
	if err := publish("author may merge"); err == nil {
		t.Error("publish to a file that cannot be written: no error")
	}
}
