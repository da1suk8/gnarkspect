package pr

import (
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

// repo makes a git repository in a new directory and returns it. Nothing of
// the machine's git configuration reaches it.
func repo(t *testing.T) string {
	t.Helper()
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	dir := t.TempDir()
	git(t, dir, "init", "-q")
	return dir
}

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	out, err := Git(dir, append([]string{"-c", "user.name=test", "-c", "user.email=test@example.invalid"}, args...)...)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(out)
}

func write(t *testing.T, dir, path, content string) {
	t.Helper()
	full := filepath.Join(dir, filepath.FromSlash(path))
	if err := os.MkdirAll(filepath.Dir(full), 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o666); err != nil {
		t.Fatal(err)
	}
}

func commit(t *testing.T, dir string) string {
	t.Helper()
	git(t, dir, "add", "-A")
	git(t, dir, "commit", "-q", "--allow-empty", "-m", "commit")
	return git(t, dir, "rev-parse", "HEAD")
}

func TestChanged(t *testing.T) {
	dir := repo(t)
	write(t, dir, "kept.go", "package a\n")
	write(t, dir, "a_test.go", "one\ntwo\nthree\n")
	write(t, dir, "gone_test.go", "one\ntwo\n")
	write(t, dir, "moved_test.go", "a line\nanother line\nand a third\n")
	write(t, dir, "testdata/image", "\x00\x01\x02")
	write(t, dir, "testdata/run.sh", "echo\n")
	write(t, dir, "a file with \"quotes\"\tand a tab_test.go", "one\n")
	base := commit(t, dir)

	write(t, dir, "a_test.go", "one\n2\nthree\nfour\n")
	if err := os.Remove(filepath.Join(dir, "gone_test.go")); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(dir, "moved_test.go"), filepath.Join(dir, "moved_to_test.go")); err != nil {
		t.Fatal(err)
	}
	write(t, dir, "testdata/image", "\x00\x01\x03")
	if err := os.Chmod(filepath.Join(dir, "testdata", "run.sh"), 0o777); err != nil {
		t.Fatal(err)
	}
	write(t, dir, "a file with \"quotes\"\tand a tab_test.go", "one\ntwo\n")
	write(t, dir, "new_test.go", "one\ntwo\n")
	head := commit(t, dir)

	got, err := Changed(dir, base, head)
	if err != nil {
		t.Fatal(err)
	}
	want := []File{
		{Path: "a file with \"quotes\"\tand a tab_test.go", Status: 'M', Added: 1},
		{Path: "a_test.go", Status: 'M', Added: 2, Removed: 1},
		{Path: "gone_test.go", Status: 'D', Removed: 2},
		// A rename is a file deleted and a file added.
		{Path: "moved_test.go", Status: 'D', Removed: 3},
		{Path: "moved_to_test.go", Status: 'A', Added: 3},
		{Path: "new_test.go", Status: 'A', Added: 2},
		{Path: "testdata/image", Status: 'M', Removed: -1},
		{Path: "testdata/run.sh", Status: 'M', Mode: true},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Changed:\n got %+v\nwant %+v", got, want)
	}

	if same, err := Changed(dir, head, head); err != nil || len(same) != 0 {
		t.Errorf("Changed of a commit and itself: %v, %v", same, err)
	}
	if _, err := Changed(dir, "no-such-commit", head); err == nil {
		t.Error("Changed with a base that is no commit: no error")
	}

	// An attribute that says a text file is not text, in the repository or
	// in its settings, changes nothing: the lines are counted and the hunk
	// is there. A file that has a NUL byte is still not text.
	write(t, dir, ".gitattributes", "*_test.go -diff\n")
	if err := os.WriteFile(filepath.Join(dir, ".git", "info", "attributes"), []byte("testdata/* -diff\n"), 0o666); err != nil {
		t.Fatal(err)
	}
	write(t, dir, "a_test.go", "one\nskip\n")
	write(t, dir, "testdata/run.sh", "echo again\n")
	write(t, dir, "testdata/image", "\x00\x01\x04")
	next := commit(t, dir)
	got, err = Changed(dir, head, next)
	want = []File{
		{Path: ".gitattributes", Status: 'A', Added: 1},
		{Path: "a_test.go", Status: 'M', Added: 1, Removed: 3},
		{Path: "testdata/image", Status: 'M', Removed: -1},
		{Path: "testdata/run.sh", Status: 'M', Added: 1, Removed: 1},
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("Changed with attributes that say text is not text: %v\n got %+v\nwant %+v", err, got, want)
	}
	if hunks, err := Hunks(dir, head, next, "a_test.go"); err != nil || len(hunks) != 1 || hunks[0].Removed != 3 || hunks[0].Added != 1 {
		t.Errorf("Hunks with an attribute that says text is not text: %+v, %v", hunks, err)
	}
}

func TestHunks(t *testing.T) {
	dir := repo(t)
	var lines []string
	for i := 0; i < 30; i++ {
		lines = append(lines, "line "+strconv.Itoa(i))
	}
	old := strings.Join(lines, "\n") + "\n"
	write(t, dir, "a_test.go", old)
	base := commit(t, dir)
	// One line changed near the top, with a content that looks like a line
	// of a diff, and two lines added at the end.
	lines[1] = "--- a/other"
	write(t, dir, "a_test.go", strings.Join(lines, "\n")+"\n+++ added\n@@ added @@\n")
	head := commit(t, dir)

	hunks, err := Hunks(dir, base, head, "a_test.go")
	if err != nil {
		t.Fatal(err)
	}
	want := []Hunk{
		{Added: 1, Removed: 1, Lines: []string{"@@ -1,5 +1,5 @@", " line 0", "-line 1", "+--- a/other", " line 2", " line 3", " line 4"}},
		{Added: 2, Lines: []string{"@@ -28,3 +28,5 @@ line 26", " line 27", " line 28", " line 29", "++++ added", "+@@ added @@"}},
	}
	if !reflect.DeepEqual(hunks, want) {
		t.Errorf("Hunks:\n got %+v\nwant %+v", hunks, want)
	}

	// A name that git would read as a pattern names that file alone.
	write(t, dir, "*_test.go", "new\n")
	head = commit(t, dir)
	hunks, err = Hunks(dir, base, head, "*_test.go")
	if err != nil || len(hunks) != 1 || hunks[0].Added != 1 {
		t.Errorf("Hunks of a file named *_test.go: %+v, %v", hunks, err)
	}
}

func TestTestInput(t *testing.T) {
	for path, want := range map[string]bool{
		"gnarkspect_test.go":                       true,
		"cmd/gnarkspect/main_test.go":              true,
		"go.mod":                                   true,
		"internal/circuits/circuits.go":            true,
		"example/circuit.go":                       true,
		"example/go.mod":                           true,
		"testdata/a.txt":                           true,
		"internal/evidence/testdata/plonk/go.file": true,
		"gnarkspect.go":                            false,
		"go.sum":                                   false,
		"docs/checks.md":                           false,
		"cmd/gnarkspect/main.go":                   false,
		"internal/circuitsx/a.go":                  false,
		"mytestdata/a.txt":                         false,
		"examples.go":                              false,
		"a_test.go.txt":                            false,
		// A file system may not tell names apart by case.
		"pkg/Testdata/case/b.go": true,
		"Example/circuit.go":     true,
		"Internal/Circuits/c.go": true,
		"a_Test.go":              true,
		"Go.mod":                 true,
	} {
		if got := TestInput(path); got != want {
			t.Errorf("TestInput(%q) = %v, want %v", path, got, want)
		}
	}
}
