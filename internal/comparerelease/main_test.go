package main

import (
	"archive/tar"
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// TestMain lets the test binary stand in for the working tree's command:
// with GNARKSPECT_COMPARE_FAKE set it answers like the release in
// TestCallsFile, except on the arguments that test makes it differ on.
func TestMain(m *testing.M) {
	if os.Getenv("GNARKSPECT_COMPARE_FAKE") == "" {
		os.Exit(m.Run())
	}
	args := os.Args[1:]
	if len(args) == 1 && args[0] == "bytes" {
		// Another byte that is not UTF-8 than the release's.
		fmt.Print("x\xfey\n")
		os.Exit(0)
	}
	fmt.Printf("release %v\n", args)
	switch {
	case len(args) == 2 && args[0] == "differs":
		fmt.Fprintln(os.Stderr, "a line the release does not print")
		os.Exit(len(args) + 1)
	case len(args) == 1 && args[0] == "writes":
		if err := os.WriteFile("written", nil, 0o644); err != nil {
			panic(err)
		}
	case len(args) == 1 && args[0] == "mkdir":
		if err := os.Mkdir("made", 0o755); err != nil {
			panic(err)
		}
	case len(args) == 1 && args[0] == "chmod":
		if err := os.Chmod("go.mod", 0o600); err != nil {
			panic(err)
		}
	}
	os.Exit(len(args))
}

// released is a package main that has what cmd/gnarkspect of a release has
// for the comparison: a run of that signature, and tests that call it.
const released = `package main

import (
	"fmt"
	"io"
	"os"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 1 && args[0] == "bytes" {
		fmt.Fprint(stdout, "x\xffy\n")
		return 0
	}
	fmt.Fprintf(stdout, "release %v\n", args)
	return len(args)
}
`

const releasedTest = `package main

import (
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestCalls(t *testing.T) {
	t.Run("same", func(t *testing.T) {
		if code := run([]string{"same"}, io.Discard, io.Discard); code != 1 {
			t.Errorf("exit status %d", code)
		}
	})
	t.Run("differs", func(t *testing.T) { run([]string{"differs", "x y"}, io.Discard, io.Discard) })
	t.Run("writes", func(t *testing.T) { run([]string{"writes"}, io.Discard, io.Discard) })
	t.Run("bytes", func(t *testing.T) { run([]string{"bytes"}, io.Discard, io.Discard) })
	t.Run("mkdir", func(t *testing.T) { run([]string{"mkdir"}, io.Discard, io.Discard) })
	t.Run("chmod", func(t *testing.T) { run([]string{"chmod"}, io.Discard, io.Discard) })
}

func TestParallel(t *testing.T) {
	for _, name := range []string{"p1", "p2", "p3", "p4"} {
		name := name
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			run([]string{"parallel", name}, io.Discard, io.Discard)
		})
	}
}

func TestNone(t *testing.T) {}

// TestLink makes a call in a directory that PWD names by a link to it.
func TestLink(t *testing.T) {
	base := t.TempDir()
	dir, link := filepath.Join(base, "dir"), filepath.Join(base, "link")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	pwd, set := os.LookupEnv("PWD")
	defer func() {
		os.Chdir(wd)
		if set {
			os.Setenv("PWD", pwd)
		} else {
			os.Unsetenv("PWD")
		}
	}()
	if err := os.Chdir(link); err != nil {
		t.Fatal(err)
	}
	os.Setenv("PWD", link)
	run([]string{"writes"}, io.Discard, io.Discard)
}

func Example_run() {
	run([]string{"example"}, os.Stdout, io.Discard)
	// Output:
	// release [example]
}
`

func res(code int, stdout, stderr string) result {
	return result{Code: code, Stdout: []byte(stdout), Stderr: []byte(stderr)}
}

// textRecord is a record with its output as text, for comparing records whatever
// an empty output was read as.
type textRecord struct {
	Call              int
	Args              []string
	Release, Checkout compared
	Changed           []string
	Error             string
}

func textRecords(recs []record) []textRecord {
	var out []textRecord
	for _, r := range recs {
		out = append(out, textRecord{r.Call, r.Args, comparable(r.Release), comparable(r.Checkout), r.Changed, r.Error})
	}
	return out
}

func write(t *testing.T, name, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestAddCalls(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "main.go"), released)
	if err := addCalls(dir); err != nil {
		t.Fatal(err)
	}
	src, err := os.ReadFile(filepath.Join(dir, "main.go"))
	if err != nil {
		t.Fatal(err)
	}
	if want := strings.Replace(released, runFunc, renamed, 1); string(src) != want || want == released {
		t.Errorf("main.go is\n%s", src)
	}
	if calls, err := os.ReadFile(filepath.Join(dir, callsFile)); err != nil || !bytes.Equal(calls, callsTest) {
		t.Errorf("the calls file: %v", err)
	}

	for _, n := range []int{0, 2} {
		dir := t.TempDir()
		src := strings.Replace(released, runFunc, "\n", 1) + strings.Repeat(runFunc+"\treturn 0\n}\n", n)
		write(t, filepath.Join(dir, "main.go"), src)
		err := addCalls(dir)
		if want := fmt.Sprintf("%d times", n); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("with run %d times: error %v, want one that says %q", n, err, want)
		}
		if _, err := os.Stat(filepath.Join(dir, callsFile)); err == nil {
			t.Errorf("with run %d times the calls file was written", n)
		}
	}
}

// TestCallsFile runs the calls file the way the tool does, on a stand-in for
// a release, with this test binary as the working tree's command.
func TestCallsFile(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("no go command")
	}
	dir := t.TempDir()
	write(t, filepath.Join(dir, "go.mod"), "module example.org/released\n\ngo 1.19\n")
	write(t, filepath.Join(dir, "main.go"), released)
	write(t, filepath.Join(dir, "main_test.go"), releasedTest)
	if err := addCalls(dir); err != nil {
		t.Fatal(err)
	}
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GNARKSPECT_COMPARE_FAKE", "1")
	records := filepath.Join(t.TempDir(), "calls.jsonl")
	c, err := newComparison(&runner{running: map[*exec.Cmd]bool{}}, t.TempDir(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	tested, err := c.goTest(dir, ".", bin, records)
	if err != nil {
		t.Fatal(err)
	}
	if !tested.passed {
		var b strings.Builder
		tested.explain(&b)
		t.Fatalf("the tests of the stand-in failed:\n%s", b.String())
	}
	recs, err := readRecords(records)
	if err != nil {
		t.Fatal(err)
	}
	want := []record{
		{Call: 1, Args: []string{"same"},
			Release:  res(1, "release [same]\n", ""),
			Checkout: res(1, "release [same]\n", "")},
		{Call: 2, Args: []string{"differs", "x y"},
			Release:  res(2, "release [differs x y]\n", ""),
			Checkout: res(3, "release [differs x y]\n", "a line the release does not print\n")},
		{Call: 3, Args: []string{"writes"},
			Release:  res(1, "release [writes]\n", ""),
			Checkout: res(1, "release [writes]\n", ""),
			Changed:  []string{"written"}},
		{Call: 4, Args: []string{"bytes"},
			Release:  res(0, "x\xffy\n", ""),
			Checkout: res(0, "x\xfey\n", "")},
		{Call: 5, Args: []string{"mkdir"},
			Release:  res(1, "release [mkdir]\n", ""),
			Checkout: res(1, "release [mkdir]\n", ""),
			Changed:  []string{"made"}},
		{Call: 6, Args: []string{"chmod"},
			Release:  res(1, "release [chmod]\n", ""),
			Checkout: res(1, "release [chmod]\n", ""),
			Changed:  []string{"go.mod"}},
	}
	if len(recs) != 12 {
		t.Fatalf("%d records, want 12:\n%+v", len(recs), textRecords(recs))
	}
	if got := textRecords(recs[:6]); !reflect.DeepEqual(got, textRecords(want)) {
		t.Errorf("records\n%+v\nwant\n%+v", got, textRecords(want))
	}
	for i, name := range []string{"TestCalls/same", "TestCalls/differs", "TestCalls/writes", "TestCalls/bytes", "TestCalls/mkdir", "TestCalls/chmod"} {
		if got := tested.tests[i+1]; got != name {
			t.Errorf("call %d was made by %q, want %q", i+1, got, name)
		}
	}
	// The calls of parallel tests each have a number of their own. Which test
	// a call is named after is not checked: go test -json gives a line of
	// output to the test it saw last.
	parallel := map[string]bool{}
	for i, rec := range recs[6:10] {
		p := textRecords([]record{rec})[0]
		if p.Call != i+7 || len(p.Args) != 2 || p.Args[0] != "parallel" || p.Release != p.Checkout || p.Release.Code != 2 {
			t.Errorf("a call of TestParallel: %+v", p)
		}
		parallel[strings.Join(p.Args, " ")] = true
		if name := tested.tests[p.Call]; !strings.HasPrefix(name, "TestParallel/") {
			t.Errorf("call %d was made by %q, want a subtest of TestParallel", p.Call, name)
		}
	}
	if len(parallel) != 4 {
		t.Errorf("the calls of TestParallel are %v, want one for each of its four subtests", parallel)
	}
	if got, want := textRecords(recs[10:]), textRecords([]record{
		{Call: 11, Args: []string{"writes"},
			Release:  res(1, "release [writes]\n", ""),
			Checkout: res(1, "release [writes]\n", ""),
			Changed:  []string{"written"}},
		{Call: 12, Args: []string{"example"},
			Release:  res(1, "release [example]\n", ""),
			Checkout: res(1, "release [example]\n", "")},
	}); !reflect.DeepEqual(got, want) {
		t.Errorf("the calls of TestLink and Example_run: %+v, want %+v", got, want)
	}
	if got := tested.tests[11]; got != "TestLink" {
		t.Errorf("call 11 was made by %q, want TestLink", got)
	}
	if got := tested.tests[12]; got != "Example_run" {
		t.Errorf("call 12 was made by %q, want Example_run", got)
	}

	var stdout, stderr strings.Builder
	if code := report(&stdout, &stderr, "v1.0.0", recs, tested); code != 1 {
		t.Errorf("report: exit status %d, want 1", code)
	}
	wantOut := `DIFFERS TestCalls/differs: gnarkspect differs "x y"
    exit status 2, and 3 from the working tree
    stderr + a line the release does not print
DIFFERS TestCalls/writes: gnarkspect writes
    files the working tree's command changed: written
DIFFERS TestCalls/bytes: gnarkspect bytes
` + "    stdout - x\xffy\n    stdout + x\xfey\n" + `DIFFERS TestCalls/mkdir: gnarkspect mkdir
    files the working tree's command changed: made
DIFFERS TestCalls/chmod: gnarkspect chmod
    files the working tree's command changed: go.mod
DIFFERS TestLink: gnarkspect writes
    files the working tree's command changed: written
6 of 12 calls the same, made by 4 tests of v1.0.0
`
	if stdout.String() != wantOut || stderr.String() != "" {
		t.Errorf("report printed\n%s\non stderr\n%s\nwant\n%s", stdout.String(), stderr.String(), wantOut)
	}
}

func TestReport(t *testing.T) {
	same := record{Call: 1, Args: []string{"-json", "./..."},
		Release:  res(1, "a\nb\n", ""),
		Checkout: res(1, "a\nb\n", "")}
	differs := record{Call: 2, Args: nil,
		Release:  res(1, "a\nb\nc\n", "e"),
		Checkout: res(1, "a\nB\nc\n", "e\n")}
	notRun := record{Call: 3, Args: []string{"x"}, Error: "fork/exec gnarkspect: no such file"}
	changed := record{Call: 4, Args: []string{"y"}, Changed: []string{"go.mod"}}
	tmpOnly := record{Call: 5, Args: []string{"z"},
		Release:  res(2, "", "../../gnarkspect-3363361678/pkg0/gnarkspect_generated_test.go:252:71: undefined: Missing\n"),
		Checkout: res(2, "", "../../gnarkspect-107120899/pkg0/gnarkspect_generated_test.go:252:71: undefined: Missing\n")}
	named := map[int]string{1: "TestA/one", 2: "TestA/two", 3: "TestB", 4: "TestC/x", 5: "TestD"}

	for _, tc := range []struct {
		name   string
		recs   []record
		passed bool
		code   int
		stdout string
		stderr string
	}{
		{"every call the same", []record{same}, true, 0,
			"1 of 1 calls the same, made by 1 test of v1\n", ""},
		{"a call differs", []record{same, differs}, true, 1,
			"DIFFERS TestA/two: gnarkspect (no arguments)\n" +
				"    stdout - b\n" +
				"    stdout + B\n" +
				"    stderr - e (no newline at the end)\n" +
				"    stderr + e\n" +
				"1 of 2 calls the same, made by 1 test of v1\n", ""},
		{"a call could not be run", []record{same, notRun}, true, 2,
			"NOT RUN TestB: gnarkspect x\n    fork/exec gnarkspect: no such file\n" +
				"1 of 2 calls the same, made by 2 tests of v1\n", ""},
		{"the tests failed", []record{same}, false, 2,
			"1 of 1 calls the same, made by 1 test of v1\n",
			"comparerelease: the tests of v1 failed with the tool's test file added, so the calls cannot be trusted to be theirs\n"},
		{"the tests failed after files changed", []record{same, changed}, false, 1,
			"DIFFERS TestC/x: gnarkspect y\n" +
				"    files the working tree's command changed: go.mod\n" +
				"1 of 2 calls the same, made by 2 tests of v1\n",
			"comparerelease: the tests of v1 failed after the working tree's command changed files\n"},
		{"only the number of the command's temporary directory differs", []record{tmpOnly}, true, 1,
			"DIFFERS TestD: gnarkspect z\n" +
				"    stderr - ../../gnarkspect-3363361678/pkg0/gnarkspect_generated_test.go:252:71: undefined: Missing\n" +
				"    stderr + ../../gnarkspect-107120899/pkg0/gnarkspect_generated_test.go:252:71: undefined: Missing\n" +
				"0 of 1 calls the same, made by 1 test of v1\n", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr strings.Builder
			code := report(&stdout, &stderr, "v1", tc.recs, testRun{tests: named, passed: tc.passed})
			if code != tc.code {
				t.Errorf("exit status %d, want %d", code, tc.code)
			}
			if stdout.String() != tc.stdout {
				t.Errorf("stdout\n%s\nwant\n%s", stdout.String(), tc.stdout)
			}
			if stderr.String() != tc.stderr {
				t.Errorf("stderr\n%s\nwant\n%s", stderr.String(), tc.stderr)
			}
		})
	}
}

// TestTmpdir checks that from the directories a call is made in, as the go
// command sees them, a file in the commands' temporary directory has an
// absolute path shorter than or as short as its relative one, so that the go
// command names it by its absolute path.
func TestTmpdir(t *testing.T) {
	// Resolved, so that no link above tmp makes the relative paths longer.
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, tmp := range []string{
		filepath.Join(base, "a"),
		filepath.Join(base, strings.Repeat("a-longer-name/", 12)),
	} {
		if err := os.MkdirAll(tmp, 0o755); err != nil {
			t.Fatal(err)
		}
		c, err := newComparison(&runner{running: map[*exec.Cmd]bool{}}, tmp, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if got, want := c.env[len(c.env)-1], "TMPDIR="+c.tmpdir; got != want {
			t.Errorf("%s, want %s", got, want)
		}
		file := filepath.Join(c.tmpdir, "gnarkspect-1", "pkg0", "gnarkspect_generated_test.go")
		for _, dir := range []string{
			c.tmpdir,
			filepath.Join(c.tmpdir, "TestRun1"),
			filepath.Join(c.tmpdir, "TestRun1", "001"),
			filepath.Join(c.work, "release", "cmd", "gnarkspect"),
			filepath.Join(c.work, "release"),
		} {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			resolved, err := filepath.EvalSymlinks(dir)
			if err != nil {
				t.Fatal(err)
			}
			if strings.HasPrefix(resolved, c.tmpdir) {
				t.Errorf("%s resolves to %s, under the link", dir, resolved)
			}
			rel, err := filepath.Rel(resolved, file)
			if err != nil {
				t.Fatal(err)
			}
			if len(rel) < len(file) {
				t.Errorf("from %s, %s is shorter than %s", resolved, rel, file)
			}
		}
	}
}

func TestErrWriter(t *testing.T) {
	f, err := os.Create(filepath.Join(t.TempDir(), "out"))
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	w := &errWriter{w: f}
	fmt.Fprintln(w, "a line")
	fmt.Fprintln(w, "another")
	if w.err == nil || !strings.Contains(w.err.Error(), "closed") {
		t.Errorf("err %v, want the first write's error", w.err)
	}
}

func TestCommandEnv(t *testing.T) {
	got := commandEnv([]string{"PATH=/bin", "GOFLAGS=-trimpath", "TMPDIR=/var/tmp", "GOTMPDIR=/x", "GOWORK=/w/go.work",
		"GNARKSPECT_WANT_GNARK=v0.16.0", "GNARKSPECT_COMPARE_BIN=b", "GNARKSPECT_COMPARE_OUT=o", "HOME=/h"}, "/t/tmp")
	want := []string{"PATH=/bin", "HOME=/h", "GOWORK=off", "TMPDIR=/t/tmp"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("commandEnv = %q, want %q", got, want)
	}
}

func TestDiffLines(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want []string
	}{
		{"", "", nil},
		{"a\n", "a\n", nil},
		{"a\nb\nc\n", "a\nc\n", []string{"- b"}},
		{"a\nc\n", "a\nb\nc\nd\n", []string{"+ b", "+ d"}},
		{"x\ny\n", "y\nx\n", []string{"- x", "+ x"}},
		{"a\nb", "a\nb\n", []string{"- b (no newline at the end)", "+ b"}},
		{"", "a\n", []string{"+ a"}},
	} {
		if got := diffLines(tc.a, tc.b); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("diffLines(%q, %q) = %q, want %q", tc.a, tc.b, got, tc.want)
		}
	}

	// A long difference is cut after maxDiffLines lines.
	var b strings.Builder
	printDiff(&b, "stdout", strings.Repeat("a\n", 30), strings.Repeat("b\n", 30))
	lines := strings.Split(strings.TrimSuffix(b.String(), "\n"), "\n")
	if len(lines) != maxDiffLines+1 || lines[maxDiffLines] != "    stdout: and 40 lines more" {
		t.Errorf("printDiff printed %d lines, the last %q", len(lines), lines[len(lines)-1])
	}
}

func TestShowArgs(t *testing.T) {
	got := showArgs([]string{"-allow", "/tmp/a b.txt", "", "-circuit", "&Sum{Terms:make([]frontend.Variable,2)}", "./..."})
	want := `gnarkspect -allow "/tmp/a b.txt" "" -circuit "&Sum{Terms:make([]frontend.Variable,2)}" ./...`
	if got != want {
		t.Errorf("showArgs = %s\nwant      %s", got, want)
	}
}

func TestExtract(t *testing.T) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	entries := []struct {
		h    tar.Header
		body string
	}{
		{tar.Header{Typeflag: tar.TypeXGlobalHeader, Name: "pax_global_header", PAXRecords: map[string]string{"comment": "abc"}}, ""},
		{tar.Header{Typeflag: tar.TypeDir, Name: "cmd/", Mode: 0o775}, ""},
		{tar.Header{Typeflag: tar.TypeReg, Name: "cmd/run.sh", Mode: 0o755}, "#!/bin/sh\n"},
		{tar.Header{Typeflag: tar.TypeReg, Name: "go.mod", Mode: 0o644}, "module m\n"},
		{tar.Header{Typeflag: tar.TypeSymlink, Name: "link", Linkname: "go.mod"}, ""},
	}
	for _, e := range entries {
		e.h.Size = int64(len(e.body))
		if err := tw.WriteHeader(&e.h); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(e.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(t.TempDir(), "release")
	if err := extract(bytes.NewReader(buf.Bytes()), dest); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(filepath.Join(dest, "cmd", "run.sh")); err != nil || info.Mode().Perm() != 0o755 {
		t.Errorf("cmd/run.sh: %v %v", info, err)
	}
	if data, err := os.ReadFile(filepath.Join(dest, "link")); err != nil || string(data) != "module m\n" {
		t.Errorf("link: %q %v", data, err)
	}

	buf.Reset()
	tw = tar.NewWriter(&buf)
	if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: "../outside", Mode: 0o644}); err != nil {
		t.Fatal(err)
	}
	tw.Close()
	if err := extract(bytes.NewReader(buf.Bytes()), filepath.Join(t.TempDir(), "release")); err == nil || !strings.Contains(err.Error(), "outside") {
		t.Errorf("a name outside the archive: error %v", err)
	}
}

func TestCopyFiles(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "go.mod"), "module m\n")
	write(t, filepath.Join(root, "cmd", "x.go"), "package main\n")
	if err := os.Chmod(filepath.Join(root, "cmd", "x.go"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("go.mod", filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "nested"), 0o755); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(t.TempDir(), "checkout")
	names := []string{"go.mod", "cmd/x.go", "link", "deleted.go", "nested/", "go.mod", ""}
	if err := copyFiles(root, dest, names); err != nil {
		t.Fatal(err)
	}
	var got []string
	filepath.Walk(dest, func(path string, info os.FileInfo, err error) error {
		if err == nil && path != dest {
			rel, _ := filepath.Rel(dest, path)
			if info.Mode()&os.ModeSymlink != 0 {
				target, _ := os.Readlink(path)
				got = append(got, filepath.ToSlash(rel)+" -> "+target)
			} else {
				got = append(got, fmt.Sprintf("%s %v", filepath.ToSlash(rel), info.Mode()))
			}
		}
		return err
	})
	want := []string{"cmd drwxr-xr-x", "cmd/x.go -rwxr-xr-x", "go.mod -rw-r--r--", "link -> go.mod"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("copied %q, want %q", got, want)
	}
}

func TestNewestTag(t *testing.T) {
	dir := t.TempDir()
	c, err := newComparison(&runner{running: map[*exec.Cmd]bool{}}, t.TempDir(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	git := func(args ...string) {
		t.Helper()
		args = append([]string{"-c", "user.name=t", "-c", "user.email=t@example.org", "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false"}, args...)
		if _, err := c.output(dir, "git", args...); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := c.newestTag(dir); err == nil {
		t.Error("no repository: no error")
	}
	git("init", "-q")
	git("commit", "-q", "--allow-empty", "-m", "1")
	if _, err := c.newestTag(dir); err == nil || !strings.Contains(err.Error(), "no tag vX.Y.Z is reachable") {
		t.Errorf("no tag: %v", err)
	}
	git("tag", "vnext")
	if _, err := c.newestTag(dir); err == nil || !strings.Contains(err.Error(), "no tag vX.Y.Z is reachable") {
		t.Errorf("only a tag that names no release: %v", err)
	}
	git("tag", "v1.0.0")
	git("tag", "v1.1.0-rc.1")
	git("commit", "-q", "--allow-empty", "-m", "2")
	git("tag", "v1.1.0")
	git("tag", "v1.10.0-rc.1")
	git("tag", "other")
	if tag, err := c.newestTag(dir); err != nil || tag != "v1.10.0-rc.1" {
		t.Errorf("newest tag %q, %v; want v1.10.0-rc.1", tag, err)
	}
	git("tag", "v1.10.0")
	if tag, err := c.newestTag(dir); err != nil || tag != "v1.10.0" {
		t.Errorf("newest tag %q, %v; want v1.10.0", tag, err)
	}
	git("tag", "verified")
	git("tag", "v2")
	git("tag", "v2.0.0.1")
	if tag, err := c.newestTag(dir); err != nil || tag != "v1.10.0" {
		t.Errorf("with tags that name no release: newest tag %q, %v; want v1.10.0", tag, err)
	}
}

func TestArguments(t *testing.T) {
	var stdout, stderr strings.Builder
	if code := compareMain([]string{"v1", "v2"}, &stdout, &stderr); code != 2 || !strings.HasPrefix(stderr.String(), "usage: ") {
		t.Errorf("two arguments: exit status %d, stderr %q", code, stderr.String())
	}
	stderr.Reset()
	if code := compareMain([]string{"-h"}, &stdout, &stderr); code != 0 || !strings.HasPrefix(stderr.String(), "usage: ") {
		t.Errorf("-h: exit status %d, stderr %q", code, stderr.String())
	}
	if stdout.String() != "" {
		t.Errorf("stdout %q", stdout.String())
	}
}
