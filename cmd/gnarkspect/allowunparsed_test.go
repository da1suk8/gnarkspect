package main

import (
	"os"
	"path/filepath"
	"testing"
)

// The module of TestRunAllowPassedUnparsed. The package syntax has no circuit
// of its own, and one of its two test files does not parse: the Define of
// Helper lacks its closing bracket.
const (
	unparsedClean = `package clean

import "github.com/consensys/gnark/frontend"

type Clean struct{ X, Y frontend.Variable }

func (c *Clean) Define(api frontend.API) error {
	api.AssertIsEqual(c.X, c.Y)
	return nil
}
`
	unparsedCleanTest = `package clean

import "github.com/consensys/gnark/frontend"

type fixture struct{ X, Y frontend.Variable }

func (c *fixture) Define(api frontend.API) error {
	api.AssertIsEqual(c.X, c.Y)
	return nil
}
`
	unparsedSyntax = `package syntax

// Twice is not a circuit.
func Twice(n int) int { return 2 * n }
`
	unparsedSyntaxBroken = `package syntax

import "github.com/consensys/gnark/frontend"

type Helper struct{ X, Y frontend.Variable }

func (c *Helper) Define(api frontend.API) error {
	api.AssertIsEqual(c.X, c.Y)
	return nil
`
	unparsedSyntaxRead = `package syntax

import "github.com/consensys/gnark/frontend"

type read struct{ X, Y frontend.Variable }

func (c *read) Define(api frontend.API) error {
	api.AssertIsEqual(c.X, c.Y)
	return nil
}
`
)

// TestPassedOverUnparsed: a file that does not parse has no type for the run,
// and the package is marked as one the run did not read all of.
func TestPassedOverUnparsed(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "syntax.go"), unparsedSyntax)
	write(t, filepath.Join(dir, "broken_test.go"), unparsedSyntaxBroken)
	write(t, filepath.Join(dir, "read_test.go"), unparsedSyntaxRead)

	p := &listedPackage{Dir: dir, ImportPath: "example.org/target/syntax", Name: "syntax",
		GoFiles: []string{"syntax.go"}, TestGoFiles: []string{"broken_test.go", "read_test.go"}}
	passed := passedOver(p)
	if len(passed) != 1 || passed[0].Name != "read" {
		t.Errorf("passedOver = %+v, want the type read alone", passed)
	}
	if !p.unparsed {
		t.Error("a package with a test file that does not parse is not marked")
	}

	p = &listedPackage{Dir: dir, ImportPath: "example.org/target/syntax", Name: "syntax",
		GoFiles: []string{"syntax.go"}, TestGoFiles: []string{"read_test.go"}}
	if passed := passedOver(p); len(passed) != 1 || p.unparsed {
		t.Errorf("without the file that does not parse: %d types, marked %v; want 1, false", len(passed), p.unparsed)
	}
}

// TestAllowPassedUnparsed: an entry about a type that the run does not find
// is not said to match nothing when a file of its package was not read: the
// type may be in that file. An entry that names a type the run did find is
// taken as ever, and so is an entry about a package that was read in full.
func TestAllowPassedUnparsed(t *testing.T) {
	listed := []*listedPackage{{ImportPath: "a", unparsed: true}, {ImportPath: "b"}}
	found := []passedType{
		{Package: "a", Name: "read", Reason: passedTestFile},
		{Package: "b", Name: "helper", Reason: passedTestFile},
	}
	entries := []*allowEntry{
		{pkg: "a", name: "read", passed: true},
		{pkg: "a", name: "Helper", passed: true},
		{pkg: "b", name: "Helper", passed: true},
		// A "skipped" entry is about a circuit, and the package has none.
		{pkg: "a", circuit: "Helper", skip: true, stale: "a has no circuit Helper"},
	}
	allowPassed(entries, listed, found, found, newAccounted())
	if !found[0].allowed || found[1].allowed {
		t.Errorf("allowed = %v, %v; want true, false", found[0].allowed, found[1].allowed)
	}
	for i, want := range []string{"", "", "b has no type Helper that the run passes over", "a has no circuit Helper"} {
		if entries[i].stale != want {
			t.Errorf("entry %d: stale %q, want %q", i, entries[i].stale, want)
		}
	}
	if entries[3].advice != "" {
		t.Errorf("advice for a type the run did not find: %q", entries[3].advice)
	}
}

// TestRunAllowPassedUnparsed: the run reads a test file that does not parse
// without a word, so it does not say that an entry about a type of that
// package matches nothing. The exit status is the one of the run without the
// allow file.
func TestRunAllowPassedUnparsed(t *testing.T) {
	if v := os.Getenv("GNARKSPECT_WANT_GNARK"); v != "" {
		t.Skipf("scripts/test-gnark-versions.sh runs the command on gnark %s itself", v)
	}
	dir := targetModule(t)
	write(t, filepath.Join(dir, "clean", "clean.go"), unparsedClean)
	write(t, filepath.Join(dir, "clean", "clean_test.go"), unparsedCleanTest)
	write(t, filepath.Join(dir, "syntax", "syntax.go"), unparsedSyntax)
	write(t, filepath.Join(dir, "syntax", "broken_test.go"), unparsedSyntaxBroken)
	write(t, filepath.Join(dir, "syntax", "read_test.go"), unparsedSyntaxRead)
	enter(t, dir)

	files := t.TempDir()
	allow := func(name, content string) string {
		file := filepath.Join(files, name)
		write(t, file, content)
		return file
	}
	// Helper is in the file that does not parse, and gone is nowhere: the
	// run cannot tell the two apart. read is in a file that parses.
	both := allow("both.txt", `# example.org/target/syntax
passed over: Helper
passed over: gone
passed over: read
# example.org/target/clean
passed over: fixture
`)
	// A package that was read in full is judged as ever.
	stale := allow("stale.txt", "# example.org/target/syntax\npassed over: Helper\n# example.org/target/clean\npassed over: gone\n")

	runCasesIn(t, dir, []runCase{
		{
			// The file that does not parse is passed over without a word.
			name:       "no allow file",
			args:       []string{"./clean", "./syntax"},
			code:       exitClean,
			stdout:     []string{"== Clean\n", "note: 2 types that have a Define method were passed over", "fixture (", "read ("},
			notStdouts: []string{"Helper"},
		},
		{
			name:       "entries about the package with a file that does not parse",
			args:       []string{"-allow", both, "./clean", "./syntax"},
			code:       exitClean,
			stdout:     []string{"== Clean\n"},
			notStdouts: []string{"note:", "passed over"},
			notStderrs: []string{"both.txt"},
		},
		{
			name:       "a stale entry about the package that was read",
			args:       []string{"-allow", stale, "./clean", "./syntax"},
			code:       exitError,
			stdout:     []string{"note: 2 types that have a Define method were passed over"},
			stderr:     stale + ":4: example.org/target/clean has no type gone that the run passes over; delete the line\n",
			notStderrs: []string{"stale.txt:2:"},
		},
		{
			// Nothing to check is an error, as without the file. The entries
			// about the package get no line under it.
			name:       "the package with a file that does not parse, alone",
			args:       []string{"-allow", both, "./syntax"},
			code:       exitError,
			stderr:     "gnarkspect: no type in example.org/target/syntax has a Define(frontend.API) error method",
			notStdouts: []string{"note:"},
			notStderrs: []string{"both.txt", "note:"},
		},
	})
}
