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
	// The module of TestRunAllowPassedUnparsedFound. The package gen has a
	// generic type in a file that parses and the test file that does not,
	// and the package given returns a circuit of that type.
	unparsedGen = `package gen

import "github.com/consensys/gnark/frontend"

type Outer[T any] struct{ X, Y frontend.Variable }

func (c *Outer[T]) Define(api frontend.API) error {
	api.AssertIsEqual(c.X, c.Y)
	return nil
}
`
	unparsedGenBroken = `package gen

import "github.com/consensys/gnark/frontend"

type Helper struct{ X, Y frontend.Variable }

func (c *Helper) Define(api frontend.API) error {
	api.AssertIsEqual(c.X, c.Y)
	return nil
`
	unparsedGivenTest = `package clean

import (
	"example.org/target/gen"
	"github.com/consensys/gnark/frontend"
)

func GnarkspectCircuits() map[string]frontend.Circuit {
	return map[string]frontend.Circuit{"Clean": &Clean{}, "OuterInt": &gen.Outer[int]{}}
}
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
	if !p.unparsed || p.unparsedExternal {
		t.Errorf("a package with a test file that does not parse: marked %v, %v; want true, false", p.unparsed, p.unparsedExternal)
	}

	p = &listedPackage{Dir: dir, ImportPath: "example.org/target/syntax", Name: "syntax",
		GoFiles: []string{"syntax.go"}, TestGoFiles: []string{"read_test.go"}}
	if passed := passedOver(p); len(passed) != 1 || p.unparsed || p.unparsedExternal {
		t.Errorf("without the file that does not parse: %d types, marked %v, %v; want 1, false, false", len(passed), p.unparsed, p.unparsedExternal)
	}

	// The file is one of the external test package: that one is marked, and
	// the package itself was read in full.
	p = &listedPackage{Dir: dir, ImportPath: "example.org/target/syntax", Name: "syntax",
		GoFiles: []string{"syntax.go"}, TestGoFiles: []string{"read_test.go"}, XTestGoFiles: []string{"broken_test.go"}}
	if passed := passedOver(p); len(passed) != 1 || p.unparsed || !p.unparsedExternal {
		t.Errorf("the file in the external test package: %d types, marked %v, %v; want 1, false, true", len(passed), p.unparsed, p.unparsedExternal)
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

// TestAllowPassedUnparsedFound: a type the run found is not in a file of the
// same package that it could not read, so an entry about one that a
// GnarkspectCircuits accounts for matches nothing, file or no file. The
// package and its external test package declare their types apart: a type
// found in one may be in a file of the other as well.
func TestAllowPassedUnparsedFound(t *testing.T) {
	listed := []*listedPackage{
		{ImportPath: "own", unparsed: true},
		{ImportPath: "ext", unparsedExternal: true},
		{ImportPath: "both", unparsed: true, unparsedExternal: true},
	}
	var all, left []passedType
	given := newAccounted()
	for _, p := range listed {
		// Outer is accounted for, and so not among the types left to name.
		all = append(all, passedType{Package: p.ImportPath, Name: "Outer", Reason: passedGeneric})
		given.generic[p.ImportPath] = map[string]bool{"Outer": true}
		// Ext is in the external test package, which nothing accounts for.
		ext := passedType{Package: p.ImportPath, Name: "Ext", Reason: passedExternalTest}
		all, left = append(all, ext), append(left, ext)
	}
	entries := []*allowEntry{
		{pkg: "own", name: "Outer", passed: true},
		{pkg: "own", name: "gone", passed: true},
		{pkg: "ext", name: "Outer", passed: true},
		{pkg: "ext", name: "gone", passed: true},
		{pkg: "both", name: "Outer", passed: true},
		{pkg: "own", name: "Ext", passed: true},
	}
	allowPassed(entries, listed, all, left, given)
	want := []string{
		// Found in the package itself, whose file did not parse.
		"own has no type Outer that the run passes over",
		"",
		// Found in the package itself; the file is of the external test
		// package, which may have an Outer of its own.
		"",
		"",
		"",
		"",
	}
	for i, want := range want {
		if entries[i].stale != want {
			t.Errorf("entry %d: stale %q, want %q", i, entries[i].stale, want)
		}
	}
	if !left[0].allowed || left[1].allowed || left[2].allowed {
		t.Errorf("allowed = %v, %v, %v; want true, false, false", left[0].allowed, left[1].allowed, left[2].allowed)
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

// TestRunAllowPassedUnparsedFound: the run found the generic type in a file
// that parses and knows another package returns a circuit of it, so the
// entry about it matches nothing, as it does when every file parses. The
// entry about the type in the file that does not parse is not judged.
func TestRunAllowPassedUnparsedFound(t *testing.T) {
	if v := os.Getenv("GNARKSPECT_WANT_GNARK"); v != "" {
		t.Skipf("scripts/test-gnark-versions.sh runs the command on gnark %s itself", v)
	}
	dir := targetModule(t)
	write(t, filepath.Join(dir, "clean", "clean.go"), unparsedClean)
	write(t, filepath.Join(dir, "clean", "given_test.go"), unparsedGivenTest)
	write(t, filepath.Join(dir, "gen", "outer.go"), unparsedGen)
	write(t, filepath.Join(dir, "gen", "broken_test.go"), unparsedGenBroken)
	enter(t, dir)

	file := filepath.Join(t.TempDir(), "found.txt")
	write(t, file, "# example.org/target/gen\npassed over: Outer\npassed over: Helper\n")

	runCasesIn(t, dir, []runCase{
		{
			name:       "no allow file",
			args:       []string{"./clean", "./gen"},
			code:       exitClean,
			stdout:     []string{"== Clean\n", "== OuterInt\n"},
			notStdouts: []string{"note:"},
		},
		{
			name:       "an entry about a type the run found and that is accounted for",
			args:       []string{"-allow", file, "./clean", "./gen"},
			code:       exitError,
			stdout:     []string{"== Clean\n", "== OuterInt\n"},
			stderr:     file + ":2: example.org/target/gen has no type Outer that the run passes over; delete the line\n",
			notStdouts: []string{"note:"},
			notStderrs: []string{"found.txt:3:"},
		},
	})
}
