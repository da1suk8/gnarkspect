package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// The external test package of a package is the files of its directory that
// say "package name_test". The sources below are packages with one, written
// with PKG where the name of the package goes.

// extOuter is a package with one circuit, which leaves Unused out.
const extOuter = `package PKG

import "github.com/consensys/gnark/frontend"

type Outer struct {
	X      frontend.Variable
	Y      frontend.Variable ` + "`" + `gnark:",public"` + "`" + `
	Unused frontend.Variable
}

func (c *Outer) Define(api frontend.API) error {
	api.AssertIsEqual(c.X, c.Y)
	return nil
}
`

// extWrapper is its external test package: a circuit of the tests that holds
// an Outer and leaves Loose out, and no function.
const extWrapper = `package PKG_test

import (
	"testing"

	"github.com/consensys/gnark/frontend"

	"example.org/target/PKG"
)

type wrapper struct {
	In    frontend.Variable
	Loose frontend.Variable
	Inner PKG.Outer
}

func (c *wrapper) Define(api frontend.API) error {
	api.AssertIsEqual(c.In, 1)
	return c.Inner.Define(api)
}

func TestNothing(t *testing.T) {}
`

// extWrapperFunc gives that circuit to the command.
const extWrapperFunc = `package PKG_test

import "github.com/consensys/gnark/frontend"

func GnarkspectCircuits() map[string]frontend.Circuit {
	return map[string]frontend.Circuit{"wrapper": &wrapper{}}
}
`

// extPlain is a circuit with no finding, and a function that gives it: for a
// directory named like the external test package of the one beside it.
const extPlain = `package PKG

import "github.com/consensys/gnark/frontend"

type Plain struct {
	X frontend.Variable
	Y frontend.Variable ` + "`" + `gnark:",public"` + "`" + `
}

func (c *Plain) Define(api frontend.API) error {
	api.AssertIsEqual(c.X, c.Y)
	return nil
}
`

const extPlainFunc = `package PKG

import "github.com/consensys/gnark/frontend"

func GnarkspectCircuits() map[string]frontend.Circuit {
	return map[string]frontend.Circuit{"Plain": &Plain{}}
}
`

// named writes a source with the name of its package filled in.
func named(source, pkg string) string { return strings.ReplaceAll(source, "PKG", pkg) }

// extName is the name a report has for the external test package of a
// package of the test module.
func extName(pkg string) string {
	return "example.org/target/" + pkg + "_test [example.org/target/" + pkg + ".test]"
}

// runOnce runs the command and returns what it printed and its exit status.
func runOnce(t *testing.T, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	var out, err bytes.Buffer
	code = run(args, &out, &err)
	return out.String(), err.String(), code
}

// wantRun fails the test unless a run printed exactly stdout, ended with
// code and, when stderr is not empty, said that on standard error; an empty
// stderr wants nothing there.
func wantRun(t *testing.T, args []string, code int, stdout, stderr string) {
	t.Helper()
	out, err, got := runOnce(t, args...)
	out = apartFromNotGiven(t, out)
	if got != code {
		t.Errorf("gnarkspect %s: exit status %d, want %d", strings.Join(args, " "), got, code)
	}
	if out != stdout {
		t.Errorf("gnarkspect %s printed\n%s\nwant\n%s", strings.Join(args, " "), out, stdout)
	}
	if (stderr == "") != (err == "") || !strings.Contains(err, stderr) {
		t.Errorf("gnarkspect %s said on standard error\n%s\nwant\n%s", strings.Join(args, " "), err, stderr)
	}
}

func TestExternalPath(t *testing.T) {
	// The name the go command has for it in "go list -test": no import path
	// has a space in it, so no package the go command lists is called this.
	if got, want := externalPath("example.org/zk/rec"), "example.org/zk/rec_test [example.org/zk/rec.test]"; got != want {
		t.Errorf("externalPath = %q, want %q", got, want)
	}
	p := &listedPackage{Dir: "d", ImportPath: "example.org/zk/rec", Name: "rec", XTestGoFiles: []string{"x_test.go"}}
	ext := externalTest(p)
	if ext == nil || ext.ImportPath != externalPath(p.ImportPath) || ext.Name != "rec_test" || ext.tests != p || !reflect.DeepEqual(ext.TestGoFiles, p.XTestGoFiles) {
		t.Errorf("externalTest = %+v", ext)
	}
	if externalTest(p) != ext {
		t.Error("externalTest made a second package of the same files")
	}
	if externalTest(&listedPackage{ImportPath: "example.org/zk/plain", Name: "plain"}) != nil {
		t.Error("externalTest made a package of no files")
	}
	if externalTest(ext) != nil {
		t.Error("externalTest made an external test package of an external test package")
	}
}

// What is checked in which package is decided from the files, before any go
// command runs. The external test package is a target when it gives
// circuits, or when the run names circuits of it, and never otherwise.
func TestChooseTargetsExternal(t *testing.T) {
	const (
		circuit = `package p

import "github.com/consensys/gnark/frontend"

type C struct{ X frontend.Variable }

func (c *C) Define(api frontend.API) error { return nil }

func New(n int) *C { return &C{} }
`
		plain     = "package p\n\nfunc One() int { return 1 }\n"
		witnesses = `package p

import "github.com/consensys/gnark/frontend"

func GnarkspectWitnesses() map[string][]frontend.Circuit { return nil }
`
		// The external test package: a type, helpers named like a built-in
		// and like a package, and the two functions.
		xType = `package p_test

import "github.com/consensys/gnark/frontend"

type wrapper struct{ X frontend.Variable }

func (c *wrapper) Define(api frontend.API) error { return nil }

func max(a, b int) int { return a }

const bits = 8
`
		xCircuits = `package p_test

import "github.com/consensys/gnark/frontend"

func GnarkspectCircuits() map[string]frontend.Circuit { return nil }
`
		xWitnesses = `package p_test

import "github.com/consensys/gnark/frontend"

func GnarkspectWitnesses() map[string][]frontend.Circuit { return nil }
`
		xShaped = `package p_test

import "github.com/consensys/gnark/frontend"

func GnarkspectCircuits(n int) map[string]frontend.Circuit { return nil }
`
		atWrongPlace = "example.org/p: GnarkspectWitnesses is declared in package p_test; it has to be in package p itself, in a _test.go file"
	)
	ext := externalPath("example.org/p")
	for _, tc := range []struct {
		name                 string
		files, tests, xtests map[string]string
		args                 []string
		// The targets, each as its package, then "listed" and "witnessed"
		// where it is, then its circuits.
		want []string
		err  string
	}{
		{
			name:   "no function in the external test package",
			files:  map[string]string{"p.go": circuit},
			xtests: map[string]string{"x_test.go": xType},
			want:   []string{"example.org/p C"},
		},
		{
			name:   "GnarkspectCircuits in the external test package",
			files:  map[string]string{"p.go": circuit},
			xtests: map[string]string{"x_test.go": xType, "fn_test.go": xCircuits},
			want:   []string{"example.org/p C", ext + " listed"},
		},
		{
			name:   "in the external test package of a package without circuits",
			files:  map[string]string{"p.go": plain},
			xtests: map[string]string{"x_test.go": xType, "fn_test.go": xCircuits},
			want:   []string{ext + " listed"},
		},
		{
			name:   "one that takes a parameter",
			files:  map[string]string{"p.go": circuit},
			xtests: map[string]string{"fn_test.go": xShaped},
			err:    "fn_test.go:5:1: GnarkspectCircuits has to be declared as func GnarkspectCircuits() map[string]frontend.Circuit",
		},
		{
			name:   "with -mutate, both functions in the external test package",
			files:  map[string]string{"p.go": circuit},
			tests:  map[string]string{"w_test.go": witnesses},
			xtests: map[string]string{"x_test.go": xType, "fn_test.go": xCircuits, "w_test.go": xWitnesses},
			args:   []string{"-mutate"},
			want:   []string{"example.org/p witnessed C", ext + " listed witnessed"},
		},
		{
			name:   "with -mutate, the witnesses of the external test package are not those of the package",
			files:  map[string]string{"p.go": circuit},
			xtests: map[string]string{"x_test.go": xType, "fn_test.go": xCircuits, "w_test.go": xWitnesses},
			args:   []string{"-mutate"},
			want:   []string{"example.org/p C", ext + " listed witnessed"},
		},
		{
			// Witnesses for no circuit: the external test package gives none.
			// The run stops, as it did before that package could give any.
			name:   "with -mutate, GnarkspectWitnesses alone in the external test package",
			files:  map[string]string{"p.go": circuit},
			xtests: map[string]string{"x_test.go": xType, "w_test.go": xWitnesses},
			args:   []string{"-mutate"},
			err:    atWrongPlace,
		},
		{
			// A package without circuits is not looked at for witnesses, and
			// its external test package is not in the run.
			name:   "with -mutate, GnarkspectWitnesses alone beside no circuit",
			files:  map[string]string{"p.go": plain},
			xtests: map[string]string{"w_test.go": xWitnesses},
			args:   []string{"-mutate"},
			err:    "no type in example.org/p has a Define(frontend.API) error method",
		},
		{
			// An expression is compiled in the package, whatever names it
			// uses: max and bits are declared in the external test package,
			// and are a built-in and a package in the package itself.
			name:   "-circuit with names the external test package declares",
			files:  map[string]string{"p.go": circuit},
			xtests: map[string]string{"x_test.go": xType, "fn_test.go": xCircuits},
			args:   []string{"-circuit", "New(max(2, 3))", "-circuit", "New(bits.Len(8))", "-circuit", "wrapper"},
			want:   []string{"example.org/p New(max(2, 3)) New(bits.Len(8)) wrapper"},
		},
		{
			name:   "-circuit and -mutate, witnesses in the package",
			files:  map[string]string{"p.go": circuit},
			tests:  map[string]string{"w_test.go": witnesses},
			xtests: map[string]string{"x_test.go": xType, "fn_test.go": xCircuits, "w_test.go": xWitnesses},
			args:   []string{"-mutate", "-circuit", "C"},
			want:   []string{"example.org/p witnessed C"},
		},
		{
			name:   "-circuit and -mutate, witnesses in the external test package alone",
			files:  map[string]string{"p.go": circuit},
			xtests: map[string]string{"x_test.go": xType, "fn_test.go": xCircuits, "w_test.go": xWitnesses},
			args:   []string{"-mutate", "-circuit", "C"},
			err:    "example.org/p: GnarkspectWitnesses is declared in package p_test, and its witnesses are for the circuits of that package, which -external-circuit names; for a circuit named with -circuit it has to be in package p itself, in a _test.go file",
		},
		{
			name:   "-circuit and -mutate, witnesses in an external test package that gives no circuits",
			files:  map[string]string{"p.go": circuit},
			tests:  map[string]string{"w_test.go": witnesses},
			xtests: map[string]string{"x_test.go": xType, "w_test.go": xWitnesses},
			args:   []string{"-mutate", "-circuit", "C"},
			err:    atWrongPlace,
		},
		{
			name:   "-external-circuit",
			files:  map[string]string{"p.go": circuit},
			xtests: map[string]string{"x_test.go": xType, "fn_test.go": xCircuits},
			args:   []string{"-external-circuit", "wrapper", "-external-circuit", "&wrapper{X: max(1, 2)}"},
			want:   []string{ext + " wrapper &wrapper{X: max(1, 2)}"},
		},
		{
			name:   "-external-circuit and -mutate",
			files:  map[string]string{"p.go": circuit},
			tests:  map[string]string{"w_test.go": witnesses},
			xtests: map[string]string{"x_test.go": xType, "w_test.go": xWitnesses},
			args:   []string{"-mutate", "-external-circuit", "wrapper"},
			want:   []string{ext + " witnessed wrapper"},
		},
		{
			name:  "-external-circuit and -mutate, witnesses in the package alone",
			files: map[string]string{"p.go": circuit},
			tests: map[string]string{"w_test.go": witnesses},
			xtests: map[string]string{
				"x_test.go": xType,
			},
			args: []string{"-mutate", "-external-circuit", "wrapper"},
			err:  "example.org/p: GnarkspectWitnesses is declared in package p, and its witnesses are for the circuits of that package, which -circuit names; for a circuit named with -external-circuit it has to be in package p_test, in a _test.go file of the same directory",
		},
		{
			name:  "-external-circuit, and no external test package",
			files: map[string]string{"p.go": circuit},
			args:  []string{"-external-circuit", "wrapper"},
			err:   "-external-circuit names circuits of the external test package of example.org/p, and that package has none: no _test.go file of its directory says package p_test",
		},
		{
			name:   "-external-circuit, and no Go expression",
			files:  map[string]string{"p.go": circuit},
			xtests: map[string]string{"x_test.go": xType},
			args:   []string{"-external-circuit", "wrapper{"},
			err:    `-external-circuit "wrapper{" is not a Go expression`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := &listedPackage{Dir: t.TempDir(), ImportPath: "example.org/p", Name: "p"}
			for _, group := range []struct {
				files map[string]string
				names *[]string
			}{{tc.files, &p.GoFiles}, {tc.tests, &p.TestGoFiles}, {tc.xtests, &p.XTestGoFiles}} {
				for name, content := range group.files {
					if group.names == &p.XTestGoFiles {
						name = "x" + name
					}
					write(t, filepath.Join(p.Dir, name), content)
					*group.names = append(*group.names, name)
				}
			}
			var stderr bytes.Buffer
			o, err := parseFlags(append(tc.args, "./p"), &stderr)
			if err != nil {
				t.Fatal(err)
			}
			targets, err := chooseTargets([]*listedPackage{p}, 0, o)
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("chooseTargets: %v, want an error with %q", err, tc.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, target := range targets {
				s := target.pkg.ImportPath
				if target.listed {
					s += " listed"
				}
				if target.witnessed {
					s += " witnessed"
				}
				for _, c := range target.circuits {
					s += " " + c.Label
				}
				got = append(got, s)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("targets:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(tc.want, "\n"))
			}
		})
	}
}

// The two flags name circuits of two packages, and a run is of one.
func TestExternalCircuitFlag(t *testing.T) {
	for _, tc := range []struct {
		args []string
		err  string
	}{
		{[]string{"-circuit", "A", "-external-circuit", "b", "./p"}, "-circuit names circuits of a package and -external-circuit circuits of its external test package, which are compiled apart: give them in two runs"},
		{[]string{"-import", "x=example.org/x", "./p"}, "-import x=example.org/x says what a name stands for in a -circuit expression, and there is no -circuit"},
	} {
		var stderr bytes.Buffer
		if _, err := parseFlags(tc.args, &stderr); err == nil || err.Error() != tc.err {
			t.Errorf("parseFlags(%q): %v, want %q", tc.args, err, tc.err)
		}
	}
	var stderr bytes.Buffer
	o, err := parseFlags([]string{"-import", "x=example.org/x", "-external-circuit", "x.New()", "./p"}, &stderr)
	if err != nil || len(o.externals) != 1 || len(o.imports) != 1 {
		t.Errorf("parseFlags with -import and -external-circuit: %+v, %v", o, err)
	}
}

// What a function accounts for is kept by the package it is of, and the
// external test package of a package has a name no directory has: a type of
// one is not taken off because the function of the other gave a circuit of
// that name, or did not answer.
func TestAccountedExternal(t *testing.T) {
	const rec = "example.org/zk/rec"
	wrapper := passedType{Package: rec, PackageName: "rec", Name: "wrapper", Reason: passedExternalTest}
	generic := passedType{Package: rec, PackageName: "rec", Name: "gen", Reason: passedExternalTest, generic: true}
	inTest := passedType{Package: rec, PackageName: "rec", Name: "helper", Reason: passedTestFile}
	all := []passedType{wrapper, generic, inTest}
	names := func(passed []passedType) string {
		var s []string
		for _, t := range passed {
			s = append(s, t.Name)
		}
		return strings.Join(s, " ")
	}
	for _, tc := range []struct {
		name    string
		pkg     string
		res     packageResult
		tested  bool
		unknown string
		left    string
	}{
		{name: "nothing given", left: "wrapper gen helper"},
		{
			// The directory rec_test is a package of its own.
			name: "a directory of that path gives the name",
			pkg:  rec + "_test", res: packageResult{Given: []string{"wrapper", "gen", "helper"}, GivenInTests: []string{"wrapper"}, GivenGeneric: []string{"gen"}},
			left: "wrapper gen helper",
		},
		{name: "a directory of that path did not answer", unknown: rec + "_test", left: "wrapper gen helper"},
		{
			name: "the package itself gives the name",
			pkg:  rec, res: packageResult{Given: []string{"wrapper", "gen"}, GivenInTests: []string{"wrapper"}, GivenGeneric: []string{"gen"}},
			left: "wrapper gen helper",
		},
		{name: "the external test package gives the names", pkg: externalPath(rec), res: packageResult{Given: []string{"wrapper", "gen"}}, left: "helper"},
		{
			name: "the external test package gives circuits of the types",
			pkg:  externalPath(rec), res: packageResult{Given: []string{"a", "b"}, GivenInTests: []string{"wrapper"}, GivenGeneric: []string{"gen"}},
			left: "helper",
		},
		{
			// Under a name of its own, the type of the package's test files
			// is still not the one the external test package declares.
			name: "the external test package gives a name of the package's type",
			pkg:  externalPath(rec), res: packageResult{Given: []string{"helper"}},
			left: "wrapper gen helper",
		},
		{
			name: "the external test package gives a circuit of the package's type",
			pkg:  externalPath(rec), res: packageResult{Given: []string{"h"}, GivenInTested: []string{"helper"}}, tested: true,
			left: "wrapper gen",
		},
		{name: "the external test package did not answer", unknown: externalPath(rec), left: ""},
		{name: "the package did not answer", unknown: rec, left: "wrapper gen"},
	} {
		given := newAccounted()
		if tc.pkg != "" {
			given.add(tc.pkg, &tc.res)
			if tc.tested {
				given.addTested(rec, &tc.res)
			}
		}
		if got := names(notGiven(all, given, map[string]bool{tc.unknown: tc.unknown != ""})); got != tc.left {
			t.Errorf("%s: left %q, want %q", tc.name, got, tc.left)
		}
	}
}

// An entry of the allow file about a type that was passed over is under the
// package the type is listed under, or under the name of that package's
// external test package, which is then the only one it is about. An entry
// under the import path of a directory is about that directory.
func TestAllowPassedExternal(t *testing.T) {
	const rec = "example.org/zk/rec"
	p := &listedPackage{ImportPath: rec, Name: "rec", XTestGoFiles: []string{"x_test.go"}}
	other := &listedPackage{ImportPath: rec + "_test", Name: "rec_test"}
	wrapper := passedType{Package: rec, PackageName: "rec", Name: "wrapper", Reason: passedExternalTest}
	helper := passedType{Package: rec, PackageName: "rec", Name: "wrapper", Reason: passedTestFile}
	for _, tc := range []struct {
		name    string
		pkg     string
		listed  []*listedPackage
		allowed []bool // of wrapper, of helper
		stale   string
	}{
		{name: "under the package", pkg: rec, listed: []*listedPackage{p}, allowed: []bool{true, true}},
		{name: "under the external test package", pkg: externalPath(rec), listed: []*listedPackage{p, externalTest(p)}, allowed: []bool{true, false}},
		{name: "under the external test package, which the run does not check", pkg: externalPath(rec), listed: []*listedPackage{p}, allowed: []bool{false, false}},
		{name: "under a directory that is not in the run", pkg: rec + "_test", listed: []*listedPackage{p}, allowed: []bool{false, false}},
		{
			name: "under a directory that is in the run", pkg: rec + "_test", listed: []*listedPackage{p, other}, allowed: []bool{false, false},
			stale: rec + "_test has no type wrapper that the run passes over",
		},
	} {
		left := []passedType{wrapper, helper}
		e := &allowEntry{line: 1, pkg: tc.pkg, name: "wrapper", passed: true}
		allowPassed([]*allowEntry{e}, tc.listed, left, left, newAccounted())
		if got := []bool{left[0].allowed, left[1].allowed}; !reflect.DeepEqual(got, tc.allowed) {
			t.Errorf("%s: allowed %v, want %v", tc.name, got, tc.allowed)
		}
		if e.stale != tc.stale {
			t.Errorf("%s: stale %q, want %q", tc.name, e.stale, tc.stale)
		}
	}
}

// A finding names a type by the path it has in the test binary, and the
// types of an external test package have the path of a directory there. The
// place of a field is looked for in the package whose findings they are.
func TestSourcesExternal(t *testing.T) {
	dir := t.TempDir()
	const inDirectory = `package rec_test

import "github.com/consensys/gnark/frontend"

type wrapper struct {
	First frontend.Variable
}
`
	const inExternal = `package rec_test

import "github.com/consensys/gnark/frontend"



type wrapper struct {
	First frontend.Variable
}
`
	write(t, filepath.Join(dir, "rec", "rec.go"), "package rec\n")
	write(t, filepath.Join(dir, "rec", "x_test.go"), inExternal)
	write(t, filepath.Join(dir, "rec_test", "c.go"), inDirectory)
	rec := &listedPackage{Dir: filepath.Join(dir, "rec"), ImportPath: "example.org/zk/rec", Name: "rec", GoFiles: []string{"rec.go"}, XTestGoFiles: []string{"x_test.go"}}
	directory := &listedPackage{Dir: filepath.Join(dir, "rec_test"), ImportPath: "example.org/zk/rec_test", Name: "rec_test", GoFiles: []string{"c.go"}}
	steps := []fieldStep{{Pkg: "example.org/zk/rec_test", Type: "wrapper", Field: "First"}}
	line := func(src *sources) int {
		pos, ok := src.position(steps)
		if !ok {
			return 0
		}
		return pos.Line
	}
	inDir, inExt := lineOf(t, inDirectory, "First "), lineOf(t, inExternal, "First ")
	if inDir == inExt {
		t.Fatal("the two sources have the field on the same line")
	}

	both := newSources([]*listedPackage{rec, directory})
	for _, tc := range []struct {
		name string
		src  *sources
		of   *listedPackage
		want int
	}{
		{"the directory, with both in the run", both, directory, inDir},
		{"the external test package, with both in the run", both, externalTest(rec), inExt},
		{"the package itself, with both in the run", both, rec, inDir},
		{"the directory again", both, directory, inDir},
		{"the external test package alone", newSources([]*listedPackage{rec}), externalTest(rec), inExt},
		// As it was: the path is that of a package the run was not given.
		{"the package itself alone", newSources([]*listedPackage{rec}), rec, 0},
	} {
		if got := line(tc.src.in(tc.of)); got != tc.want {
			t.Errorf("%s: line %d, want %d", tc.name, got, tc.want)
		}
	}
}

// The document of a run names a circuit of an external test package under
// the name of that package, and a type of it that was passed over under the
// package it tests. A circuit of a directory with the path the types have
// is another one.
func TestComparePassedOverExternal(t *testing.T) {
	d := &cmpDocument{}
	d.PassedOver = []cmpPassed{{Package: "example.org/zk/rec", Type: "wrapper", Reason: passedExternalTest}}
	for _, tc := range []struct {
		id   circuitID
		want string
	}{
		{circuitID{externalPath("example.org/zk/rec"), "wrapper"}, passedExternalTest},
		{circuitID{"example.org/zk/rec", "wrapper"}, passedExternalTest},
		{circuitID{"example.org/zk/rec_test", "wrapper"}, ""},
		{circuitID{externalPath("example.org/zk/rec"), "other"}, ""},
		{circuitID{externalPath("example.org/zk/other"), "wrapper"}, ""},
	} {
		if got := d.passedOver(tc.id); got != tc.want {
			t.Errorf("passedOver(%v) = %q, want %q", tc.id, got, tc.want)
		}
	}
}

// asBeforeModule writes packages whose external test package has nothing for
// the run to check, beside what could be taken for it. Every run on them
// prints what it printed before external test packages were checked, and
// ends as it did.
func asBeforeModule(t *testing.T, dir string) {
	// one: an external test package with a circuit and no function, and a
	// directory one_test whose package gives a circuit of its own.
	write(t, filepath.Join(dir, "one", "one.go"), named(extOuter, "one"))
	write(t, filepath.Join(dir, "one", "outer_test.go"), named(extWrapper, "one"))
	write(t, filepath.Join(dir, "one_test", "c.go"), named(extPlain, "one_test"))
	write(t, filepath.Join(dir, "one_test", "c_test.go"), named(extPlainFunc, "one_test"))

	// two: the same, and the directory two_test declares a circuit with the
	// name of the one in the external test package, and gives it.
	write(t, filepath.Join(dir, "two", "two.go"), named(extOuter, "two"))
	write(t, filepath.Join(dir, "two", "outer_test.go"), named(extWrapper, "two"))
	write(t, filepath.Join(dir, "two_test", "c.go"), named(extPlain, "two_test"))
	write(t, filepath.Join(dir, "two_test", "w.go"), `package two_test

import "github.com/consensys/gnark/frontend"

type wrapper struct {
	X frontend.Variable
}

func (c *wrapper) Define(api frontend.API) error {
	api.AssertIsBoolean(c.X)
	return nil
}
`)
	// three: the same, and the function of the directory three_test panics.
	write(t, filepath.Join(dir, "three", "three.go"), named(extOuter, "three"))
	write(t, filepath.Join(dir, "three", "outer_test.go"), named(extWrapper, "three"))
	write(t, filepath.Join(dir, "three_test", "c.go"), named(extPlain, "three_test"))
	write(t, filepath.Join(dir, "three_test", "c_test.go"), `package three_test

import "github.com/consensys/gnark/frontend"

func GnarkspectCircuits() map[string]frontend.Circuit { panic("no parameters") }
`)

	write(t, filepath.Join(dir, "two_test", "c_test.go"), `package two_test

import "github.com/consensys/gnark/frontend"

func GnarkspectCircuits() map[string]frontend.Circuit {
	return map[string]frontend.Circuit{"Plain": &Plain{}, "wrapper": &wrapper{}}
}
`)

	// lone: an external test package with a circuit and no function, and no
	// directory beside it.
	write(t, filepath.Join(dir, "lone", "lone.go"), named(extOuter, "lone"))
	write(t, filepath.Join(dir, "lone", "outer_test.go"), named(extWrapper, "lone"))

	// sizes: functions that size a circuit, in a package that imports
	// math/bits. Its external test package imports it with a dot, and
	// declares a cap and a bits of its own.
	write(t, filepath.Join(dir, "sizes", "sizes.go"), asBeforeSizes)
	write(t, filepath.Join(dir, "sizes", "bits.go"), "package sizes\n\nimport \"math/bits\"\n\nfunc Width(n uint) int { return bits.Len(n) }\n")
	write(t, filepath.Join(dir, "sizes", "helpers_test.go"), `package sizes_test

// cap keeps a size of the tests within their limit, and is not the built-in.
func cap(n int) int {
	if n > bits {
		return bits
	}
	return n
}

// bits is how wide the tests make their values.
const bits = 8
`)
	write(t, filepath.Join(dir, "sizes", "outer_test.go"), `package sizes_test

import (
	"testing"

	. "example.org/target/sizes"
)

func TestNew(t *testing.T) {
	if New(cap(2)) == nil {
		t.Fatal("nil")
	}
}
`)

	// helpers: no circuit, and an external test package that declares
	// GnarkspectWitnesses.
	write(t, filepath.Join(dir, "helpers", "h.go"), "package helpers\n\nfunc One() int { return 1 }\n")
	write(t, filepath.Join(dir, "helpers", "h_test.go"), `package helpers_test

import "github.com/consensys/gnark/frontend"

func GnarkspectWitnesses() map[string][]frontend.Circuit { return nil }
`)

	// wit: a circuit and a witness for it, in the package.
	write(t, filepath.Join(dir, "wit", "wit.go"), named(extOuter, "wit"))
	write(t, filepath.Join(dir, "wit", "wit_test.go"), `package wit

import "github.com/consensys/gnark/frontend"

func GnarkspectWitnesses() map[string][]frontend.Circuit {
	return map[string][]frontend.Circuit{"Outer": {&Outer{X: 1, Y: 1, Unused: 0}}}
}
`)

	// stray: a circuit, and GnarkspectWitnesses in the external test package,
	// which gives no circuits.
	write(t, filepath.Join(dir, "stray", "stray.go"), named(extOuter, "stray"))
	write(t, filepath.Join(dir, "stray", "w_test.go"), `package stray_test

import "github.com/consensys/gnark/frontend"

func GnarkspectWitnesses() map[string][]frontend.Circuit { return nil }
`)
}

const asBeforeSizes = `package sizes

import "github.com/consensys/gnark/frontend"

type Sized struct {
	Xs []frontend.Variable
	Y  frontend.Variable ` + "`" + `gnark:",public"` + "`" + `
}

func (c *Sized) Define(api frontend.API) error {
	s := frontend.Variable(0)
	for _, x := range c.Xs {
		s = api.Add(s, x)
	}
	api.AssertIsEqual(s, c.Y)
	return nil
}

func New(n int) *Sized { return &Sized{Xs: make([]frontend.Variable, n)} }

type Loose struct {
	Xs   []frontend.Variable
	Free frontend.Variable
}

func (c *Loose) Define(api frontend.API) error {
	for _, x := range c.Xs {
		api.AssertIsBoolean(x)
	}
	return nil
}

func NewLoose(n int) *Loose { return &Loose{Xs: make([]frontend.Variable, n)} }
`

// documentOf runs the command with -json and returns the packages of the
// document, each with the names of its circuits, the types it passes over
// as "package type reason", and what the document says the exit status is.
func documentOf(t *testing.T, args ...string) (packages map[string][]string, order []string, passed []string, status, count int) {
	t.Helper()
	stdout, stderr, code := runOnce(t, append([]string{"-json"}, args...)...)
	var doc struct {
		ExitStatus int `json:"exit_status"`
		Summary    struct {
			Packages int `json:"packages"`
		} `json:"summary"`
		Packages []struct {
			Package  string `json:"package"`
			Circuits []struct {
				Circuit string `json:"circuit"`
			} `json:"circuits"`
		} `json:"packages"`
		PassedOver []struct {
			Package string `json:"package"`
			Type    string `json:"type"`
			Reason  string `json:"reason"`
		} `json:"passed_over"`
	}
	if err := json.Unmarshal([]byte(stdout), &doc); err != nil {
		t.Fatalf("%v\n%s\n%s", err, stdout, stderr)
	}
	if doc.ExitStatus != code {
		t.Errorf("the document says exit status %d, and the run ended with %d", doc.ExitStatus, code)
	}
	packages = map[string][]string{}
	for _, p := range doc.Packages {
		order = append(order, p.Package)
		packages[p.Package] = []string{}
		for _, c := range p.Circuits {
			packages[p.Package] = append(packages[p.Package], c.Circuit)
		}
	}
	for _, p := range doc.PassedOver {
		passed = append(passed, p.Package+" "+p.Type+" "+p.Reason)
	}
	return packages, order, passed, code, doc.Summary.Packages
}

// The runs below are of packages whose external test package gives the run
// nothing to check. What each prints and how it ends is what v0.20.0, the
// last release that did not check external test packages, printed for it,
// but for the words of the note about a type of one.
func TestRunExternalAsBefore(t *testing.T) {
	if v := os.Getenv("GNARKSPECT_WANT_GNARK"); v != "" {
		t.Skipf("scripts/test-gnark-versions.sh runs the command on gnark %s itself", v)
	}
	dir := targetModule(t)
	asBeforeModule(t, dir)
	enter(t, dir)
	before := snapshot(t, dir)

	const (
		outer   = "gnarkspect: gnark v0.9.0, R1CS, 1 constraints, 1 public and 2 secret inputs: 1 unconstrained; no hints\n"
		allowed = "gnarkspect: gnark v0.9.0, R1CS, 1 constraints, 1 public and 2 secret inputs: 0 unconstrained, 1 allowed; no hints\n"
		clean   = "gnarkspect: gnark v0.9.0, R1CS, 1 constraints, 1 public and 1 secret inputs: 0 unconstrained; no hints\n"
		one     = "note: 1 type that has a Define method was passed over, and no line of the report is about it.\n"
	)
	unused := func(pkg string) string {
		return fmt.Sprintf("%s:%d: unconstrained-input: secret input \"Unused\" (wire 3) appears in no constraint\n",
			filepath.FromSlash(pkg+"/"+pkg+".go"), lineOf(t, extOuter, "Unused "))
	}
	note := func(pkg string) string {
		return fmt.Sprintf("note: example.org/target/%s: declared in package %s_test; to have one checked, return a circuit of it from a GnarkspectCircuits declared in that package, or give -external-circuit an expression for it: wrapper (%s:%d)\n",
			pkg, pkg, filepath.FromSlash(pkg+"/outer_test.go"), lineOf(t, extWrapper, "type wrapper "))
	}

	// A directory named like the external test package is a package of its
	// own, with its own function, and the type of the external test package
	// is still said to be passed over.
	t.Run("a directory named like the external test package", func(t *testing.T) {
		wantRun(t, []string{"./one", "./one_test"}, exitFindings,
			"# example.org/target/one\n== Outer\n"+outer+unused("one")+
				"# example.org/target/one_test\n== Plain\n"+clean+
				one+note("one")+plainRun+
				"gnarkspect: 2 circuits in 2 packages: 1 with unconstrained inputs, 0 with unused hint outputs, 0 could not be checked\n", "")
	})
	t.Run("a directory that gives a circuit with the name of the type", func(t *testing.T) {
		wantRun(t, []string{"./two", "./two_test"}, exitFindings,
			"# example.org/target/two\n== Outer\n"+outer+unused("two")+
				"# example.org/target/two_test\n== Plain\n"+clean+
				"== wrapper\ngnarkspect: gnark v0.9.0, R1CS, 1 constraints, 0 public and 1 secret inputs: 0 unconstrained; no hints\n"+
				one+note("two")+plainRun+
				"gnarkspect: 3 circuits in 2 packages: 1 with unconstrained inputs, 0 with unused hint outputs, 0 could not be checked\n", "")
		packages, order, passed, code, count := documentOf(t, "./two", "./two_test")
		if want := []string{"example.org/target/two", "example.org/target/two_test"}; !reflect.DeepEqual(order, want) || count != 2 || code != exitFindings {
			t.Errorf("the document has the packages %q, counts %d and ends with %d; want %q, 2 and %d", order, count, code, want, exitFindings)
		}
		if want := []string{"Plain", "wrapper"}; !reflect.DeepEqual(packages["example.org/target/two_test"], want) {
			t.Errorf("the document has the circuits %q in two_test, want %q", packages["example.org/target/two_test"], want)
		}
		if want := []string{"example.org/target/two wrapper " + passedExternalTest}; !reflect.DeepEqual(passed, want) {
			t.Errorf("the document passes over %q, want %q", passed, want)
		}
	})

	// The function of the directory fails. That says nothing of the types
	// of the external test package, which it cannot return, and the note
	// about them stays.
	t.Run("a directory whose function panics", func(t *testing.T) {
		wantRun(t, []string{"./three", "./three_test"}, exitError,
			"# example.org/target/three\n== Outer\n"+outer+unused("three")+
				"# example.org/target/three_test\nerror: GnarkspectCircuits: panic: no parameters\n"+
				one+note("three")+plainRun, "")
	})

	// An allow file with a section under the import path of a directory that
	// is not there. Nothing of the run has that name, and the section is
	// not read.
	t.Run("an allow file with a section named like the external test package", func(t *testing.T) {
		file := filepath.Join(t.TempDir(), "allow.txt")
		write(t, file, "# example.org/target/lone\n== Outer\n"+unused("lone")+"passed over: wrapper\n"+
			"# example.org/target/lone_test\n== wrapper\n"+
			filepath.FromSlash("lone/outer_test.go")+":13: unconstrained-input: secret input \"Loose\" (wire 3) appears in no constraint\n")
		wantRun(t, []string{"-allow", file, "./lone"}, exitClean, "# example.org/target/lone\n== Outer\n"+allowed+plainRun, "")
	})

	// An expression of -circuit is compiled in the package, where cap is the
	// built-in and bits the package: the external test package declares a
	// function and a constant of those names, and imports the package with
	// a dot.
	t.Run("-circuit with names the external test package declares", func(t *testing.T) {
		wantRun(t, []string{"-circuit", "New(cap(make([]int, 3)))", "./sizes"}, exitClean,
			"# example.org/target/sizes\n== New(cap(make([]int, 3)))\n"+
				"gnarkspect: gnark v0.9.0, R1CS, 1 constraints, 1 public and 3 secret inputs: 0 unconstrained; no hints\n"+plainRun, "")
		wantRun(t, []string{"-circuit", "New(bits.Len(8))", "./sizes"}, exitClean,
			"# example.org/target/sizes\n== New(bits.Len(8))\n"+
				"gnarkspect: gnark v0.9.0, R1CS, 1 constraints, 1 public and 4 secret inputs: 0 unconstrained; no hints\n"+plainRun, "")
	})
	// The finding of such a circuit is one of the package, and the entry an
	// earlier report gives for it under the package still accepts it.
	t.Run("-circuit with such a name, and an allow file", func(t *testing.T) {
		free := fmt.Sprintf("%s:%d: unconstrained-input: secret input \"Free\" (wire 4) appears in no constraint\n", filepath.FromSlash("sizes/sizes.go"), lineOf(t, asBeforeSizes, "Free "))
		head := "# example.org/target/sizes\n== NewLoose(cap(make([]int, 3)))\n"
		wantRun(t, []string{"-circuit", "NewLoose(cap(make([]int, 3)))", "./sizes"}, exitFindings,
			head+"gnarkspect: gnark v0.9.0, R1CS, 3 constraints, 0 public and 4 secret inputs: 1 unconstrained; no hints\n"+free+plainRun, "")
		file := filepath.Join(t.TempDir(), "allow.txt")
		write(t, file, head+free)
		wantRun(t, []string{"-circuit", "NewLoose(cap(make([]int, 3)))", "-allow", file, "./sizes"}, exitClean,
			head+"gnarkspect: gnark v0.9.0, R1CS, 3 constraints, 0 public and 4 secret inputs: 0 unconstrained, 1 allowed; no hints\n"+plainRun, "")
	})

	// GnarkspectWitnesses in the external test package of a package without
	// circuits: that package is not in the run, with -mutate or without.
	t.Run("-mutate, witnesses beside no circuit", func(t *testing.T) {
		wantRun(t, []string{"-mutate", "./helpers", "./wit"}, exitFindings,
			"# example.org/target/wit\n== Outer\n"+outer+unused("wit")+
				"gnarkspect: witness 1 of 1: 0 hint calls; 0 of 0 mutations tried: 0 accepted\n"+saidNoOutput+saidNotSound, "")
		packages, order, _, code, count := documentOf(t, "-mutate", "./helpers", "./wit")
		if want := []string{"example.org/target/wit"}; !reflect.DeepEqual(order, want) || count != 1 || code != exitFindings || len(packages) != 1 {
			t.Errorf("the document has the packages %q, counts %d and ends with %d; want %q, 1 and %d", order, count, code, want, exitFindings)
		}
		wantRun(t, []string{"-mutate", "./helpers", "./lone"}, exitError, "",
			"gnarkspect: -mutate needs a witness to solve a circuit with, and no package gives one. Declare func GnarkspectWitnesses() map[string][]frontend.Circuit in a _test.go file of the package: a key is the name a circuit is reported under, and the values are that circuit with its inputs set\n")
	})
	// Beside a circuit, and with no circuits of its own to give them to, it
	// stops the run, with -circuit as well.
	t.Run("-mutate, witnesses in an external test package that gives no circuits", func(t *testing.T) {
		const said = "gnarkspect: example.org/target/stray: GnarkspectWitnesses is declared in package stray_test; it has to be in package stray itself, in a _test.go file\n"
		wantRun(t, []string{"-mutate", "./stray"}, exitError, "", said)
		wantRun(t, []string{"-mutate", "-circuit", "Outer", "./stray"}, exitError, "", said)
	})

	if after := snapshot(t, dir); !reflect.DeepEqual(before, after) {
		t.Errorf("the module was modified:\nbefore %v\nafter  %v", before, after)
	}
}

// Two documents of v0.20.0: in the old one a package passes over a type of
// its external test package, and in the new one a directory named like that
// package has a circuit with the type's name. The circuit is new, and the
// old document says nothing of it.
func TestCompareExternalAsBefore(t *testing.T) {
	const (
		checked = `{"circuit": %q, "checks": [{"check": "unconstrained-input", "status": "ran"}, {"check": "unused-hint-output", "status": "ran"}, {"check": "free-hint-output", "status": "not-run", "reason": "no-mutate"}, {"check": "free-public-output", "status": "not-run", "reason": "no-mutate"}], "gnark": "v0.9.0", "system": "R1CS", "constraints": 1, "public_inputs": 1, "secret_inputs": 1, "hints_checked": true, "hint_outputs": 0, "unused_in_gnark_hints": 0, "findings": []}`
		passed  = `"passed_over": [{"package": "example.org/zk/rec", "type": "wrapper", "reason": "external-test-package", "allowed": false, "position": {"file": "rec/outer_test.go", "line": 11, "column": 6}}]`
	)
	document := func(circuits ...string) string {
		var list []string
		for _, c := range circuits {
			list = append(list, fmt.Sprintf(checked, c))
		}
		return `{"exit_status": 0, "summary": {"packages": 2, "circuits": 2, "with_unconstrained_inputs": 0, "with_unused_hint_outputs": 0, "not_checked": 0, "skipped": 0}, "packages": [` +
			`{"package": "example.org/zk/rec", "circuits": [` + fmt.Sprintf(checked, "Outer") + `]}, ` +
			`{"package": %q, "circuits": [` + strings.Join(list, ", ") + `]}], ` + passed + `}`
	}
	dir := t.TempDir()
	old, cur, external := filepath.Join(dir, "old.json"), filepath.Join(dir, "new.json"), filepath.Join(dir, "external.json")
	write(t, old, fmt.Sprintf(document("Plain"), "example.org/zk/rec_test"))
	write(t, cur, fmt.Sprintf(document("Plain", "wrapper"), "example.org/zk/rec_test"))
	write(t, external, fmt.Sprintf(document("wrapper"), externalPath("example.org/zk/rec")))

	wantRun(t, []string{"-compare", old, cur}, exitClean,
		"neither: new-circuit: wrapper in example.org/zk/rec_test\ngnarkspect: 0 worse, 0 better, 1 neither, 0 not comparable\n", "")
	stdout, _, _ := runOnce(t, "-compare", "-json", old, cur)
	if strings.Contains(stdout, "passed_over") {
		t.Errorf("the comparison says a document passes over the type:\n%s", stdout)
	}
	// A circuit under the name of the external test package is the type the
	// old document passed over.
	stdout, stderr, _ := runOnce(t, "-compare", old, external)
	if want := "new-circuit: wrapper in " + externalPath("example.org/zk/rec") + ": the old document passes over a type of this name: external-test-package\n"; !strings.Contains(stdout, want) {
		t.Errorf("the comparison lacks %q:\n%s%s", want, stdout, stderr)
	}
}

// externalFunctionModule writes packages whose external test package gives
// circuits with GnarkspectCircuits.
func externalFunctionModule(t *testing.T, dir string) {
	// rec: a circuit in the package, one in the external test package, and
	// the function that gives the second.
	write(t, filepath.Join(dir, "rec", "rec.go"), named(extOuter, "rec"))
	write(t, filepath.Join(dir, "rec", "outer_test.go"), named(extWrapper, "rec"))
	write(t, filepath.Join(dir, "rec", "fn_test.go"), named(extWrapperFunc, "rec"))

	// only: nothing in the package, everything in the external test package.
	write(t, filepath.Join(dir, "only", "doc.go"), "package only\n")
	write(t, filepath.Join(dir, "only", "only_test.go"), externalOnly)

	// both: a function in the package and one in the external test package,
	// and a type Same in each, with an input of the same name left out.
	write(t, filepath.Join(dir, "both", "both.go"), externalBoth)
	write(t, filepath.Join(dir, "both", "in_test.go"), `package both

import "github.com/consensys/gnark/frontend"

func GnarkspectCircuits() map[string]frontend.Circuit {
	return map[string]frontend.Circuit{"Same": &Same{}}
}
`)
	write(t, filepath.Join(dir, "both", "out_test.go"), externalBothOutside)

	// broken: an external test package that does not compile.
	write(t, filepath.Join(dir, "broken", "broken.go"), named(extOuter, "broken"))
	write(t, filepath.Join(dir, "broken", "fn_test.go"), `package broken_test

import "github.com/consensys/gnark/frontend"

var wrong int = "not an int"

func GnarkspectCircuits() map[string]frontend.Circuit { return nil }
`)

	// panics: a function of the external test package that panics, beside a
	// type in the package's test files and one of its own.
	write(t, filepath.Join(dir, "panics", "panics.go"), named(extOuter, "panics"))
	write(t, filepath.Join(dir, "panics", "in_test.go"), `package panics

import "github.com/consensys/gnark/frontend"

type Helper struct{ X frontend.Variable }

func (c *Helper) Define(api frontend.API) error { api.AssertIsBoolean(c.X); return nil }
`)
	write(t, filepath.Join(dir, "panics", "fn_test.go"), `package panics_test

import "github.com/consensys/gnark/frontend"

type ext struct{ X frontend.Variable }

func (c *ext) Define(api frontend.API) error { api.AssertIsBoolean(c.X); return nil }

func GnarkspectCircuits() map[string]frontend.Circuit { panic("no parameters") }
`)

	// sized: the function of the external test package returns circuits of
	// types of the package: one that compiles from its zero value, one that
	// has to be sized, and one with its Define in a test file. Another type
	// of the test files is given by nothing.
	write(t, filepath.Join(dir, "sized", "sized.go"), externalSized)
	write(t, filepath.Join(dir, "sized", "export_test.go"), externalSizedTest)
	write(t, filepath.Join(dir, "sized", "fn_test.go"), `package sized_test

import (
	"github.com/consensys/gnark/frontend"

	"example.org/target/sized"
)

func GnarkspectCircuits() map[string]frontend.Circuit {
	return map[string]frontend.Circuit{
		"Exported": &sized.Exported{},
		"Outer":    &sized.Outer{},
		"Sized":    &sized.Sized{Xs: make([]frontend.Variable, 3)},
	}
}
`)

	// lonely: the same types in test files, in a package that has no circuit
	// outside them.
	write(t, filepath.Join(dir, "lonely", "doc.go"), "package lonely\n")
	write(t, filepath.Join(dir, "lonely", "export_test.go"), strings.Replace(externalSizedTest, "package sized", "package lonely", 1))
	write(t, filepath.Join(dir, "lonely", "fn_test.go"), `package lonely_test

import (
	"github.com/consensys/gnark/frontend"

	"example.org/target/lonely"
)

func GnarkspectCircuits() map[string]frontend.Circuit {
	return map[string]frontend.Circuit{"Exported": &lonely.Exported{}}
}
`)
}

const externalOnly = `package only_test

import "github.com/consensys/gnark/frontend"

type Lone struct {
	X    frontend.Variable
	Y    frontend.Variable ` + "`" + `gnark:",public"` + "`" + `
	Free frontend.Variable
}

func (c *Lone) Define(api frontend.API) error {
	api.AssertIsEqual(c.X, c.Y)
	return nil
}

func GnarkspectCircuits() map[string]frontend.Circuit {
	return map[string]frontend.Circuit{"Lone": &Lone{}}
}
`

const externalBoth = `package both

import "github.com/consensys/gnark/frontend"

type Same struct {
	X    frontend.Variable
	Y    frontend.Variable ` + "`" + `gnark:",public"` + "`" + `
	Free frontend.Variable
}

func (c *Same) Define(api frontend.API) error {
	api.AssertIsEqual(c.X, c.Y)
	return nil
}
`

const externalBothOutside = `package both_test

import "github.com/consensys/gnark/frontend"

// Same is not the Same of package both.
type Same struct {
	Y    frontend.Variable ` + "`" + `gnark:",public"` + "`" + `
	X    frontend.Variable
	Free frontend.Variable
}

func (c *Same) Define(api frontend.API) error {
	api.AssertIsEqual(c.X, c.Y)
	return nil
}

func GnarkspectCircuits() map[string]frontend.Circuit {
	return map[string]frontend.Circuit{"Same": &Same{}}
}
`

const externalSized = `package sized

import "github.com/consensys/gnark/frontend"

type Outer struct {
	X      frontend.Variable
	Y      frontend.Variable ` + "`" + `gnark:",public"` + "`" + `
	Unused frontend.Variable
}

func (c *Outer) Define(api frontend.API) error {
	api.AssertIsEqual(c.X, c.Y)
	return nil
}

type Sized struct {
	Xs []frontend.Variable
	Y  frontend.Variable ` + "`" + `gnark:",public"` + "`" + `
}

func (c *Sized) Define(api frontend.API) error {
	s := frontend.Variable(0)
	for _, x := range c.Xs {
		s = api.Add(s, x)
	}
	api.AssertIsEqual(s, c.Y)
	return nil
}
`

const externalSizedTest = `package sized

import "github.com/consensys/gnark/frontend"

// Exported is a circuit the tests of the external test package use.
type Exported struct{ X frontend.Variable }

func (c *Exported) Define(api frontend.API) error { api.AssertIsBoolean(c.X); return nil }

// Other is one that nothing gives.
type Other struct{ X frontend.Variable }

func (c *Other) Define(api frontend.API) error { api.AssertIsBoolean(c.X); return nil }
`

// externalNamedModule writes packages for -external-circuit to name the
// circuits of.
func externalNamedModule(t *testing.T, dir string) {
	// rec: a circuit in the external test package, and no function.
	write(t, filepath.Join(dir, "rec", "rec.go"), named(extOuter, "rec"))
	write(t, filepath.Join(dir, "rec", "outer_test.go"), named(extWrapper, "rec"))

	// plain: no external test package.
	write(t, filepath.Join(dir, "plain", "plain.go"), named(extPlain, "plain"))

	// sum: a circuit that has to be sized and a function that sizes it. The
	// external test package imports the package under its own name, and has
	// a circuit that holds one of the package, a function that sizes it, a
	// generic one, and a type Same like the package's.
	write(t, filepath.Join(dir, "sum", "sum.go"), externalSum)
	write(t, filepath.Join(dir, "sum", "wrapped_test.go"), externalSumWrapped)

	// dot: the same package, imported with a dot by its external test
	// package, which has a circuit that holds one of the package.
	write(t, filepath.Join(dir, "dot", "dot.go"), strings.Replace(externalSum, "package sum", "package dot", 1))
	write(t, filepath.Join(dir, "dot", "dot_test.go"), `package dot_test

import (
	"testing"

	"github.com/consensys/gnark/frontend"

	. "example.org/target/dot"
)

type holder struct {
	Inner Sum
	Extra frontend.Variable
}

func (c *holder) Define(api frontend.API) error { return c.Inner.Define(api) }

func hold(n int) *holder { return &holder{Inner: *New(n)} }

func TestNew(t *testing.T) {
	if New(2) == nil {
		t.Fatal("nil")
	}
}
`)
}

const externalSum = `package sum

import "github.com/consensys/gnark/frontend"

type Sum struct {
	Terms []frontend.Variable
	Total frontend.Variable ` + "`" + `gnark:",public"` + "`" + `
}

func (c *Sum) Define(api frontend.API) error {
	s := frontend.Variable(0)
	for _, x := range c.Terms {
		s = api.Add(s, x)
	}
	api.AssertIsEqual(s, c.Total)
	return nil
}

func New(n int) *Sum { return &Sum{Terms: make([]frontend.Variable, n)} }

type Same struct {
	X    frontend.Variable
	Y    frontend.Variable ` + "`" + `gnark:",public"` + "`" + `
	Free frontend.Variable
}

func (c *Same) Define(api frontend.API) error {
	api.AssertIsEqual(c.X, c.Y)
	return nil
}
`

const externalSumWrapped = `package sum_test

import (
	"github.com/consensys/gnark/frontend"

	"example.org/target/sum"
)

type wrapped struct {
	Inner sum.Sum
	Extra frontend.Variable
}

func (c *wrapped) Define(api frontend.API) error { return c.Inner.Define(api) }

func newWrapped(n int) *wrapped { return &wrapped{Inner: *sum.New(n)} }

type gen[T any] struct{ X frontend.Variable }

func (c *gen[T]) Define(api frontend.API) error { api.AssertIsBoolean(c.X); return nil }

// Same is not the Same of package sum.
type Same struct {
	Y    frontend.Variable ` + "`" + `gnark:",public"` + "`" + `
	X    frontend.Variable
	Free frontend.Variable
}

func (c *Same) Define(api frontend.API) error {
	api.AssertIsEqual(c.X, c.Y)
	return nil
}
`

// externalMutateModule writes a package whose external test package has a
// circuit that calls a hint, and gives the circuit and a witness for it.
func externalMutateModule(t *testing.T, dir string) {
	write(t, filepath.Join(dir, "div", "div.go"), `package div

import "github.com/consensys/gnark/frontend"

// Square is a circuit of the package, which calls no hint.
type Square struct {
	Square frontend.Variable `+"`"+`gnark:",public"`+"`"+`
	Root   frontend.Variable
}

func (c *Square) Define(api frontend.API) error {
	api.AssertIsEqual(api.Mul(c.Root, c.Root), c.Square)
	return nil
}
`)
	write(t, filepath.Join(dir, "div", "division_test.go"), externalDivision)
	write(t, filepath.Join(dir, "div", "fn_test.go"), externalDivisionFunc)

	// own: the same, and the package gives the witness of its own circuit.
	write(t, filepath.Join(dir, "own", "own.go"), `package own

import "github.com/consensys/gnark/frontend"

type Square struct {
	Square frontend.Variable `+"`"+`gnark:",public"`+"`"+`
	Root   frontend.Variable
}

func (c *Square) Define(api frontend.API) error {
	api.AssertIsEqual(api.Mul(c.Root, c.Root), c.Square)
	return nil
}
`)
	write(t, filepath.Join(dir, "own", "own_test.go"), `package own

import "github.com/consensys/gnark/frontend"

func GnarkspectWitnesses() map[string][]frontend.Circuit {
	return map[string][]frontend.Circuit{"Square": {&Square{Square: 9, Root: 3}}}
}
`)
	write(t, filepath.Join(dir, "own", "division_test.go"), strings.Replace(externalDivision, "package div_test", "package own_test", 1))
	write(t, filepath.Join(dir, "own", "fn_test.go"), strings.Replace(externalDivisionFunc, "package div_test", "package own_test", 1))

	// inner: the external test package has a circuit and no function, and
	// the package gives witnesses for its own circuit. bare: the same, and
	// no witnesses anywhere.
	for _, pkg := range []string{"inner", "bare"} {
		write(t, filepath.Join(dir, pkg, pkg+".go"), named(extPlain, pkg))
		write(t, filepath.Join(dir, pkg, "held_test.go"), "package "+pkg+`_test

import "github.com/consensys/gnark/frontend"

type held struct {
	X frontend.Variable `+"`"+`gnark:",public"`+"`"+`
}

func (c *held) Define(api frontend.API) error {
	api.AssertIsEqual(c.X, 1)
	return nil
}
`)
	}
	write(t, filepath.Join(dir, "inner", "own_test.go"), `package inner

import "github.com/consensys/gnark/frontend"

func GnarkspectWitnesses() map[string][]frontend.Circuit {
	return map[string][]frontend.Circuit{"Plain": {&Plain{X: 2, Y: 2}}}
}
`)

	// keys: the external test package gives a witness under the name of a
	// circuit of the package.
	write(t, filepath.Join(dir, "keys", "keys.go"), named(extPlain, "keys"))
	write(t, filepath.Join(dir, "keys", "fn_test.go"), `package keys_test

import (
	"github.com/consensys/gnark/frontend"

	"example.org/target/keys"
)

type held struct {
	X frontend.Variable `+"`"+`gnark:",public"`+"`"+`
}

func (c *held) Define(api frontend.API) error {
	api.AssertIsEqual(c.X, 1)
	return nil
}

func GnarkspectCircuits() map[string]frontend.Circuit {
	return map[string]frontend.Circuit{"held": &held{}}
}

func GnarkspectWitnesses() map[string][]frontend.Circuit {
	return map[string][]frontend.Circuit{
		"held":  {&held{X: 1}},
		"Plain": {&keys.Plain{X: 2, Y: 2}},
	}
}
`)
}

const externalDivision = `package div_test

import (
	"math/big"

	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
)

func init() { solver.RegisterHint(divMod) }

func divMod(_ *big.Int, in, out []*big.Int) error {
	out[0].DivMod(in[0], in[1], out[1])
	return nil
}

// division publishes the quotient. The quotient and the remainder are held
// to 8 bits, and the remainder is not held below Parts.
type division struct {
	Total    frontend.Variable ` + "`" + `gnark:",public"` + "`" + `
	Parts    frontend.Variable ` + "`" + `gnark:",public"` + "`" + `
	Quotient frontend.Variable ` + "`" + `gnark:",public"` + "`" + `
}

func (c *division) Define(api frontend.API) error {
	out, err := api.Compiler().NewHint(divMod, 2, c.Total, c.Parts)
	if err != nil {
		return err
	}
	api.AssertIsEqual(api.Add(api.Mul(out[0], c.Parts), out[1]), c.Total)
	api.ToBinary(out[0], 8)
	api.ToBinary(out[1], 8)
	api.AssertIsEqual(out[0], c.Quotient)
	return nil
}
`

const externalDivisionFunc = `package div_test

import "github.com/consensys/gnark/frontend"

// spare leaves three inputs out, which a report puts on one line.
type spare struct {
	X     frontend.Variable ` + "`" + `gnark:",public"` + "`" + `
	Spare [3]frontend.Variable
}

func (c *spare) Define(api frontend.API) error {
	api.AssertIsEqual(c.X, 1)
	return nil
}

func GnarkspectCircuits() map[string]frontend.Circuit {
	return map[string]frontend.Circuit{"division": &division{}, "spare": &spare{}}
}

func GnarkspectWitnesses() map[string][]frontend.Circuit {
	return map[string][]frontend.Circuit{"division": {&division{Total: 17, Parts: 5, Quotient: 3}}}
}
`

// A GnarkspectCircuits that the external test package declares is called,
// and its circuits are reported in a section of their own, under the name
// the go command has for that package.
func TestRunExternalFunction(t *testing.T) {
	if v := os.Getenv("GNARKSPECT_WANT_GNARK"); v != "" {
		t.Skipf("scripts/test-gnark-versions.sh runs the command on gnark %s itself", v)
	}
	dir := targetModule(t)
	externalFunctionModule(t, dir)
	enter(t, dir)
	before := snapshot(t, dir)

	const (
		outer = "gnarkspect: gnark v0.9.0, R1CS, 1 constraints, 1 public and 2 secret inputs: 1 unconstrained; no hints\n"
		none  = "gnarkspect: gnark v0.9.0, R1CS, 1 constraints, 1 public and 2 secret inputs: 0 unconstrained, 1 allowed; no hints\n"
	)
	at := func(file, source, declared string) string {
		return fmt.Sprintf("%s:%d", filepath.FromSlash(file), lineOf(t, source, declared))
	}
	unused := func(pkg string) string {
		return at(pkg+"/"+pkg+".go", extOuter, "Unused ") + ": unconstrained-input: secret input \"Unused\" (wire 3) appears in no constraint\n"
	}
	recOuter := "# example.org/target/rec\n== Outer\n" + outer + unused("rec")
	recWrapper := "# " + extName("rec") + "\n== wrapper\n" +
		"gnarkspect: gnark v0.9.0, R1CS, 2 constraints, 1 public and 4 secret inputs: 2 unconstrained; no hints\n" +
		at("rec/outer_test.go", extWrapper, "Loose ") + ": unconstrained-input: secret input \"Loose\" (wire 3) appears in no constraint\n" +
		at("rec/rec.go", extOuter, "Unused ") + ": unconstrained-input: secret input \"Inner_Unused\" (wire 5) appears in no constraint\n"
	const two = "gnarkspect: 2 circuits in 2 packages: 2 with unconstrained inputs, 0 with unused hint outputs, 0 could not be checked\n"

	t.Run("beside a circuit of the package", func(t *testing.T) {
		wantRun(t, []string{"./rec"}, exitFindings, recOuter+recWrapper+plainRun+two, "")
	})
	t.Run("in a package with nothing else to check", func(t *testing.T) {
		wantRun(t, []string{"./only"}, exitFindings, "# "+extName("only")+"\n== Lone\n"+outer+
			at("only/only_test.go", externalOnly, "Free ")+": unconstrained-input: secret input \"Free\" (wire 3) appears in no constraint\n"+plainRun, "")
	})

	// The document has what the report has: the package under the same
	// name, and nothing passed over.
	t.Run("-json", func(t *testing.T) {
		packages, order, passed, code, count := documentOf(t, "./rec", "./only")
		want := []string{"example.org/target/rec", "example.org/target/rec_test [example.org/target/rec.test]", "example.org/target/only_test [example.org/target/only.test]"}
		if !reflect.DeepEqual(order, want) || count != 3 || code != exitFindings {
			t.Errorf("the document has the packages %q, counts %d and ends with %d; want %q, 3 and %d", order, count, code, want, exitFindings)
		}
		if got := packages[extName("rec")]; !reflect.DeepEqual(got, []string{"wrapper"}) {
			t.Errorf("the document has the circuits %q in the external test package of rec, want wrapper", got)
		}
		if len(passed) != 0 {
			t.Errorf("the document passes over %q", passed)
		}
		// A key is the package, the circuit and what the library calls the
		// finding, and none of them changes from one run to the next.
		first, _, _ := runOnce(t, "-json", "./rec", "./only")
		second, _, _ := runOnce(t, "-json", "./rec", "./only")
		if first != second || !strings.Contains(first, `"package": "example.org/target/rec_test [example.org/target/rec.test]"`) {
			t.Errorf("two runs printed two documents, or one without the package:\n%s\n%s", first, second)
		}
	})

	// A type Same in the package and one in its external test package, each
	// given by the function of its own package, each with an input Free
	// left out: the two findings are under two packages, and an entry of
	// the allow file accepts the one under its own.
	t.Run("the same names in the package and in its external test package", func(t *testing.T) {
		inside := at("both/both.go", externalBoth, "Free ") + ": unconstrained-input: secret input \"Free\" (wire 3) appears in no constraint\n"
		outside := at("both/out_test.go", externalBothOutside, "Free ") + ": unconstrained-input: secret input \"Free\" (wire 3) appears in no constraint\n"
		own, ext := "# example.org/target/both\n== Same\n", "# "+extName("both")+"\n== Same\n"
		wantRun(t, []string{"./both"}, exitFindings, own+outer+inside+ext+outer+outside+plainRun+two, "")

		files := t.TempDir()
		write(t, filepath.Join(files, "own.txt"), own+inside)
		write(t, filepath.Join(files, "ext.txt"), ext+outside)
		write(t, filepath.Join(files, "both.txt"), own+inside+ext+outside)
		write(t, filepath.Join(files, "crossed.txt"), own+outside)
		const (
			oneLeft = "gnarkspect: 2 circuits in 2 packages: 1 with unconstrained inputs, 0 with unused hint outputs, 0 could not be checked\n"
			noLeft  = "gnarkspect: 2 circuits in 2 packages: 0 with unconstrained inputs, 0 with unused hint outputs, 0 could not be checked\n"
		)
		wantRun(t, []string{"-allow", filepath.Join(files, "own.txt"), "./both"}, exitFindings, own+none+ext+outer+outside+plainRun+oneLeft, "")
		wantRun(t, []string{"-allow", filepath.Join(files, "ext.txt"), "./both"}, exitFindings, own+outer+inside+ext+none+plainRun+oneLeft, "")
		wantRun(t, []string{"-allow", filepath.Join(files, "both.txt"), "./both"}, exitClean, own+none+ext+none+plainRun+noLeft, "")
		// The line of the other package's finding names the same input, and
		// is the same key under this package: where a finding is declared is
		// not part of it.
		wantRun(t, []string{"-allow", filepath.Join(files, "crossed.txt"), "./both"}, exitFindings, own+none+ext+outer+outside+plainRun+oneLeft, "")

		// The report of a run, saved, is an allow file that accepts all of it.
		report, _, _ := runOnce(t, "./both")
		write(t, filepath.Join(files, "saved.txt"), report)
		wantRun(t, []string{"-allow", filepath.Join(files, "saved.txt"), "./both"}, exitClean, own+none+ext+none+plainRun+noLeft, "")

		// An entry under the name of the external test package about a
		// circuit it does not have is stale.
		write(t, filepath.Join(files, "stale.txt"), "# "+extName("both")+"\n== Gone\n"+outside)
		_, stderr, code := runOnce(t, "-allow", filepath.Join(files, "stale.txt"), "./both")
		if want := extName("both") + " has no circuit Gone; delete the line"; code != exitError || !strings.Contains(stderr, want) {
			t.Errorf("exit status %d, and standard error lacks %q:\n%s", code, want, stderr)
		}
	})

	// An entry that says a type of the external test package is passed over
	// on purpose is stale once the function gives a circuit of it, under the
	// package it tests and under the external test package's own name.
	t.Run("a passed over entry for a type the function gives", func(t *testing.T) {
		for _, section := range []string{"example.org/target/rec", extName("rec")} {
			file := filepath.Join(t.TempDir(), "allow.txt")
			write(t, file, "# "+section+"\npassed over: wrapper\n")
			stdout, stderr, code := runOnce(t, "-allow", file, "./rec")
			if want := file + ":2: " + section + " has no type wrapper that the run passes over; delete the line\n"; code != exitError || !strings.HasSuffix(stderr, want) || !strings.Contains(stdout, recWrapper) {
				t.Errorf("exit status %d, and standard error lacks %q:\n%s%s", code, want, stdout, stderr)
			}
		}
	})

	// The go command builds a package's tests and its external test package
	// into one binary. One that does not compile leaves both without a
	// report, and the go command's own lines say where.
	t.Run("an external test package that does not compile", func(t *testing.T) {
		stdout, stderr, code := runOnce(t, "./broken")
		stdout = apartFromNotGiven(t, stdout)
		if want := "# example.org/target/broken\nerror: the generated test did not run\n# " + extName("broken") + "\nerror: the generated test did not run\n"; code != exitError || stdout != want {
			t.Errorf("exit status %d, printed\n%s\nwant %d and\n%s", code, stdout, exitError, want)
		}
		for _, want := range []string{
			filepath.FromSlash("broken/fn_test.go") + ":5:17: ",
			"gnarkspect: go test: exit status 1, in example.org/target/broken, " + extName("broken") + "\n",
		} {
			if !strings.Contains(stderr, want) {
				t.Errorf("standard error lacks %q:\n%s", want, stderr)
			}
		}
	})

	// A function that panics is an error of its own package. The report of
	// the package beside it is whole, and no type is said to be passed
	// over that the function may have given: its own, and those of the
	// test files of the package it tests.
	t.Run("a function that panics", func(t *testing.T) {
		wantRun(t, []string{"./panics"}, exitError,
			"# example.org/target/panics\n== Outer\n"+outer+unused("panics")+
				"# "+extName("panics")+"\nerror: GnarkspectCircuits: panic: no parameters\n"+plainRun, "")
		// Of the types the function may have given, nothing is said: ext of
		// its own package, and Helper of the test files of the package it
		// tests.
		if _, _, passed, _, _ := documentOf(t, "./panics"); len(passed) != 0 {
			t.Errorf("the document passes over %q", passed)
		}
	})

	// The function of the external test package returns circuits of types
	// of the package it tests. They are its circuits, under its name; the
	// types of the package are still compiled from their zero value under
	// the package's, so Outer is there twice. Sized does not compile from
	// its zero value, and its line says where the function that replaces it
	// goes. A type with its Define in a test file of the package is not
	// passed over when the function gave a circuit of it.
	t.Run("circuits of types of the package it tests", func(t *testing.T) {
		const noted = "note: 1 type that has a Define method was passed over, and no line of the report is about it. To have it checked, return a circuit of it from GnarkspectCircuits, in a _test.go file of its package, or give -circuit an expression for it.\n"
		finding := at("sized/sized.go", externalSized, "Unused ") + ": unconstrained-input: secret input \"Unused\" (wire 3) appears in no constraint\n"
		wantRun(t, []string{"./sized"}, exitError,
			"# example.org/target/sized\n== Outer\n"+outer+finding+
				"== Sized\nerror: Xs: empty []frontend.Variable. gnark leaves an empty slice out of the circuit, so a report would not be about the circuit you run. "+
				"Declare func GnarkspectCircuits() map[string]frontend.Circuit in a _test.go file of package sized itself, and return the circuit from it with the slice sized. "+
				"The function that package sized_test declares gives the circuits under \"# "+extName("sized")+"\", and stands in for no type here.\n"+
				"# "+extName("sized")+"\n"+
				"== Exported\ngnarkspect: gnark v0.9.0, R1CS, 1 constraints, 0 public and 1 secret inputs: 0 unconstrained; no hints\n"+
				"== Outer\n"+outer+finding+
				"== Sized\ngnarkspect: gnark v0.9.0, R1CS, 1 constraints, 1 public and 3 secret inputs: 0 unconstrained; no hints\n"+
				noted+"note: example.org/target/sized: Define is in a _test.go file: Other ("+at("sized/export_test.go", externalSizedTest, "type Other ")+")\n"+plainRun+
				"gnarkspect: 5 circuits in 2 packages: 2 with unconstrained inputs, 0 with unused hint outputs, 1 could not be checked\n", "")
		_, _, passed, _, _ := documentOf(t, "./sized")
		if want := []string{"example.org/target/sized Other " + passedTestFile}; !reflect.DeepEqual(passed, want) {
			t.Errorf("the document passes over %q, want %q", passed, want)
		}
		// The same in a package that has no circuit of its own to check.
		wantRun(t, []string{"./lonely"}, exitClean,
			"# "+extName("lonely")+"\n== Exported\ngnarkspect: gnark v0.9.0, R1CS, 1 constraints, 0 public and 1 secret inputs: 0 unconstrained; no hints\n"+
				noted+"note: example.org/target/lonely: Define is in a _test.go file: Other ("+at("lonely/export_test.go", externalSizedTest, "type Other ")+")\n"+plainRun, "")
	})

	if after := snapshot(t, dir); !reflect.DeepEqual(before, after) {
		t.Errorf("the module was modified:\nbefore %v\nafter  %v", before, after)
	}
}

// A function in the external test package was an error that stopped the run
// before any package was checked. The document of a run from before it was
// added passes the type over, and -compare says so of the circuit that is
// new, and of one that is gone again.
func TestRunExternalCompare(t *testing.T) {
	if v := os.Getenv("GNARKSPECT_WANT_GNARK"); v != "" {
		t.Skipf("scripts/test-gnark-versions.sh runs the command on gnark %s itself", v)
	}
	dir := targetModule(t)
	write(t, filepath.Join(dir, "rec", "rec.go"), named(extOuter, "rec"))
	write(t, filepath.Join(dir, "rec", "outer_test.go"), named(extWrapper, "rec"))
	enter(t, dir)
	docs := t.TempDir()
	old, cur := filepath.Join(docs, "old.json"), filepath.Join(docs, "new.json")
	document, _, code := runOnce(t, "-json", "./rec")
	if code != exitFindings {
		t.Fatalf("exit status %d before the function is there\n%s", code, document)
	}
	write(t, old, document)
	write(t, filepath.Join(dir, "rec", "fn_test.go"), named(extWrapperFunc, "rec"))
	document, _, code = runOnce(t, "-json", "./rec")
	if code != exitFindings {
		t.Fatalf("exit status %d with the function\n%s", code, document)
	}
	write(t, cur, document)

	// The circuit is new and its two findings with it, as for any circuit
	// the old document does not have.
	in := "wrapper in " + extName("rec")
	said := in + ": the %s document passes over a type of this name: external-test-package\n"
	wantRun(t, []string{"-compare", old, cur}, exitFindings,
		"neither: new-circuit: "+fmt.Sprintf(said, "old")+
			"worse: new-finding: "+in+": unconstrained-input:Inner_Unused\n"+
			"worse: new-finding: "+in+": unconstrained-input:Loose\n"+
			"gnarkspect: 2 worse, 0 better, 1 neither, 0 not comparable\n", "")
	stdout, _, _ := runOnce(t, "-compare", cur, old)
	if want := "worse: gone-circuit: " + fmt.Sprintf(said, "new"); !strings.Contains(stdout, want) {
		t.Errorf("the comparison lacks %q:\n%s", want, stdout)
	}
	wantRun(t, []string{"-compare", cur, cur}, exitClean, "gnarkspect: 0 worse, 0 better, 0 neither, 0 not comparable\n", "")
}

// -external-circuit names a circuit of the external test package: a type,
// or an expression written the way a file of that package would write it.
func TestRunExternalCircuit(t *testing.T) {
	if v := os.Getenv("GNARKSPECT_WANT_GNARK"); v != "" {
		t.Skipf("scripts/test-gnark-versions.sh runs the command on gnark %s itself", v)
	}
	dir := targetModule(t)
	externalNamedModule(t, dir)
	enter(t, dir)
	at := func(file, source, declared string) string {
		return fmt.Sprintf("%s:%d", filepath.FromSlash(file), lineOf(t, source, declared))
	}
	const (
		outer = "gnarkspect: gnark v0.9.0, R1CS, 1 constraints, 1 public and 2 secret inputs: 1 unconstrained; no hints\n"
		free  = ": unconstrained-input: secret input \"Free\" (wire 3) appears in no constraint\n"
	)
	sum, dot, rec := "# "+extName("sum")+"\n", "# "+extName("dot")+"\n", "# "+extName("rec")+"\n"
	dotSource := ""
	if data, err := os.ReadFile(filepath.Join(dir, "dot", "dot_test.go")); err != nil {
		t.Fatal(err)
	} else {
		dotSource = string(data)
	}
	runCasesIn(t, dir, []runCase{
		{
			// The run is of the circuit it names: the package itself is not
			// in it, and no type is said to be passed over.
			name: "a type",
			args: []string{"-external-circuit", "wrapper", "./rec"},
			code: exitFindings,
			stdout: []string{rec + "== wrapper\ngnarkspect: gnark v0.9.0, R1CS, 2 constraints, 1 public and 4 secret inputs: 2 unconstrained; no hints\n" +
				at("rec/outer_test.go", extWrapper, "Loose ") + ": unconstrained-input: secret input \"Loose\" (wire 3) appears in no constraint\n" +
				at("rec/rec.go", extOuter, "Unused ") + ": unconstrained-input: secret input \"Inner_Unused\" (wire 5) appears in no constraint\n" + plainRun},
			notStdouts: []string{"# example.org/target/rec\n", "passed over", " circuits in "},
		},
		{
			name: "a type that has to be sized",
			args: []string{"-external-circuit", "wrapped", "./sum"},
			code: exitError,
			stdout: []string{sum + "== wrapped\nerror: Inner.Terms: empty []frontend.Variable. gnark leaves an empty slice out of the circuit, so a report would not be about the circuit you run. " +
				"Give -external-circuit an expression that sizes it.\n"},
		},
		{
			name: "an expression that sizes it",
			args: []string{"-external-circuit", "newWrapped(3)", "./sum"},
			code: exitFindings,
			stdout: []string{sum + "== newWrapped(3)\ngnarkspect: gnark v0.9.0, R1CS, 1 constraints, 1 public and 4 secret inputs: 1 unconstrained; no hints\n" +
				at("sum/wrapped_test.go", externalSumWrapped, "Extra ") + ": unconstrained-input: secret input \"Extra\" (wire 5) appears in no constraint\n"},
		},
		{
			// The package it tests, under the name its files import it by.
			name:   "an expression that names the package it tests",
			args:   []string{"-external-circuit", "sum.New(3)", "./sum"},
			code:   exitClean,
			stdout: []string{sum + "== sum.New(3)\ngnarkspect: gnark v0.9.0, R1CS, 1 constraints, 1 public and 3 secret inputs: 0 unconstrained; no hints\n"},
		},
		{
			// A name both packages have is the one of the package the flag is
			// for: where the finding is declared tells them apart.
			name:   "a name both packages have, with -external-circuit",
			args:   []string{"-external-circuit", "Same", "./sum"},
			code:   exitFindings,
			stdout: []string{sum + "== Same\n" + outer + at("sum/wrapped_test.go", externalSumWrapped, "Free ") + free},
		},
		{
			name:   "a name both packages have, with -circuit",
			args:   []string{"-circuit", "Same", "./sum"},
			code:   exitFindings,
			stdout: []string{"# example.org/target/sum\n== Same\n" + outer + at("sum/sum.go", externalSum, "Free ") + free},
		},
		{
			name:   "a generic type, with its type arguments",
			args:   []string{"-external-circuit", "&gen[int]{}", "./sum"},
			code:   exitClean,
			stdout: []string{sum + "== &gen[int]{}\ngnarkspect: gnark v0.9.0, R1CS, 1 constraints, 0 public and 1 secret inputs: 0 unconstrained; no hints\n"},
		},
		{
			// The files import the package with a dot, and so does the test.
			name:   "a name of the package it tests, imported with a dot",
			args:   []string{"-external-circuit", "New(3)", "./dot"},
			code:   exitClean,
			stdout: []string{dot + "== New(3)\ngnarkspect: gnark v0.9.0, R1CS, 1 constraints, 1 public and 3 secret inputs: 0 unconstrained; no hints\n"},
		},
		{
			// No name of the package in the expressions: the test would not
			// compile with an import it does not use.
			name: "beside a dot import, a name of the external test package alone",
			args: []string{"-external-circuit", "hold(2)", "./dot"},
			code: exitFindings,
			stdout: []string{dot + "== hold(2)\ngnarkspect: gnark v0.9.0, R1CS, 1 constraints, 1 public and 3 secret inputs: 1 unconstrained; no hints\n" +
				at("dot/dot_test.go", dotSource, "Extra ") + ": unconstrained-input: secret input \"Extra\" (wire 4) appears in no constraint\n"},
		},
		{
			name: "two expressions",
			args: []string{"-external-circuit", "hold(2)", "-external-circuit", "dot.New(2)", "./dot"},
			code: exitFindings,
			stdout: []string{"== hold(2)\n", "== dot.New(2)\ngnarkspect: gnark v0.9.0, R1CS, 1 constraints, 1 public and 2 secret inputs: 0 unconstrained; no hints\n",
				"gnarkspect: 2 circuits in 1 package: 1 with unconstrained inputs, 0 with unused hint outputs, 0 could not be checked\n"},
		},
		{
			name:   "a package named with -import",
			args:   []string{"-import", "other=example.org/target/rec", "-external-circuit", "&other.Outer{}", "./sum"},
			code:   exitFindings,
			stdout: []string{sum + "== &other.Outer{}\n" + outer},
		},
		{
			name:   "an -import no expression uses",
			args:   []string{"-import", "other=example.org/target/rec", "-external-circuit", "wrapped", "./sum"},
			code:   exitError,
			stderr: "gnarkspect: -import other=example.org/target/rec: no -external-circuit expression names a package other\n",
		},
		{
			name:   "an expression that does not compile there",
			args:   []string{"-external-circuit", "missing()", "./sum"},
			code:   exitError,
			stdout: []string{sum + "error: the generated test did not run\n"},
			stderr: "undefined: missing\ngnarkspect: go test: exit status 1, in " + extName("sum") + "\nAn -external-circuit expression is compiled inside the external test package and has to give a frontend.Circuit there.\n",
		},
		{
			name:   "the external test package by its own name",
			args:   []string{"-external-circuit", "sum_test.Same", "./sum"},
			code:   exitError,
			stderr: `gnarkspect: -external-circuit "sum_test.Same": the expression is compiled inside package sum_test, where the names of the package are written without "sum_test."` + "\n",
		},
		{
			name:   "a package without an external test package",
			args:   []string{"-external-circuit", "wrapper", "./plain"},
			code:   exitError,
			stderr: "gnarkspect: -external-circuit names circuits of the external test package of example.org/target/plain, and that package has none: no _test.go file of its directory says package plain_test\n",
		},
		{
			name:   "two packages",
			args:   []string{"-external-circuit", "wrapper", "./rec", "./sum"},
			code:   exitError,
			stderr: "gnarkspect: -external-circuit names circuits of the external test package of one package, and ./rec ./sum matches 2\n",
		},
		{
			name:   "with -circuit",
			args:   []string{"-external-circuit", "wrapper", "-circuit", "Outer", "./rec"},
			code:   exitError,
			stderr: "gnarkspect: -circuit names circuits of a package and -external-circuit circuits of its external test package, which are compiled apart: give them in two runs\n",
		},
	})

	// In a run without the flag the type is passed over, and an entry of the
	// allow file accepts that under the name of the package, whose run names
	// the type. The external test package is not in that run, and an entry
	// under its name is not looked at, whatever it says.
	without, _, code := runOnce(t, "./rec")
	if want := "note: example.org/target/rec: declared in package rec_test; "; code != exitFindings || !strings.Contains(without, want) {
		t.Errorf("exit status %d, and the report lacks %q:\n%s", code, want, without)
	}
	file := filepath.Join(t.TempDir(), "allow.txt")
	write(t, file, "# example.org/target/rec\npassed over: wrapper\n")
	if stdout, stderr, code := runOnce(t, "-allow", file, "./rec"); code != exitFindings || stderr != "" || strings.Contains(apartFromNotGiven(t, stdout), "note: ") || strings.Contains(stdout, "# "+extName("rec")) {
		t.Errorf("with the type accepted under the package: exit status %d\n%s%s", code, stdout, stderr)
	}
	write(t, file, "# "+extName("rec")+"\npassed over: wrapper\npassed over: nothing\n")
	if stdout, stderr, code := runOnce(t, "-allow", file, "./rec"); code != exitFindings || stderr != "" || stdout != without {
		t.Errorf("with entries under the external test package: exit status %d, standard error %q, and the report is\n%s\nwant that of a run without the file\n%s", code, stderr, stdout, without)
	}

	// The document names the package as the report does.
	packages, order, passed, _, count := documentOf(t, "-external-circuit", "wrapper", "./rec")
	if want := []string{extName("rec")}; !reflect.DeepEqual(order, want) || count != 1 || !reflect.DeepEqual(packages[extName("rec")], []string{"wrapper"}) || len(passed) != 0 {
		t.Errorf("the document has the packages %q with %q, counts %d and passes over %q", order, packages[extName("rec")], count, passed)
	}
}

// With -mutate the external test package gives the witnesses of its own
// circuits, and its findings are reported like those of any package: on a
// line each with -each, accepted by an allow file, and in the document.
func TestRunExternalMutate(t *testing.T) {
	if v := os.Getenv("GNARKSPECT_WANT_GNARK"); v != "" {
		t.Skipf("scripts/test-gnark-versions.sh runs the command on gnark %s itself", v)
	}
	dir := targetModule(t)
	externalMutateModule(t, dir)
	enter(t, dir)
	before := snapshot(t, dir)

	hintAt := fmt.Sprintf("%s:%d", filepath.FromSlash("div/division_test.go"), lineOf(t, externalDivision, "out, err := api.Compiler().NewHint("))
	spareAt := fmt.Sprintf("%s:%d", filepath.FromSlash("div/fn_test.go"), lineOf(t, externalDivisionFunc, "Spare "))
	const (
		square   = "# example.org/target/div\n== Square\ngnarkspect: gnark v0.9.0, R1CS, 2 constraints, 1 public and 1 secret inputs: 0 unconstrained; no hints\n" + saidNoWitness
		division = "== division\ngnarkspect: gnark v0.9.0, R1CS, 21 constraints, 3 public and 0 secret inputs: 0 unconstrained; 18 hint outputs: 0 unused\n"
		moved    = "gnarkspect: witness 1 of 1: 3 hint calls, 2 of gnark's own left as they are, \"Quotient\" named as an output; 71 of 71 mutations tried: 1 accepted\n"
		finding  = "free-public-output: public input \"Quotient\" can be 2 in place of 3 for the same secret inputs, with outputs 0, 1 of hint \"example.org/target/div_test.divMod\" 2, 7 in place of 3, 2 (inputs 17, 5)\n"
		spare    = "== spare\ngnarkspect: gnark v0.9.0, R1CS, 1 constraints, 1 public and 3 secret inputs: 3 unconstrained; no hints\n"
		counted  = "gnarkspect: 3 circuits in 2 packages: 1 with unconstrained inputs, 0 with unused hint outputs, 0 could not be checked; 1 mutated: 0 with free hint outputs, %d with free public outputs\n"
	)
	// The hint has the path the external test package has in the test
	// binary, and its call is found in that package's files.
	called := "note: hint \"example.org/target/div_test.divMod\" is passed to NewHint at " + hintAt + "; a compiled system does not record which call a finding is about, and it may be one that is not listed\n"
	together := spareAt + ": unconstrained-input: 3 secret inputs \"Spare_*\" (first at wire 2) appear in no constraint\n"
	ext := "# " + extName("div") + "\n"

	t.Run("-mutate", func(t *testing.T) {
		wantRun(t, []string{"-mutate", "./div"}, exitFindings,
			square+ext+division+"gnarkspect: witness 1 of 1: 3 hint calls, 2 of gnark's own left as they are; 17 of 17 mutations tried: 0 accepted\n"+
				spare+together+saidNoWitness+saidNoOutput+saidNotSound+fmt.Sprintf(counted, 0), "")
	})
	t.Run("-mutate -output", func(t *testing.T) {
		wantRun(t, []string{"-mutate", "-output", "Quotient", "./div"}, exitFindings,
			square+ext+division+moved+finding+called+spare+together+saidNoWitness+saidNotSound+fmt.Sprintf(counted, 1), "")
	})
	t.Run("-each", func(t *testing.T) {
		each := ""
		for i := 0; i < 3; i++ {
			each += fmt.Sprintf("%s: unconstrained-input: secret input \"Spare_%d\" (wire %d) appears in no constraint\n", spareAt, i, i+2)
		}
		wantRun(t, []string{"-mutate", "-output", "Quotient", "-each", "./div"}, exitFindings,
			square+ext+division+moved+finding+called+spare+each+saidNoWitness+saidNotSound+fmt.Sprintf(counted, 1), "")
	})
	t.Run("-allow", func(t *testing.T) {
		file := filepath.Join(t.TempDir(), "allow.txt")
		write(t, file, ext+"== division\n"+finding+"== spare\n"+together)
		stdout, stderr, code := runOnce(t, "-mutate", "-output", "Quotient", "-allow", file, "./div")
		if code != exitClean || stderr != "" || strings.Contains(stdout, "free-public-output:") || strings.Contains(stdout, "unconstrained-input:") {
			t.Errorf("exit status %d with every finding accepted:\n%s%s", code, stdout, stderr)
		}
		for _, want := range []string{ext + division, "71 of 71 mutations tried: 1 accepted; 1 finding allowed\n", "0 unconstrained, 3 allowed; no hints\n"} {
			if !strings.Contains(stdout, want) {
				t.Errorf("the report lacks %q:\n%s", want, stdout)
			}
		}
		// The same lines under the package itself are about nothing there.
		write(t, file, "# example.org/target/div\n== division\n"+finding)
		if _, stderr, code := runOnce(t, "-mutate", "-output", "Quotient", "-allow", file, "./div"); code != exitError || !strings.Contains(stderr, "example.org/target/div has no circuit division; delete the line") {
			t.Errorf("exit status %d for an entry under the package itself:\n%s", code, stderr)
		}
	})
	t.Run("-json", func(t *testing.T) {
		stdout, _, code := runOnce(t, "-json", "-mutate", "-output", "Quotient", "./div")
		var doc struct {
			ExitStatus int `json:"exit_status"`
			Summary    struct {
				Packages, Circuits int
				Mutation           struct {
					Circuits   int
					FreePublic int `json:"with_free_public_outputs"`
				}
			} `json:"summary"`
			Packages []struct {
				Package  string `json:"package"`
				Circuits []struct {
					Circuit   string `json:"circuit"`
					Mutations []struct {
						Findings []struct {
							Check, Hint, Key string
							Public           string `json:"public_input"`
							Sites            []struct {
								File string
								Line int
							} `json:"call_sites"`
						} `json:"findings"`
					} `json:"mutations"`
				} `json:"circuits"`
			} `json:"packages"`
		}
		if err := json.Unmarshal([]byte(stdout), &doc); err != nil {
			t.Fatalf("%v\n%s", err, stdout)
		}
		if code != exitFindings || doc.ExitStatus != code || doc.Summary.Packages != 2 || doc.Summary.Circuits != 3 || doc.Summary.Mutation.Circuits != 1 || doc.Summary.Mutation.FreePublic != 1 {
			t.Errorf("exit status %d, and the document says %d with the summary %+v", code, doc.ExitStatus, doc.Summary)
		}
		if len(doc.Packages) != 2 || doc.Packages[1].Package != extName("div") || len(doc.Packages[1].Circuits) != 2 {
			t.Fatalf("the document has the packages %+v", doc.Packages)
		}
		division := doc.Packages[1].Circuits[0]
		if division.Circuit != "division" || len(division.Mutations) != 1 || len(division.Mutations[0].Findings) != 1 {
			t.Fatalf("the document has %+v for division", division)
		}
		f := division.Mutations[0].Findings[0]
		if f.Check != "free-public-output" || f.Hint != "example.org/target/div_test.divMod" || f.Public != "Quotient" || f.Key != "free-public-output:Quotient@example.org/target/div_test.divMod#0,1" {
			t.Errorf("the document has the finding %+v", f)
		}
		if len(f.Sites) != 1 || f.Sites[0].File != "div/division_test.go" || f.Sites[0].Line != lineOf(t, externalDivision, "out, err := api.Compiler().NewHint(") {
			t.Errorf("the document has the call sites %+v", f.Sites)
		}
	})
	// A witness under the name of a circuit of the package it tests is for
	// nothing, and the line says where it goes.
	t.Run("a witness for a circuit of the package it tests", func(t *testing.T) {
		wantRun(t, []string{"-mutate", "./keys"}, exitError,
			"# example.org/target/keys\n== Plain\ngnarkspect: gnark v0.9.0, R1CS, 1 constraints, 1 public and 1 secret inputs: 0 unconstrained; no hints\n"+saidNoWitness+
				"# "+extName("keys")+"\n"+
				"error: GnarkspectWitnesses: \"Plain\" is not the name of a circuit of the package; a key is the name a circuit is reported under, after \"== \". "+
				"The package is keys_test: a witness for a circuit of package keys is given by a GnarkspectWitnesses declared in package keys itself\n"+
				"== held\ngnarkspect: gnark v0.9.0, R1CS, 1 constraints, 1 public and 0 secret inputs: 0 unconstrained; no hints\n"+
				"gnarkspect: witness 1 of 1: 0 hint calls; 0 of 0 mutations tried: 0 accepted\n"+saidNoOutput+saidNotSound+
				"gnarkspect: 2 circuits in 2 packages: 0 with unconstrained inputs, 0 with unused hint outputs, 1 could not be checked; 1 mutated: 0 with free hint outputs, 0 with free public outputs\n", "")
	})
	// The circuits named, and the witnesses the function gives for them.
	t.Run("-external-circuit", func(t *testing.T) {
		wantRun(t, []string{"-mutate", "-output", "Quotient", "-external-circuit", "division", "./div"}, exitFindings,
			ext+division+moved+finding+called+saidNotSound, "")
	})
	// The witnesses of the external test package are for its circuits: a
	// circuit named with -circuit is one of the package, and the run stops
	// with where its witnesses go.
	t.Run("-circuit", func(t *testing.T) {
		wantRun(t, []string{"-mutate", "-circuit", "Square", "./div"}, exitError, "",
			"gnarkspect: example.org/target/div: GnarkspectWitnesses is declared in package div_test, and its witnesses are for the circuits of that package, which -external-circuit names; for a circuit named with -circuit it has to be in package div itself, in a _test.go file\n")
	})
	// Each package has the witnesses of its own function, in a run of both
	// and in one of a circuit that -circuit names.
	t.Run("witnesses in the package and in its external test package", func(t *testing.T) {
		const own = "# example.org/target/own\n== Square\ngnarkspect: gnark v0.9.0, R1CS, 2 constraints, 1 public and 1 secret inputs: 0 unconstrained; no hints\n" +
			"gnarkspect: witness 1 of 1: 0 hint calls; 0 of 0 mutations tried: 0 accepted\n"
		wantRun(t, []string{"-mutate", "-circuit", "Square", "./own"}, exitClean, own+saidNoOutput+saidNotSound, "")
		stdout, stderr, code := runOnce(t, "-mutate", "./own")
		for _, want := range []string{
			own + "# " + extName("own") + "\n" + division + "gnarkspect: witness 1 of 1: 3 hint calls, 2 of gnark's own left as they are; 17 of 17 mutations tried: 0 accepted\n",
			"; 2 mutated: 0 with free hint outputs, 0 with free public outputs\n",
		} {
			if !strings.Contains(stdout, want) {
				t.Errorf("the report lacks %q:\n%s%s", want, stdout, stderr)
			}
		}
		if code != exitFindings {
			t.Errorf("exit status %d, want %d", code, exitFindings)
		}
	})
	// The witnesses of the package are for its circuits: a circuit named
	// with -external-circuit is one of the external test package, and the
	// run stops with where its witnesses go, the package having some or not.
	t.Run("-external-circuit, witnesses in the package alone", func(t *testing.T) {
		wantRun(t, []string{"-mutate", "-external-circuit", "held", "./inner"}, exitError, "",
			"gnarkspect: example.org/target/inner: GnarkspectWitnesses is declared in package inner, and its witnesses are for the circuits of that package, which -circuit names; for a circuit named with -external-circuit it has to be in package inner_test, in a _test.go file of the same directory\n")
		wantRun(t, []string{"-mutate", "-external-circuit", "held", "./bare"}, exitError, "",
			"gnarkspect: -mutate needs a witness to solve a circuit with, and package bare_test gives none. Declare func GnarkspectWitnesses() map[string][]frontend.Circuit in a _test.go file of that package, the external test package: a key is the name a circuit is reported under, and the values are that circuit with its inputs set\n")
		// Named with -circuit, the circuit of the package has its witnesses.
		if stdout, stderr, code := runOnce(t, "-mutate", "-circuit", "Plain", "./inner"); code != exitClean || !strings.Contains(stdout, "gnarkspect: witness 1 of 1: ") {
			t.Errorf("exit status %d for -circuit Plain ./inner:\n%s%s", code, stdout, stderr)
		}
	})
	// With -gnark-hints the two calls of gnark's own are mutated too.
	t.Run("-gnark-hints", func(t *testing.T) {
		stdout, stderr, code := runOnce(t, "-mutate", "-gnark-hints", "./div")
		if want := ext + division + "gnarkspect: witness 1 of 1: 3 hint calls; 52 of 52 mutations tried: 0 accepted\n"; code != exitFindings || !strings.Contains(stdout, want) {
			t.Errorf("exit status %d, and the report lacks %q:\n%s%s", code, want, stdout, stderr)
		}
	})

	if after := snapshot(t, dir); !reflect.DeepEqual(before, after) {
		t.Errorf("the module was modified:\nbefore %v\nafter  %v", before, after)
	}
}

// What stands beside a package in the file system does not change what its
// external test package is: a directory with its name, with a module of its
// own in it or with files no build takes, and a directory beside the module
// for the package at the module's root. A package whose path already ends
// in _test has an external test package like any other.
func TestRunExternalBesideDirectories(t *testing.T) {
	if v := os.Getenv("GNARKSPECT_WANT_GNARK"); v != "" {
		t.Skipf("scripts/test-gnark-versions.sh runs the command on gnark %s itself", v)
	}
	dir := targetModule(t)
	for _, pkg := range []string{"nested", "ignored", "deep_test"} {
		write(t, filepath.Join(dir, pkg, "c.go"), named(extOuter, pkg))
		write(t, filepath.Join(dir, pkg, "outer_test.go"), named(extWrapper, pkg))
		write(t, filepath.Join(dir, pkg, "fn_test.go"), named(extWrapperFunc, pkg))
	}
	write(t, filepath.Join(dir, "nested_test", "go.mod"), "module example.org/elsewhere\n\ngo 1.19\n")
	write(t, filepath.Join(dir, "nested_test", "c.go"), "package elsewhere\n")
	write(t, filepath.Join(dir, "ignored_test", "tools.go"), "//go:build ignore\n\npackage main\n\nfunc main() {}\n")
	write(t, filepath.Join(dir, "root.go"), named(extOuter, "target"))
	write(t, filepath.Join(dir, "outer_test.go"), strings.Replace(named(extWrapper, "target"), `"example.org/target/target"`, `"example.org/target"`, 1))
	write(t, filepath.Join(dir, "fn_test.go"), named(extWrapperFunc, "target"))
	write(t, filepath.Join(dir+"_test", "c.go"), "package beside\n")
	enter(t, dir)
	before := snapshot(t, dir)

	for _, c := range []struct{ arg, path string }{
		{"./nested", "example.org/target/nested"},
		{"./ignored", "example.org/target/ignored"},
		{"./deep_test", "example.org/target/deep_test"},
		{".", "example.org/target"},
	} {
		t.Run(c.arg, func(t *testing.T) {
			stdout, stderr, code := runOnce(t, c.arg)
			for _, want := range []string{
				"# " + c.path + "\n== Outer\n",
				"# " + c.path + "_test [" + c.path + ".test]\n== wrapper\n",
				"gnarkspect: 2 circuits in 2 packages: 2 with unconstrained inputs, 0 with unused hint outputs, 0 could not be checked\n",
			} {
				if !strings.Contains(stdout, want) {
					t.Errorf("the report lacks %q:\n%s%s", want, stdout, stderr)
				}
			}
			if code != exitFindings || stderr != "" || strings.Contains(stdout, "passed over") {
				t.Errorf("exit status %d, standard error %q:\n%s", code, stderr, stdout)
			}
		})
	}
	if after := snapshot(t, dir); !reflect.DeepEqual(before, after) {
		t.Errorf("the module was modified:\nbefore %v\nafter  %v", before, after)
	}
}

// An entry of the allow file is looked at when the run checks the package
// its section names, and not otherwise: the section of the external test
// package in a run of the package's circuits, the section of the package in
// a run of the external test package's, and the section of an external test
// package that gives the run nothing. One file then serves all of them.
func TestRunExternalAllowSections(t *testing.T) {
	if v := os.Getenv("GNARKSPECT_WANT_GNARK"); v != "" {
		t.Skipf("scripts/test-gnark-versions.sh runs the command on gnark %s itself", v)
	}
	dir := targetModule(t)
	externalFunctionModule(t, dir)
	// gone: as rec, without the function. Its allow file was saved while
	// the external test package had it.
	write(t, filepath.Join(dir, "gone", "gone.go"), named(extOuter, "gone"))
	write(t, filepath.Join(dir, "gone", "outer_test.go"), named(extWrapper, "gone"))
	write(t, filepath.Join(dir, "part", "part.go"), named(extPlain, "part"))
	write(t, filepath.Join(dir, "part", "part_test.go"), `package part_test

import "github.com/consensys/gnark/frontend"

type given struct {
	X frontend.Variable `+"`"+`gnark:",public"`+"`"+`
}

func (c *given) Define(api frontend.API) error {
	api.AssertIsEqual(c.X, 1)
	return nil
}

type spare struct {
	X frontend.Variable `+"`"+`gnark:",public"`+"`"+`
}

func (c *spare) Define(api frontend.API) error {
	api.AssertIsEqual(c.X, 2)
	return nil
}

func GnarkspectCircuits() map[string]frontend.Circuit {
	return map[string]frontend.Circuit{"given": &given{}}
}
`)
	enter(t, dir)
	files := t.TempDir()

	const allowed = "gnarkspect: gnark v0.9.0, R1CS, 1 constraints, 1 public and 2 secret inputs: 0 unconstrained, 1 allowed; no hints\n"
	own, ext := "# example.org/target/both\n== Same\n", "# "+extName("both")+"\n== Same\n"
	saved := filepath.Join(files, "saved.txt")
	report, _, _ := runOnce(t, "./both")
	write(t, saved, report)

	t.Run("the saved report, in a run of both", func(t *testing.T) {
		stdout, stderr, code := runOnce(t, "-allow", saved, "./both")
		if code != exitClean || stderr != "" || !strings.Contains(stdout, own+allowed+ext+allowed) {
			t.Errorf("exit status %d:\n%s%s", code, stdout, stderr)
		}
	})
	t.Run("the saved report, with -circuit", func(t *testing.T) {
		wantRun(t, []string{"-allow", saved, "-circuit", "Same", "./both"}, exitClean, own+allowed+plainRun, "")
	})
	t.Run("the saved report, with -external-circuit", func(t *testing.T) {
		wantRun(t, []string{"-allow", saved, "-external-circuit", "Same", "./both"}, exitClean, ext+allowed+plainRun, "")
	})
	t.Run("the section of an external test package that is not in the run", func(t *testing.T) {
		file := filepath.Join(files, "gone.txt")
		write(t, file, "# "+extName("gone")+"\n== wrapper\n"+filepath.FromSlash("gone/outer_test.go")+":13: unconstrained-input: secret input \"Loose\" (wire 3) appears in no constraint\n== left\nskipped: not there any more\npassed over: wrapper\npassed over: nothing\n")
		without, _, _ := runOnce(t, "./gone")
		stdout, stderr, code := runOnce(t, "-allow", file, "./gone")
		if code != exitFindings || stderr != "" || stdout != without {
			t.Errorf("exit status %d, standard error %q, and the report is\n%s\nwant %d, nothing, and the report of a run without the file\n%s", code, stderr, stdout, exitFindings, without)
		}
		document, _, code := runOnce(t, "-json", "-allow", file, "./gone")
		if code != exitFindings || strings.Contains(document, "stale_allow_entries") || !strings.Contains(document, `"exit_status": 1`) {
			t.Errorf("exit status %d, and the document is\n%s", code, document)
		}
	})

	// part: the function of the external test package gives a circuit of one
	// of its two types. The package is in the run, so an entry of its section
	// that says the other is passed over is read: it takes the note away, and
	// one that names no such type is an error.
	t.Run("a passed over entry under an external test package that is in the run", func(t *testing.T) {
		const note = "note: example.org/target/part: declared in package part_test; "
		if stdout, _, code := runOnce(t, "./part"); code != exitClean || !strings.Contains(stdout, note) || !strings.Contains(stdout, "# "+extName("part")+"\n== given\n") {
			t.Fatalf("exit status %d, and the report is\n%s", code, stdout)
		}
		file := filepath.Join(files, "part.txt")
		write(t, file, "# "+extName("part")+"\npassed over: spare\n")
		if stdout, stderr, code := runOnce(t, "-allow", file, "./part"); code != exitClean || stderr != "" || strings.Contains(apartFromNotGiven(t, stdout), "note: ") {
			t.Errorf("exit status %d:\n%s%s", code, stdout, stderr)
		}
		write(t, file, "# "+extName("part")+"\npassed over: nothing\n")
		wantStale := file + ":2: " + extName("part") + " has no type nothing that the run passes over; delete the line\n"
		if _, stderr, code := runOnce(t, "-allow", file, "./part"); code != exitError || !strings.Contains(stderr, wantStale) {
			t.Errorf("exit status %d, standard error\n%s\nwant %d and %q", code, stderr, exitError, wantStale)
		}
	})

	// A section the run does check is read as before: an entry of it that
	// matches nothing is an error, whichever flag named the circuit.
	stale := filepath.Join(files, "stale.txt")
	write(t, stale, own+"x.go:1: unconstrained-input: secret input \"Gone\" (wire 9) appears in no constraint\n"+
		ext+"x.go:1: unconstrained-input: secret input \"Gone\" (wire 9) appears in no constraint\n")
	for _, c := range []struct {
		args  []string
		wants []string
	}{
		{[]string{"./both"}, []string{"Same in example.org/target/both has no finding", "Same in " + extName("both") + " has no finding"}},
		{[]string{"-circuit", "Same", "./both"}, []string{"Same in example.org/target/both has no finding"}},
		{[]string{"-external-circuit", "Same", "./both"}, []string{"Same in " + extName("both") + " has no finding"}},
	} {
		t.Run("an entry that matches nothing, "+strings.Join(c.args, " "), func(t *testing.T) {
			_, stderr, code := runOnce(t, append([]string{"-allow", stale}, c.args...)...)
			if code != exitError || strings.Count(stderr, "; delete the line\n") != len(c.wants) {
				t.Errorf("exit status %d, standard error\n%s", code, stderr)
			}
			for _, want := range c.wants {
				if !strings.Contains(stderr, want+" unconstrained-input: \"Gone\"; delete the line\n") {
					t.Errorf("standard error lacks %q:\n%s", want, stderr)
				}
			}
		})
	}
}

func TestExternalAllowSections(t *testing.T) {
	p, q := &listedPackage{ImportPath: "example.org/p", XTestGoFiles: []string{"x_test.go"}}, &listedPackage{ImportPath: "example.org/q", XTestGoFiles: []string{"x_test.go"}}
	ext := externalTest(p)
	names := func(pkgs []*listedPackage) string {
		var s []string
		for _, p := range pkgs {
			s = append(s, p.ImportPath)
		}
		return strings.Join(s, ", ")
	}
	for _, c := range []struct {
		name     string
		targets  []*target
		external bool
		want     string
	}{
		{"both in the run", []*target{{pkg: p}, {pkg: ext}, {pkg: q}}, false, "example.org/p, example.org/q, " + externalPath("example.org/p")},
		{"no external test package in the run", []*target{{pkg: p}, {pkg: q}}, false, "example.org/p, example.org/q"},
		{"a package with nothing to check beside its external test package", []*target{{pkg: ext}}, false, "example.org/p, example.org/q, " + externalPath("example.org/p")},
		{"-external-circuit", []*target{{pkg: ext}}, true, externalPath("example.org/p")},
	} {
		pkgs := []*listedPackage{p, q}
		if c.external {
			pkgs = pkgs[:1]
		}
		if got := names(allowSections(pkgs, c.targets, c.external)); got != c.want {
			t.Errorf("%s: the sections of %s are looked at, want %s", c.name, got, c.want)
		}
	}
}
