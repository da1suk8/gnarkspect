package main

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// The module of TestRunListFails. The package zk has a circuit with nothing
// to report. The packages tool and other each import a package that is
// nowhere, so the go command lists them and exits with an error.
const (
	listFailsCircuit = `package zk

import "github.com/consensys/gnark/frontend"

type Square struct {
	X frontend.Variable
	Y frontend.Variable ` + "`gnark:\",public\"`" + `
}

func (c *Square) Define(api frontend.API) error {
	api.AssertIsEqual(api.Mul(c.X, c.X), c.Y)
	return nil
}
`
	listFailsTool = `package tool

import _ "example.org/target/gone"
`
	listFailsOther = `package other

import _ "example.org/target/lost"
`
)

// A run stops when the go command cannot load one of the packages it is
// given. What it prints then is the go command's own errors, not the JSON of
// the packages that did load, and after them what is left to do when some
// did.
func TestRunListFails(t *testing.T) {
	if v := os.Getenv("GNARKSPECT_WANT_GNARK"); v != "" {
		t.Skipf("scripts/test-gnark-versions.sh runs the command on gnark %s itself", v)
	}
	dir := targetModule(t)
	write(t, filepath.Join(dir, "zk", "circuit.go"), listFailsCircuit)
	write(t, filepath.Join(dir, "tool", "tool.go"), listFailsTool)
	write(t, filepath.Join(dir, "other", "other.go"), listFailsOther)
	enter(t, dir)

	advice := func(loaded, named string) string {
		return "\nNothing was checked: the run stops when the go command cannot load a package it is given. " +
			"It loaded " + loaded + " of the packages matching " + named + "; a run that names those and not the rest does not stop here.\n"
	}
	before := snapshot(t, dir)
	for _, tc := range []struct {
		name   string
		args   []string
		code   int
		stdout string   // has to appear, and nothing is printed when it is empty
		first  string   // what standard error starts with
		stderr []string // each has to appear
		last   string   // what standard error ends with, when not empty
		quiet  bool     // standard error has no line about what is left to do
	}{
		{
			name:   "every package below the current directory",
			code:   exitError,
			first:  "gnarkspect: go list ./...: exit status 1\n",
			stderr: []string{"other/other.go:3:8: ", "example.org/target/lost", "tool/tool.go:3:8: ", "example.org/target/gone"},
			last:   advice("1", "./..."),
		},
		{
			name:   "as a document",
			args:   []string{"-json"},
			code:   exitError,
			first:  "gnarkspect: go list ./...: exit status 1\n",
			stderr: []string{"tool/tool.go:3:8: "},
			last:   advice("1", "./..."),
		},
		{
			name:   "the packages named",
			args:   []string{"./zk", "./tool"},
			code:   exitError,
			first:  "gnarkspect: go list ./zk ./tool: exit status 1\n",
			stderr: []string{"tool/tool.go:3:8: "},
			last:   advice("1", "./zk ./tool"),
		},
		{
			// Nothing is said about a run that would get further: none of
			// these packages does.
			name:   "no package loads",
			args:   []string{"./tool", "./other"},
			code:   exitError,
			first:  "gnarkspect: go list ./tool ./other: exit status 1\n",
			stderr: []string{"other/other.go:3:8: ", "tool/tool.go:3:8: "},
			quiet:  true,
		},
		{
			// What the last line of the first case says to do.
			name:   "the package that loads, named alone",
			args:   []string{"./zk"},
			code:   exitClean,
			stdout: "# example.org/target/zk\n== Square\ngnarkspect: gnark v0.9.0, R1CS, 2 constraints, 1 public and 1 secret inputs: 0 unconstrained; no hints\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run(tc.args, &stdout, &stderr)
			if code != tc.code {
				t.Errorf("exit status %d, want %d", code, tc.code)
			}
			if stdout.String() != tc.stdout {
				t.Errorf("stdout is %q, want %q", stdout.String(), tc.stdout)
			}
			if !strings.HasPrefix(stderr.String(), tc.first) {
				t.Errorf("stderr does not start with %q", tc.first)
			}
			for _, want := range tc.stderr {
				if !strings.Contains(stderr.String(), want) {
					t.Errorf("stderr lacks %q", want)
				}
			}
			if !strings.HasSuffix(stderr.String(), tc.last) {
				t.Errorf("stderr does not end with %q", tc.last)
			}
			if tc.quiet && strings.Contains(stderr.String(), "Nothing was checked") {
				t.Errorf("stderr says what is left to do, and no package loaded")
			}
			// The listing is JSON: a line that is one bracket, and a line for
			// each field of each package.
			for _, unwanted := range []string{"{\n", `"ImportPath"`, `"Dir"`, `"Incomplete"`} {
				if strings.Contains(stderr.String(), unwanted) {
					t.Errorf("stderr has %q", unwanted)
				}
			}
			if t.Failed() {
				t.Logf("stdout:\n%s\nstderr:\n%s", stdout.String(), stderr.String())
			}
			if after := snapshot(t, dir); !reflect.DeepEqual(before, after) {
				t.Errorf("the module was modified:\nbefore %v\nafter  %v", before, after)
			}
		})
	}
}

func TestSomeLoaded(t *testing.T) {
	const said = "Nothing was checked: the run stops when the go command cannot load a package it is given. " +
		"It loaded 2 of the packages matching ./a/... ./b; a run that names those and not the rest does not stop here."
	const (
		a      = `{"ImportPath": "a", "Module": {"Main": true}}` + "\n"
		c      = `{"ImportPath": "c", "Incomplete": false, "Module": {"Main": true}}` + "\n"
		broken = `{"ImportPath": "b", "Incomplete": true, "Module": {"Main": true}}` + "\n"
		// A package of the standard library, and one of a module that the
		// current one requires.
		std      = `{"ImportPath": "fmt", "Standard": true}` + "\n"
		required = `{"ImportPath": "example.org/dep", "Module": {"Path": "example.org/dep"}}` + "\n"
	)
	for _, tc := range []struct {
		name, listing, want string
	}{
		{"nothing listed", "", ""},
		{"none loaded", broken + broken, ""},
		{"some loaded", a + broken + c, said},
		{"all that were listed loaded", a + c, said},
		{"packages of other modules are not counted", std + a + required + broken + c, said},
		{"only packages of other modules loaded", std + required + broken, ""},
		{"not a listing", a + c + `{"ImportPath": `, ""},
	} {
		if got := someLoaded(tc.listing, "./a/... ./b"); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}
