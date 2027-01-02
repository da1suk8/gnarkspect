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
// to report, and plain has no circuit. The packages tool and other each
// import a package that is nowhere, and uses imports tool, so the go command
// lists the five and exits with an error.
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
	listFailsPlain = `package plain

func Twice(n int) int { return 2 * n }
`
	listFailsTool = `package tool

import _ "example.org/target/gone"
`
	listFailsOther = `package other

import _ "example.org/target/lost"
`
	// A circuit in a package that has no error of its own.
	listFailsUses = `package uses

import (
	"github.com/consensys/gnark/frontend"

	_ "example.org/target/tool"
)

type Equal struct{ X, Y frontend.Variable }

func (c *Equal) Define(api frontend.API) error {
	api.AssertIsEqual(c.X, c.Y)
	return nil
}
`
)

// The allow file of TestRunListFails. Its first two entries are about
// packages that do not load, and the last is about a circuit that a package
// that loads does not have.
const listFailsAllow = `# example.org/target/uses
== Equal
unconstrained-input: secret input "X" (wire 1) appears in no constraint
# example.org/target/tool
passed over: Gone
# example.org/target/zk
== Missing
skipped: not there
`

// When the go command cannot load some of the packages a run is given, the
// run checks the ones that loaded and names each of the others in the report
// as not checked, with the go command's reason. Standard error starts with
// the go command's own errors, not the JSON of the listing, and ends with
// the packages that did not load. The exit status is 2. A run in which no
// package of the module loaded stops with the go command's errors.
func TestRunListFails(t *testing.T) {
	if v := os.Getenv("GNARKSPECT_WANT_GNARK"); v != "" {
		t.Skipf("scripts/test-gnark-versions.sh runs the command on gnark %s itself", v)
	}
	dir := targetModule(t)
	write(t, filepath.Join(dir, "zk", "circuit.go"), listFailsCircuit)
	write(t, filepath.Join(dir, "plain", "plain.go"), listFailsPlain)
	write(t, filepath.Join(dir, "tool", "tool.go"), listFailsTool)
	write(t, filepath.Join(dir, "other", "other.go"), listFailsOther)
	write(t, filepath.Join(dir, "uses", "circuit.go"), listFailsUses)
	// The allow file is outside the module.
	allow := filepath.Join(t.TempDir(), "stale.allow")
	write(t, allow, listFailsAllow)
	enter(t, dir)

	const (
		report = "# example.org/target/zk\n== Square\ngnarkspect: gnark v0.9.0, R1CS, 2 constraints, 1 public and 1 secret inputs: 0 unconstrained; no hints\n"
		// The line of a package that did not load, less the name of the
		// package that is nowhere.
		notChecked = "error: not checked: the go command could not load the package or one it imports: "
		gone       = "tool/tool.go:3:8: no required module provides package example.org/target/gone; to add it: go get example.org/target/gone"
		lost       = "other/other.go:3:8: no required module provides package example.org/target/lost; to add it: go get example.org/target/lost"
		broken     = "# example.org/target/other\n" + notChecked + lost + "\n" +
			"# example.org/target/tool\n" + notChecked + gone + "\n" +
			"# example.org/target/uses\n" + notChecked + gone + "\n"
		three   = "gnarkspect: not checked: 3 of the 5 packages matching ./... did not load: example.org/target/other example.org/target/tool example.org/target/uses\n"
		noTypes = "gnarkspect: no type in example.org/target/plain has a Define(frontend.API) error method; a circuit defined in a _test.go file has to be returned by GnarkspectCircuits or named with -circuit\n"
	)
	before := snapshot(t, dir)
	for _, tc := range []struct {
		name   string
		args   []string
		code   int
		stdout string   // all of standard output
		first  string   // what standard error starts with
		stderr []string // each has to appear
		last   string   // what standard error ends with
		quiet  bool     // standard error has no line about what was not checked
		not    []string // none may appear on standard error
	}{
		{
			// uses has no error of its own and did not load: it imports tool.
			// plain loaded and has no circuit, so the report has no word of it.
			name:   "every package below the current directory",
			code:   exitError,
			stdout: broken + report + plainRun + "gnarkspect: 1 circuits in 4 packages: 0 with unconstrained inputs, 0 with unused hint outputs, 3 could not be checked\n",
			first:  "gnarkspect: go list ./...: exit status 1\n",
			stderr: []string{"other/other.go:3:8: ", "example.org/target/lost", "tool/tool.go:3:8: ", "example.org/target/gone"},
			last:   three,
		},
		{
			name:   "as a document",
			args:   []string{"-json"},
			code:   exitError,
			stdout: listFailsDocument,
			first:  "gnarkspect: go list ./...: exit status 1\n",
			stderr: []string{"tool/tool.go:3:8: "},
			last:   three,
		},
		{
			// An entry of the allow file about a package that did not load is
			// not judged. One about a package that loaded is, as in any run.
			name:   "with entries of the allow file about packages that did not load",
			args:   []string{"-allow", allow},
			code:   exitError,
			stdout: broken + report + plainRun + "gnarkspect: 1 circuits in 4 packages: 0 with unconstrained inputs, 0 with unused hint outputs, 3 could not be checked\n",
			first:  "gnarkspect: go list ./...: exit status 1\n",
			stderr: []string{allow + ":8: example.org/target/zk has no circuit Missing; delete the line\n"},
			last:   three,
			not:    []string{allow + ":3", allow + ":5"},
		},
		{
			name:   "the packages that loaded",
			args:   []string{"example.org/target/plain", "example.org/target/zk"},
			code:   exitClean,
			stdout: report + plainRun,
		},
		{
			// Leaving out the package the go command's error names is not
			// enough, and the line says which package is.
			name: "a package that imports the one that does not load",
			args: []string{"./zk", "./uses"},
			code: exitError,
			stdout: report + "# example.org/target/uses\n" + notChecked + gone + "\n" + plainRun +
				"gnarkspect: 1 circuits in 2 packages: 0 with unconstrained inputs, 0 with unused hint outputs, 1 could not be checked\n",
			first:  "gnarkspect: go list ./zk ./uses: exit status 1\n",
			stderr: []string{"tool/tool.go:3:8: "},
			last:   "gnarkspect: not checked: 1 of the 2 packages matching ./zk ./uses did not load: example.org/target/uses\n",
		},
		{
			// A package of another module is not one a run can name.
			name:   "with a package of another module",
			args:   []string{"./zk", "./tool", "github.com/consensys/gnark/frontend"},
			code:   exitError,
			first:  "gnarkspect: go list ./zk ./tool github.com/consensys/gnark/frontend: exit status 1\n",
			stderr: []string{"tool/tool.go:3:8: "},
			last:   "gnarkspect: github.com/consensys/gnark/frontend is not in the module of the current directory\n",
		},
		{
			// The run has no report, and still names the package.
			name:   "no circuit in the package that loaded",
			args:   []string{"./plain", "./tool"},
			code:   exitError,
			first:  "gnarkspect: go list ./plain ./tool: exit status 1\n",
			stderr: []string{"tool/tool.go:3:8: "},
			last:   noTypes + "gnarkspect: not checked: 1 of the 2 packages matching ./plain ./tool did not load: example.org/target/tool\n",
		},
		{
			// The package that did not load is one of those the run was given.
			name:   "circuits named, of two packages",
			args:   []string{"-circuit", "Square", "./zk", "./tool"},
			code:   exitError,
			first:  "gnarkspect: go list ./zk ./tool: exit status 1\n",
			stderr: []string{"tool/tool.go:3:8: "},
			last: "gnarkspect: -circuit names circuits of one package, and ./zk ./tool matches 2\n" +
				"gnarkspect: not checked: 1 of the 2 packages matching ./zk ./tool did not load: example.org/target/tool\n",
		},
		{
			// The run stops at the listing: there is nothing to go on with.
			name:   "no package loads",
			args:   []string{"./tool", "./other"},
			code:   exitError,
			first:  "gnarkspect: go list ./tool ./other: exit status 1\n",
			stderr: []string{"other/other.go:3:8: ", "tool/tool.go:3:8: "},
			last:   "\tgo get example.org/target/lost\n\n",
			quiet:  true,
		},
		{
			name:   "only a package of another module loads",
			args:   []string{"./tool", "github.com/consensys/gnark/frontend"},
			code:   exitError,
			first:  "gnarkspect: go list ./tool github.com/consensys/gnark/frontend: exit status 1\n",
			stderr: []string{"tool/tool.go:3:8: "},
			last:   "\tgo get example.org/target/gone\n\n",
			quiet:  true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run(tc.args, &stdout, &stderr)
			if code != tc.code {
				t.Errorf("exit status %d, want %d", code, tc.code)
			}
			// Apart from the lines about the packages the run was not
			// given.
			report := apartFromNotGiven(t, stdout.String())
			stdout.Reset()
			stdout.WriteString(report)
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
			if tc.quiet && (strings.Contains(stderr.String(), "Nothing was checked") || strings.Contains(stderr.String(), "not checked")) {
				t.Errorf("stderr says what was not checked, and no package loaded")
			}
			for _, unwanted := range tc.not {
				if strings.Contains(stderr.String(), unwanted) {
					t.Errorf("stderr has %q", unwanted)
				}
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

// The document of TestRunListFails: the packages in the order of the report,
// each that did not load with its line among the errors of the package.
const listFailsDocument = `{
	"exit_status": 2,
	"summary": {
		"packages": 4,
		"circuits": 1,
		"with_unconstrained_inputs": 0,
		"with_unused_hint_outputs": 0,
		"not_checked": 3,
		"skipped": 0
	},
	"not_in_run": [],
	"packages": [
		{
			"package": "example.org/target/other",
			"errors": [
				"not checked: the go command could not load the package or one it imports: other/other.go:3:8: no required module provides package example.org/target/lost; to add it: go get example.org/target/lost"
			],
			"circuits": []
		},
		{
			"package": "example.org/target/tool",
			"errors": [
				"not checked: the go command could not load the package or one it imports: tool/tool.go:3:8: no required module provides package example.org/target/gone; to add it: go get example.org/target/gone"
			],
			"circuits": []
		},
		{
			"package": "example.org/target/uses",
			"errors": [
				"not checked: the go command could not load the package or one it imports: tool/tool.go:3:8: no required module provides package example.org/target/gone; to add it: go get example.org/target/gone"
			],
			"circuits": []
		},
		{
			"package": "example.org/target/zk",
			"circuits": [
				{
					"circuit": "Square",
					"checks": [
						{
							"check": "unconstrained-input",
							"status": "ran"
						},
						{
							"check": "unused-hint-output",
							"status": "ran"
						},
						{
							"check": "free-hint-output",
							"status": "not-run",
							"reason": "no-mutate"
						},
						{
							"check": "free-public-output",
							"status": "not-run",
							"reason": "no-mutate"
						}
					],
					"gnark": "v0.9.0",
					"system": "R1CS",
					"constraints": 2,
					"public_inputs": 1,
					"secret_inputs": 1,
					"hints_checked": true,
					"hint_outputs": 0,
					"unused_in_gnark_hints": 0,
					"findings": []
				}
			]
		}
	]
}
`

// A package with an error of its own has the go command list nothing at all
// unless it is asked for the packages with their errors. The others are
// checked all the same. A generic type of a package that loaded is not said
// to be passed over: the package that did not load may be the one whose
// GnarkspectCircuits returns a circuit of it.
func TestRunListFailsOwnError(t *testing.T) {
	if v := os.Getenv("GNARKSPECT_WANT_GNARK"); v != "" {
		t.Skipf("scripts/test-gnark-versions.sh runs the command on gnark %s itself", v)
	}
	dir := targetModule(t)
	write(t, filepath.Join(dir, "zk", "circuit.go"), listFailsCircuit+`
type Pair[T any] struct{ A, B frontend.Variable }

func (c *Pair[T]) Define(api frontend.API) error { return nil }
`)
	write(t, filepath.Join(dir, "plain", "plain.go"), listFailsPlain)
	enter(t, dir)
	runCasesIn(t, dir, []runCase{{
		name:   "every package loads",
		code:   exitClean,
		stdout: []string{"== Square\n", "needs type arguments: Pair (zk/circuit.go:15)\n"},
	}})
	write(t, filepath.Join(dir, "broken", "broken.go"), "func Lost() {}\n")
	write(t, filepath.Join(dir, "cycle", "cycle.go"), "package cycle\n\nimport _ \"example.org/target/cycle\"\n")
	const first = "# example.org/target/broken\nerror: not checked: the go command could not load the package or one it imports: broken/broken.go:1:1: expected 'package', found 'func'\n"
	runCasesIn(t, dir, []runCase{
		{
			name:       "two packages have an error of their own",
			code:       exitError,
			stdout:     []string{first + "# example.org/target/cycle\nerror: not checked: ", "import cycle not allowed", "\n# example.org/target/zk\n== Square\n", "\ngnarkspect: 1 circuits in 3 packages: 0 with unconstrained inputs, 0 with unused hint outputs, 2 could not be checked\n"},
			stderr:     "\ngnarkspect: not checked: 2 of the 4 packages matching ./... did not load: example.org/target/broken example.org/target/cycle\n",
			notStdouts: []string{"Pair", "example.org/target/plain"},
		},
		{
			name:       "the package named that has one, and the circuits",
			args:       []string{"./zk", "./broken"},
			code:       exitError,
			stdout:     []string{"== Square\n", first},
			stderr:     "broken/broken.go:1:1: expected 'package', found 'func'\ngnarkspect: not checked: 1 of the 2 packages matching ./zk ./broken did not load: example.org/target/broken\n",
			notStdouts: []string{"Pair", "gnarkspect: 1 circuits in 1 package"},
		},
	})
}

// The line of a package that did not load has one error, on one line, and
// the same one on every run: the go command gives the errors of what a
// package imports in an order that changes.
func TestLoadErrors(t *testing.T) {
	own := &loadError{Pos: "b/b.go:1:1", Err: "expected 'package', found 'func'"}
	gone := &loadError{Pos: "a/a.go:4:2", Err: "no required module provides package example.org/m/gone; to add it:\n\tgo get example.org/m/gone"}
	lost := &loadError{Pos: "a/a.go:5:2", Err: "no required module provides package example.org/m/lost"}
	cycle := &loadError{Err: "import cycle not allowed"}
	const goneLine = "a/a.go:4:2: no required module provides package example.org/m/gone; to add it: go get example.org/m/gone"
	for _, tc := range []struct {
		name string
		p    listedPackage
		want string
	}{
		{"no error", listedPackage{}, "it gave no reason"},
		{"its own", listedPackage{Error: own}, "b/b.go:1:1: expected 'package', found 'func'"},
		{"of what it imports, of two lines", listedPackage{DepsErrors: []*loadError{gone}}, goneLine},
		{"two, in the order of their text", listedPackage{DepsErrors: []*loadError{lost, gone}}, goneLine + " (and 1 more)"},
		{"the same two, the other way round", listedPackage{DepsErrors: []*loadError{gone, lost}}, goneLine + " (and 1 more)"},
		{"its own before the others", listedPackage{Error: own, DepsErrors: []*loadError{gone, lost}}, "b/b.go:1:1: expected 'package', found 'func' (and 2 more)"},
		{"one error given twice", listedPackage{Error: cycle, DepsErrors: []*loadError{cycle}}, "import cycle not allowed"},
	} {
		if got := tc.p.loadErrors(); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}
