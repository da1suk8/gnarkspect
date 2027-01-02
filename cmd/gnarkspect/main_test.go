package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

func TestNewCircuit(t *testing.T) {
	for _, tc := range []struct{ in, label, expr string }{
		{"Transfer", "Transfer", "&Transfer{}"},
		{" Transfer ", "Transfer", "&Transfer{}"},
		{"NewTransfer(8)", "NewTransfer(8)", "NewTransfer(8)"},
		{"&Merkle{Path: make([]frontend.Variable, 3)}", "&Merkle{Path: make([]frontend.Variable, 3)}", "&Merkle{Path: make([]frontend.Variable, 3)}"},
	} {
		got, err := newCircuit(tc.in)
		if err != nil {
			t.Errorf("newCircuit(%q): %v", tc.in, err)
			continue
		}
		if got.Label != tc.label || got.Expr != tc.expr {
			t.Errorf("newCircuit(%q) = %+v, want label %q and expression %q", tc.in, got, tc.label, tc.expr)
		}
	}
	for _, in := range []string{"&Transfer{", "a b", ""} {
		if _, err := newCircuit(in); err == nil {
			t.Errorf("newCircuit(%q): no error", in)
		}
	}
}

// TestQualifiers: the names an expression uses for packages are the ones in
// front of a dot that it does not declare itself. Which of them the package
// declares is not for the syntax to say; TestRun has those.
func TestQualifiers(t *testing.T) {
	for _, tc := range []struct {
		expr string
		want []string
	}{
		{"&Transfer{}", nil},
		{"NewTransfer(8)", nil},
		// frontend is imported for every expression.
		{"&Merkle{Path: make([]frontend.Variable, 3)}", nil},
		{"New(config.Default())", []string{"config"}},
		// A type, a function and a constant, each named once, in the order
		// they are first seen. The name of a field is no package.
		{"&Batch{Leaves: make([]uints.U8, sizes.Width), Depth: sizes.Depth(cfg.Default().Limits.Max)}", []string{"uints", "sizes", "cfg"}},
		{"sdk.New[fr.Element](nil)", []string{"sdk", "fr"}},
		{"(*types.Circuit)(nil)", []string{"types"}},
		// What a function literal declares is its own: a parameter, a result,
		// a variable.
		{"func(c *Sum) frontend.Circuit { c.Terms = nil; return c }(&Sum{})", nil},
		{"func() (c *Sum, err error) { c = &Sum{}; c.Terms = nil; return }()", nil},
		{"func() *Sum { var c Sum; c.Terms = make([]frontend.Variable, 2); return &c }()", nil},
		{"func() *Sum { for i, c := range all { if c.Terms == nil { return &all[i] } }; return nil }()", nil},
		// A variable is declared after what it is set to, so the first sizes
		// here is the package and the others are the variable.
		{"func() *Sum { sizes := sizes.Default(); sizes.Terms = 2; return New(sizes) }()", []string{"sizes"}},
		// And a name is a package where the literal that declares it is over.
		{"New(func() int { big := 2; return big }(), big.NewInt(1))", []string{"big"}},
		// The names every Go file has, and the generated test's own.
		{"New(error.Error, gnarkspectFmt.Sprint())", nil},
	} {
		got, err := qualifiers(tc.expr)
		if err != nil {
			t.Errorf("qualifiers(%q): %v", tc.expr, err)
			continue
		}
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("qualifiers(%q) = %q, want %q", tc.expr, got, tc.want)
		}
	}
}

func TestNewImportFlag(t *testing.T) {
	for _, tc := range []struct{ in, name, path string }{
		{"math/bits", "", "math/bits"},
		{"example.org/zk/go-sizes", "", "example.org/zk/go-sizes"},
		{"rand=math/rand", "rand", "math/rand"},
		{"yaml=gopkg.in/yaml.v3", "yaml", "gopkg.in/yaml.v3"},
	} {
		got, err := newImportFlag(tc.in)
		if err != nil {
			t.Errorf("newImportFlag(%q): %v", tc.in, err)
			continue
		}
		if got.arg != tc.in || got.name != tc.name || got.path != tc.path {
			t.Errorf("newImportFlag(%q) = %+v, want name %q and path %q", tc.in, got, tc.name, tc.path)
		}
	}
	for in, want := range map[string]string{
		"":                   "want an import path, or name=path",
		"rand=":              "want an import path, or name=path",
		"-x":                 "want an import path, or name=path",
		"=math/rand":         `"" is not a name a package can be imported under`,
		"go-sizes=math/rand": `"go-sizes" is not a name a package can be imported under`,
		"_=math/rand":        `"_" is not a name a package can be imported under`,
		"type=math/rand":     `"type" is not a name a package can be imported under`,
		// The names the generated test has taken.
		"frontend=example.org/web/frontend": "frontend is gnark's frontend in a -circuit expression",
		"gnarkspectFmt=fmt":                 "a name that starts with gnarkspect is one of the generated test's own",
	} {
		if _, err := newImportFlag(in); err == nil || !strings.Contains(err.Error(), want) || !strings.HasPrefix(err.Error(), "-import "+in+": ") {
			t.Errorf("newImportFlag(%q): %v, want an error about -import %s with %q", in, err, in, want)
		}
	}
}

func TestCurveID(t *testing.T) {
	for in, want := range map[string]string{"bn254": "BN254", "bls12-381": "BLS12_381", "BW6_761": "BW6_761"} {
		if got, err := curveID(in); err != nil || got != want {
			t.Errorf("curveID(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"", "bn 254", "254", "bn254.ScalarField"} {
		if _, err := curveID(in); err == nil {
			t.Errorf("curveID(%q): no error", in)
		}
	}
}

// minGnark is written out in the command, and it has to be the gnark that
// gnarkspect's own go.mod asks for.
func TestMinGnark(t *testing.T) {
	gomod, err := os.ReadFile(filepath.Join("..", "..", "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	if want := "\t" + gnarkModule + " " + minGnark + "\n"; !strings.Contains(string(gomod), want) {
		t.Errorf("go.mod does not require %s %s", gnarkModule, minGnark)
	}
}

func TestOlderGnark(t *testing.T) {
	for _, tc := range []struct {
		version string // as gnarkVersion returns it
		want    bool
	}{
		{"v0.7.1", true},
		{"v0.8.1", true},
		{"v0.8.2-0.20230612160342-0bd1bc1a9cd0", true}, // a commit after v0.8.1
		{"v0.9.0-alpha", true},
		{"v0.9.0-alpha.0.20230823071912-63bc3eee88f4", true},
		{"v0.9.0", false},
		{"v0.9.1", false},
		{"v0.9.1-0.20231019175029-63bc3eee88f4", false},
		{"v0.16.5", false},
		{"v1.0.0", false},
		{"v0.10.0+incompatible", false},
		// Replaced, by a fork and by a directory: not for this to say.
		{"v0.8.0 => example.org/fork/gnark v0.9.1", false},
		{"v0.8.0 => ../gnark", false},
		{"", false},
		{"devel", false},
	} {
		if got := olderGnark(tc.version); got != tc.want {
			t.Errorf("olderGnark(%q) = %v, want %v", tc.version, got, tc.want)
		}
	}
}

func TestDiscover(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "a.go"), `package p

import "github.com/consensys/gnark/frontend"

type ByPointer struct{ X frontend.Variable }

func (c *ByPointer) Define(api frontend.API) error { return nil }

type ByValue struct{ X frontend.Variable }

func (c ByValue) Define(frontend.API) error { return nil }

// A method of another shape, and a function, are not what makes a circuit.
type NotACircuit struct{}

func (NotACircuit) Define(name string) error { return nil }

func Define(api frontend.API) error { return nil }

type NoResult struct{}

func (NoResult) Define(api frontend.API) {}
`)
	write(t, filepath.Join(dir, "b.go"), `package p

import fe "github.com/consensys/gnark/frontend"

type Aliased struct{}

func (*Aliased) Define(api fe.API) error { return nil }

// Left out: there is no telling what to instantiate it with.
type Generic[T any] struct{}

func (*Generic[T]) Define(api fe.API) error { return nil }
`)
	// A package's own name for frontend.API, declared in another file than
	// the Define that is written with it.
	write(t, filepath.Join(dir, "c.go"), `package p

type Named struct{}

func (*Named) Define(api API) error { return nil }

type NotNamed struct{}

func (*NotNamed) Define(api Other) error { return nil }

type Builtin struct{}

func (*Builtin) Define(api any) error { return nil }
`)
	write(t, filepath.Join(dir, "d.go"), `package p

import "github.com/consensys/gnark/frontend"

type API = frontend.API

// Not a name for it: a type of its own, and a Define that takes it is
// another method.
type Other frontend.API
`)
	got, listed, err := discover(&listedPackage{Dir: dir, Name: "p", GoFiles: []string{"a.go", "b.go", "c.go", "d.go"}})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"Aliased", "ByPointer", "ByValue", "Named"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("discover = %v, want %v", got, want)
	}
	if listed {
		t.Error("discover found a GnarkspectCircuits that is not there")
	}
}

// TestDiscoverCircuitsFunc: the function a package gives its circuits with is
// found wherever the generated test can call it, and nowhere else.
func TestDiscoverCircuitsFunc(t *testing.T) {
	const (
		declared = `package p

import "github.com/consensys/gnark/frontend"

func GnarkspectCircuits() map[string]frontend.Circuit { return nil }
`
		external = `package p_test

import "github.com/consensys/gnark/frontend"

func GnarkspectCircuits() map[string]frontend.Circuit { return nil }
`
		// The name is there, the function is not.
		mentioned = `package p

type lister struct{}

// GnarkspectCircuits is a method here, and a variable below.
func (lister) GnarkspectCircuits() int { return 0 }

func helper() { GnarkspectCircuits := 1; _ = GnarkspectCircuits }
`
		withParameter = `package p

import "github.com/consensys/gnark/frontend"

func GnarkspectCircuits(depth int) map[string]frontend.Circuit { return nil }
`
		twoResults = `package p

import "github.com/consensys/gnark/frontend"

func GnarkspectCircuits() (map[string]frontend.Circuit, error) { return nil, nil }
`
		// Not Go, and not this command's business: the name is not in it.
		broken = "package p\n\nfunc {\n"
	)
	for _, tc := range []struct {
		name                 string
		files, tests, xtests map[string]string
		listed               bool
		err                  string
	}{
		{name: "in a test file", tests: map[string]string{"p_test.go": declared}, listed: true},
		{name: "in a file that is not a test", files: map[string]string{"p.go": declared}, listed: true},
		{name: "nowhere", files: map[string]string{"p.go": "package p\n"}, tests: map[string]string{"p_test.go": "package p\n"}},
		{name: "the name, on something else", tests: map[string]string{"p_test.go": mentioned}},
		{name: "beside a test file that does not parse", tests: map[string]string{"a_test.go": broken, "p_test.go": declared}, listed: true},
		{name: "in the external test package", xtests: map[string]string{"x_test.go": external}},
		{
			name:  "with a parameter",
			tests: map[string]string{"p_test.go": withParameter},
			err:   "p_test.go:5:1: GnarkspectCircuits has to be declared as func GnarkspectCircuits() map[string]frontend.Circuit",
		},
		{
			name:  "with two results",
			files: map[string]string{"p.go": twoResults},
			err:   "p.go:5:1: GnarkspectCircuits has to be declared as func GnarkspectCircuits() map[string]frontend.Circuit",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := &listedPackage{Dir: t.TempDir(), ImportPath: "example.org/p", Name: "p"}
			for _, group := range []struct {
				files map[string]string
				names *[]string
			}{{tc.files, &p.GoFiles}, {tc.tests, &p.TestGoFiles}, {tc.xtests, &p.XTestGoFiles}} {
				for name, content := range group.files {
					write(t, filepath.Join(p.Dir, name), content)
					*group.names = append(*group.names, name)
				}
			}
			_, listed, err := discover(p)
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Errorf("discover: %v, want an error with %q", err, tc.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if listed != tc.listed {
				t.Errorf("discover says GnarkspectCircuits is declared: %v, want %v", listed, tc.listed)
			}
		})
	}
}

// The function that gives the witnesses is looked for the way
// GnarkspectCircuits is, and a declaration the generated test could not call
// is said to be one.
func TestDeclaresWitnesses(t *testing.T) {
	const (
		declared = `package p

import "github.com/consensys/gnark/frontend"

func GnarkspectWitnesses() map[string][]frontend.Circuit { return nil }
`
		external = `package p_test

import "github.com/consensys/gnark/frontend"

func GnarkspectWitnesses() map[string][]frontend.Circuit { return nil }
`
		withParameter = `package p

import "github.com/consensys/gnark/frontend"

func GnarkspectWitnesses(seed int64) map[string][]frontend.Circuit { return nil }
`
	)
	for _, tc := range []struct {
		name          string
		tests, xtests map[string]string
		declared      bool
		err           string
	}{
		{name: "in a test file", tests: map[string]string{"p_test.go": declared}, declared: true},
		{name: "nowhere", tests: map[string]string{"p_test.go": "package p\n\n// GnarkspectWitnesses is not here.\n"}},
		{
			name:   "in the external test package",
			xtests: map[string]string{"x_test.go": external},
			err:    "example.org/p: GnarkspectWitnesses is declared in package p_test; it has to be in package p itself",
		},
		{
			name:  "with a parameter",
			tests: map[string]string{"p_test.go": withParameter},
			err:   "p_test.go:5:1: GnarkspectWitnesses has to be declared as func GnarkspectWitnesses() map[string][]frontend.Circuit",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := &listedPackage{Dir: t.TempDir(), ImportPath: "example.org/p", Name: "p"}
			for name, content := range tc.tests {
				write(t, filepath.Join(p.Dir, name), content)
				p.TestGoFiles = append(p.TestGoFiles, name)
			}
			for name, content := range tc.xtests {
				write(t, filepath.Join(p.Dir, name), content)
				p.XTestGoFiles = append(p.XTestGoFiles, name)
			}
			got, err := declares(p, witnessesFunc, witnessesDecl)
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Errorf("declares: %v, want an error with %q", err, tc.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.declared {
				t.Errorf("declares says GnarkspectWitnesses is declared: %v, want %v", got, tc.declared)
			}
		})
	}
}

func TestRenderTest(t *testing.T) {
	data := testData{
		Package: "zk",
		Curve:   "BLS12_381",
		Builder: "scs",
		Circuits: []circuit{
			{Label: "Transfer", Expr: "&Transfer{}"},
			{Label: `New("a")`, Expr: `New("a")`},
		},
		Imports: []importSpec{
			{Name: "cfg", Path: "example.org/zk/config"},
			{Name: "sizes", Path: "example.org/zk/go-sizes"},
		},
		Sizing: sizeInFlag,
		Allowed: []allowedCircuit{
			{Label: `New("a")`, Findings: []allowedFinding{
				{ID: 4, Check: checkInput, Name: `odd"name`},
				{ID: 7, Check: checkHint, Name: "example.org/zk.pair", Output: 2},
			}},
		},
		Skipped: []skippedCircuit{
			{Label: "Transfer", ID: 9, Reason: `sized "elsewhere"`},
		},
		ResultFile: `/tmp/a "b"/result.json`,
	}
	src, err := renderTest(data)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"package zk\n",
		`"github.com/consensys/gnark/frontend/cs/scs"`,
		"gnarkspectECC.BLS12_381.ScalarField()",
		// On the gnark releases the tests run against, this option turns off a
		// check that is empty, so no run of the command would notice it gone.
		"gnarkspectBuilder.NewBuilder, c, frontend.IgnoreUnconstrainedInputs())",
		// An expression is a function of its own, outside the test function,
		// whose variables it would otherwise see.
		`{"Transfer", "Give -circuit an expression that sizes it.", gnarkspectExpr0},`,
		`{"New(\"a\")", "Give -circuit an expression that sizes it.", gnarkspectExpr1},`,
		"\n}\n\nfunc gnarkspectExpr0() frontend.Circuit { return gnarkspectCircuitOf(&Transfer{}) }\n",
		"\nfunc gnarkspectExpr1() frontend.Circuit { return gnarkspectCircuitOf(New(\"a\")) }\n",
		// The packages the expressions name, under the names they use, after
		// the imports of the test's own.
		"\tgnarkspectLib \"github.com/da1suk8/gnarkspect\"\n\n\tcfg \"example.org/zk/config\"\n\tsizes \"example.org/zk/go-sizes\"\n)\n",
		"allowed := map[string][]gnarkspectAllowed{\n\t\t\"New(\\\"a\\\")\": {\n",
		`{4, gnarkspectLib.Finding{Check: "unconstrained-input", Name: "odd\"name", Output: 0}},`,
		`{7, gnarkspectLib.Finding{Check: "unused-hint-output", Name: "example.org/zk.pair", Output: 2}},`,
		"skipped := map[string]gnarkspectSkipped{\n\t\t\"Transfer\": {9, \"sized \\\"elsewhere\\\"\"},\n",
		"Summary:      report.String(),\n",
		// The lines are the library's, each with the findings it puts on it.
		"for _, f := range line.Findings {\n\t\t\tlineOf[f.Wire] = len(r.Lines)\n\t\t}\n\t\tr.Lines = append(r.Lines, line.Text)\n",
		// Without -gnark-hints the outputs of gnark's own hints are counted
		// and not handed over, and their lines are left out.
		"if line.Findings[0].InGnark() {\n\t\t\tcontinue\n",
		// The note of a sparse system is asked of the library and put among
		// the lines: in front of the first line about a hint, or last.
		"note := report.Note()\n",
		"if line.Findings[0].Check == gnarkspectLib.CheckUnusedHintOutput {\n\t\t\taddNote()\n\t\t}\n",
		"\taddNote()\n\tinputs := map[string]bool{}\n",
		"r.UnusedInGnark++\n\t\t\t\t}\n\t\t\t\t// Counted, and handed over on request alone",
		`gnarkspectOS.WriteFile("/tmp/a \"b\"/result.json", data, 0o644)`,
	} {
		if !strings.Contains(string(src), want) {
			t.Errorf("generated test lacks %q", want)
		}
	}

	// The package's own functions are called only where there is one: the
	// names would not compile anywhere else. Without -mutate nothing is
	// solved either.
	for _, unwanted := range []string{"GnarkspectCircuits()", `gnarkspectSort "sort"`, "GnarkspectWitnesses()", "MutateHints", "gnarkspectBig", "gnarkspectErrors"} {
		if strings.Contains(string(src), unwanted) {
			t.Errorf("generated test has %q", unwanted)
		}
	}

	// With -mutate the test solves each circuit with the witnesses of the
	// package. An accepted finding is handed over as the key the library
	// gives it, so that the two cannot drift apart.
	mutated := data
	mutated.Mutate, mutated.Outputs, mutated.MaxRuns = true, []string{"Quotient", `odd"name`}, 25
	mutated.Allowed = []allowedCircuit{
		{Label: `New("a")`, Findings: data.Allowed[0].Findings, Free: []allowedFree{
			{ID: 11, Check: checkFreeHint, Hint: "example.org/zk.pair", Outputs: []int{0, 1}},
			{ID: 12, Check: checkFreePublic, Hint: "example.org/zk.pair", Outputs: []int{1}, Public: `odd"name`},
		}},
	}
	if src, err = renderTest(mutated); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"\tgnarkspectErrors \"errors\"\n",
		"\tgnarkspectBig \"math/big\"\n",
		"return GnarkspectWitnesses(), nil\n",
		`for _, name := range []string{"Quotient", "odd\"name"} {`,
		"gnarkspectLib.MutateOptions{GnarkHints: false, MaxRuns: 25, Outputs: outputs}",
		"allowedFree := map[string][]gnarkspectAllowedFree{\n\t\t\"New(\\\"a\\\")\": {\n",
		`{11, gnarkspectLib.FreeHintOutput{Check: "free-hint-output", Hint: "example.org/zk.pair", Outputs: []int{0, 1}, Public: ""}.Key()},`,
		`{12, gnarkspectLib.FreeHintOutput{Check: "free-public-output", Hint: "example.org/zk.pair", Outputs: []int{1}, Public: "odd\"name"}.Key()},`,
		// The lines are the library's here too.
		"for _, line := range report.Lines() {\n\t\tfor _, f := range line.Findings {\n\t\t\tadd(f, len(m.Lines))\n",
		// A witness under a name that is no circuit is an error of the
		// package.
		"for label := range witnesses {\n\t\tif !checked[label] {\n\t\t\tunknown = append(unknown, label)\n",
	} {
		if !strings.Contains(string(src), want) {
			t.Errorf("with -mutate the generated test lacks %q", want)
		}
	}
	// With -circuit the run is of some of the circuits, and a witness for
	// another is not a mistake. With -each a finding has its own line.
	mutated.Partial, mutated.Each, mutated.GnarkHints = true, true, true
	if src, err = renderTest(mutated); err != nil {
		t.Fatal(err)
	}
	for _, unwanted := range []string{"unknown = append(unknown, label)", "add(f, len(m.Lines))\n\t\t}\n\t\tm.Lines = append(m.Lines, line.Text)"} {
		if strings.Contains(string(src), unwanted) {
			t.Errorf("with -mutate, -circuit and -each the generated test has %q", unwanted)
		}
	}
	for _, want := range []string{
		"for _, f := range report.Findings {\n\t\tadd(f, len(m.Lines))\n\t\tm.Lines = append(m.Lines, f.String())\n\t}\n",
		"gnarkspectLib.MutateOptions{GnarkHints: true, MaxRuns: 25, Outputs: outputs}",
	} {
		if !strings.Contains(string(src), want) {
			t.Errorf("with -mutate, -circuit and -each the generated test lacks %q", want)
		}
	}

	data.GnarkHints = true
	if src, err = renderTest(data); err != nil {
		t.Fatal(err)
	}
	for _, unwanted := range []string{"handed over on request alone", "line.Findings[0].InGnark()"} {
		if strings.Contains(string(src), unwanted) {
			t.Errorf("with -gnark-hints the generated test still leaves out the outputs of gnark's own hints: it has %q", unwanted)
		}
	}

	// With -each a finding has the line the library prints for it alone, and
	// the lines of the library are not asked for.
	data.GnarkHints, data.Each = false, true
	if src, err = renderTest(data); err != nil {
		t.Fatal(err)
	}
	if want := "for _, f := range report.Findings {\n\t\tif f.Check == gnarkspectLib.CheckUnusedHintOutput {\n\t\t\taddNote()\n\t\t}\n\t\t// The findings about gnark's own hints are listed on request alone.\n\t\tif f.InGnark() {\n\t\t\tcontinue\n\t\t}\n\t\tlineOf[f.Wire] = len(r.Lines)\n\t\tr.Lines = append(r.Lines, f.String())\n\t}\n\taddNote()\n"; !strings.Contains(string(src), want) {
		t.Errorf("with -each the generated test lacks %q", want)
	}
	if unwanted := "report.Lines()"; strings.Contains(string(src), unwanted) {
		t.Errorf("with -each the generated test still has %q", unwanted)
	}

	// Without -circuit no expression names a package, and the test imports
	// what it needs itself and no more.
	data.Listed, data.Sizing, data.Imports = true, sizeInFunc, nil
	if src, err = renderTest(data); err != nil {
		t.Fatal(err)
	}
	if want := "\tgnarkspectLib \"github.com/da1suk8/gnarkspect\"\n)\n"; !strings.Contains(string(src), want) {
		t.Errorf("the generated test lacks %q", want)
	}
	for _, want := range []string{
		`gnarkspectSort "sort"`,
		"return GnarkspectCircuits(), nil\n",
		`{"Transfer", "Declare func GnarkspectCircuits() map[string]frontend.Circuit in a _test.go file of the package, and return the circuit from it with the slice sized.", gnarkspectExpr0},`,
		`gnarkspectCircuit{label, "GnarkspectCircuits has to size it.", func() frontend.Circuit { return c }}`,
	} {
		if !strings.Contains(string(src), want) {
			t.Errorf("for a package with GnarkspectCircuits the generated test lacks %q", want)
		}
	}
}

// TestParseAllow: an allow file is the lines of a report. What a line says
// past the name is not read, so an entry survives the wire ids moving. A
// "skipped" line leaves out the circuit it is under.
//
// The place a report puts in front of an input is not read either, so that a
// line is the same entry with the place, without it, and after it has moved.
//
// A line about several inputs is an entry like any other. Its name has a "*"
// where the inputs have an index, and how many inputs there are is past the
// check and before the name, where nothing is read.
func TestParseAllow(t *testing.T) {
	const file = `// Accepted on 2026-12-07.
# example.org/zk/circuit
== Transfer
gnarkspect: gnark v0.14.0, R1CS, 3 constraints, 2 public and 4 secret inputs: 2 unconstrained; no hints
unconstrained-input: public input "Amount" (wire 2) appears in no constraint
unconstrained-input: "Proof_Path_2"   bound by the caller

== NewMerkle(3)
error: something a report can say
unused-hint-output: output 1 of hint "example.org/zk/circuit.divMod" is read by no constraint and no other hint (wire 4)
# example.org/zk/other
== Wide
unused-hint-output: outputs 1, 2, 10 of hint "example.org/zk/other.split" are read by no constraint and no other hint in 8 calls (first at wire 1639)
== Probe
skipped: sized by the benchmark: the one that runs it
== Bare
skipped
== Placed
circuit.go:12: unconstrained-input: public input "Amount" (wire 2) appears in no constraint
../zk/the circuit.go:7:2: unconstrained-input: secret input "Proof_Path_2" (wire 6) appears in no constraint
C:\zk\circuit.go:9: unconstrained-input: "Fee" see fee.go:3: unconstrained-input: "Other"
// circuit.go:12: unconstrained-input: public input "Commented" (wire 2) appears in no constraint
error: compile: circuit.go:12: unconstrained-input: public input "NotThis" (wire 2) appears in no constraint
unconstrained-input: "Rate" as in rate.go:5: unconstrained-input: "Other"
note: for a public input, a PLONK verifier accepts only the value the proof was made with, but the circuit relates that value to nothing
hints.go:40: unused-hint-output: output 1 of hint "example.org/zk/other.split" is read by no constraint and no other hint (wire 4)
== Folded
circuit.go:9: unconstrained-input: 20 secret inputs "Proof_Path_*" (first at wire 6) appear in no constraint
unconstrained-input: 8 public inputs "Keys_1_Limbs_*" (first at wire 2) appear in no constraint
unconstrained-input: "Rows_*_*"
== Divide
free-hint-output: outputs 0, 1 of hint "example.org/zk/other.divMod" can be 2, 7 in place of 3, 2 with every constraint still satisfied (inputs 17, 5)
free-hint-output: output 0 of hint "example.org/zk/other.pair" can be 4 in place of 3 with every constraint still satisfied (inputs 3); likewise in 2 other calls
free-public-output: public input "Quotient" can be 2 in place of 3 for the same secret inputs, with outputs 0, 1 of hint "example.org/zk/other.divMod" 2, 7 in place of 3, 2 (inputs 17, 5)
hints.go:40: free-public-output: "a \"name\" with output 9 of hint \"x\" in it" with output 2 of hint "example.org/zk/other.divMod"   the verifier recomputes it
gnarkspect: witness 1 of 1: 1 hint call; 71 of 71 mutations tried: 3 accepted
gnarkspect: 7 circuits in 2 packages: 3 with unconstrained inputs, 2 with unused hint outputs, 1 could not be checked, 2 skipped; 1 mutated: 1 with free hint outputs, 1 with free public outputs
`
	got, err := parseAllow("allow.txt", []byte(strings.ReplaceAll(file, "\n", "\r\n")))
	if err != nil {
		t.Fatal(err)
	}
	want := []allowEntry{
		{line: 5, pkg: "example.org/zk/circuit", circuit: "Transfer", check: checkInput, name: "Amount"},
		{line: 6, pkg: "example.org/zk/circuit", circuit: "Transfer", check: checkInput, name: "Proof_Path_2"},
		{line: 10, pkg: "example.org/zk/circuit", circuit: "NewMerkle(3)", check: checkHint, name: "example.org/zk/circuit.divMod", output: 1},
		{line: 13, pkg: "example.org/zk/other", circuit: "Wide", check: checkHint, name: "example.org/zk/other.split", output: 1},
		{line: 13, pkg: "example.org/zk/other", circuit: "Wide", check: checkHint, name: "example.org/zk/other.split", output: 2},
		{line: 13, pkg: "example.org/zk/other", circuit: "Wide", check: checkHint, name: "example.org/zk/other.split", output: 10},
		{line: 15, pkg: "example.org/zk/other", circuit: "Probe", skip: true, reason: "sized by the benchmark: the one that runs it"},
		{line: 17, pkg: "example.org/zk/other", circuit: "Bare", skip: true},
		{line: 19, pkg: "example.org/zk/other", circuit: "Placed", check: checkInput, name: "Amount"},
		{line: 20, pkg: "example.org/zk/other", circuit: "Placed", check: checkInput, name: "Proof_Path_2"},
		{line: 21, pkg: "example.org/zk/other", circuit: "Placed", check: checkInput, name: "Fee"},
		// A line that starts with the check has no place in front, whatever
		// comes after the name.
		{line: 24, pkg: "example.org/zk/other", circuit: "Placed", check: checkInput, name: "Rate"},
		// Line 25 is the note a report of a sparse system has. It is no entry.
		{line: 26, pkg: "example.org/zk/other", circuit: "Placed", check: checkHint, name: "example.org/zk/other.split", output: 1},
		{line: 28, pkg: "example.org/zk/other", circuit: "Folded", check: checkInput, name: "Proof_Path_*"},
		{line: 29, pkg: "example.org/zk/other", circuit: "Folded", check: checkInput, name: "Keys_1_Limbs_*"},
		{line: 30, pkg: "example.org/zk/other", circuit: "Folded", check: checkInput, name: "Rows_*_*"},
		// The findings of -mutate. The outputs that took other values
		// together are one entry, and the values are not read. Where a
		// public input moved, its name comes first and the hint's after it.
		{line: 32, pkg: "example.org/zk/other", circuit: "Divide", check: checkFreeHint, name: "example.org/zk/other.divMod", outputs: []int{0, 1}},
		{line: 33, pkg: "example.org/zk/other", circuit: "Divide", check: checkFreeHint, name: "example.org/zk/other.pair", outputs: []int{0}},
		{line: 34, pkg: "example.org/zk/other", circuit: "Divide", check: checkFreePublic, name: "example.org/zk/other.divMod", outputs: []int{0, 1}, public: "Quotient"},
		{line: 35, pkg: "example.org/zk/other", circuit: "Divide", check: checkFreePublic, name: "example.org/zk/other.divMod", outputs: []int{2}, public: `a "name" with output 9 of hint "x" in it`},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d entries, want %d", len(got), len(want))
	}
	for i := range want {
		if !reflect.DeepEqual(*got[i], want[i]) {
			t.Errorf("entry %d = %+v, want %+v", i, *got[i], want[i])
		}
	}

	for _, tc := range []struct{ file, want string }{
		{"== Transfer\n", `allow.txt:1: a "== circuit" line has to come under a "# package" line`},
		{"# p\nunconstrained-input: \"A\"\n", `allow.txt:2: a finding has to come under a "# package" line and a "== circuit" line`},
		// A new package starts without a circuit.
		{"# p\n== C\n# q\nunconstrained-input: \"A\"\n", "allow.txt:4: a finding has to come under"},
		{"# p\n== C\nunconstrained-input: secret input <unnamed> (wire 4) appears in no constraint\n", "allow.txt:3: no quoted name"},
		{"# p\n== C\nunconstrained-input: \"A\n", "allow.txt:3: the name in"},
		{"# p\n== C\nunused-hint-output: \"p.h\"\n", `allow.txt:3: want "output N of hint"`},
		{"# p\n== C\nunused-hint-output: output one of hint \"p.h\"\n", `allow.txt:3: want "output N of hint"`},
		{"# p\n== C\nunconstrained-inputs: \"A\"\n", "allow.txt:3: not a line of a gnarkspect report"},
		{"Amount\n", "allow.txt:1: not a line of a gnarkspect report"},
		// A package is left out by not naming it on the command line.
		{"# p\nskipped\n", `allow.txt:2: a "skipped" line has to come under a "# package" line and a "== circuit" line`},
		{"# p\n== C\nskipped for now\n", "allow.txt:3: not a line of a gnarkspect report"},
		// In front of a finding goes a place and nothing else: a file, a
		// colon and a line number.
		{"# p\n== C\ncircuit.go: unconstrained-input: \"A\"\n", "allow.txt:3: not a line of a gnarkspect report"},
		{"# p\n== C\n:12: unconstrained-input: \"A\"\n", "allow.txt:3: not a line of a gnarkspect report"},
		{"# p\n== C\nsee: unconstrained-input: \"A\"\n", "allow.txt:3: not a line of a gnarkspect report"},
		{"# p\ncircuit.go:12: unconstrained-input: \"A\"\n", "allow.txt:2: a finding has to come under"},
		{"# p\n== C\ncircuit.go:12: unconstrained-input: secret input <unnamed> (wire 4) appears in no constraint\n", "allow.txt:3: no quoted name"},
		// A finding of -mutate is known by its outputs and its hint, and one
		// about a public input by all three.
		{"# p\n== C\nfree-hint-output: \"p.h\"\n", `allow.txt:3: want "output N of hint"`},
		{"# p\n== C\nfree-public-output: public input \"Q\" can be 2 in place of 3\n", `allow.txt:3: want "with output N of hint" and the name of the hint`},
		{"# p\n== C\nfree-public-output: output 0 of hint \"p.h\"\n", `allow.txt:3: want "with output N of hint" and the name of the hint`},
		{"# p\n== C\nfree-public-output: \"Q\" with output 0 of hint p.h\n", `allow.txt:3: want "with output N of hint" and the name of the hint`},
	} {
		if _, err := parseAllow("allow.txt", []byte(tc.file)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("parseAllow(%q) = %v, want an error with %q", tc.file, err, tc.want)
		}
	}
}

// TestRun runs the command against a module made for the test and checks, each
// time, that not one file of that module changed.
//
// The module is checked three times over: as it is, with two circuits in two
// packages that cannot be compiled from their zero value; after its packages
// have been given a GnarkspectCircuits function, which is what makes a run
// without arguments get through; and with functions that are wrong in the ways
// one can be.
//
// The module pins the gnark in this repository's go.mod, whatever gnark the
// tests themselves were built against: this package does not import gnark, so
// its tests cannot tell. scripts/test-gnark-versions.sh says so by setting
// GNARKSPECT_WANT_GNARK, and runs the command itself on a module that pins the
// gnark it is testing.
func TestRun(t *testing.T) {
	if v := os.Getenv("GNARKSPECT_WANT_GNARK"); v != "" {
		t.Skipf("scripts/test-gnark-versions.sh runs the command on gnark %s itself", v)
	}
	dir := targetModule(t)
	write(t, filepath.Join(dir, "zk", "circuit.go"), `package zk

import "github.com/consensys/gnark/frontend"

// Session forgets its nonce.
type Session struct {
	Square   frontend.Variable `+"`gnark:\",public\"`"+`
	Nonce    frontend.Variable `+"`gnark:\",public\"`"+`
	Preimage frontend.Variable
}

func (c *Session) Define(api frontend.API) error {
	api.AssertIsEqual(api.Mul(c.Preimage, c.Preimage), c.Square)
	return nil
}

// Product has to be sized before it is compiled.
type Product struct {
	Out     frontend.Variable `+"`gnark:\",public\"`"+`
	Factors []frontend.Variable
}

func NewProduct(n int) *Product { return &Product{Factors: make([]frontend.Variable, n)} }

func (c *Product) Define(api frontend.API) error {
	p := frontend.Variable(1)
	for i := range c.Factors {
		p = api.Mul(p, c.Factors[i])
	}
	api.AssertIsEqual(p, c.Out)
	return nil
}
`)

	write(t, filepath.Join(dir, "sum", "sum.go"), `package sum

import "github.com/consensys/gnark/frontend"

// Sum has to be sized before it is compiled as well, and forgets Spare.
type Sum struct {
	Total frontend.Variable `+"`gnark:\",public\"`"+`
	Spare frontend.Variable `+"`gnark:\",public\"`"+`
	Terms []frontend.Variable
}

func (c *Sum) Define(api frontend.API) error {
	total := frontend.Variable(0)
	for i := range c.Terms {
		total = api.Add(total, c.Terms[i])
	}
	api.AssertIsEqual(total, c.Total)
	return nil
}
`)

	write(t, filepath.Join(dir, "plain", "plain.go"), "package plain\n\nfunc Double(x int) int { return 2 * x }\n")
	write(t, filepath.Join(dir, "deep", "cube", "cube.go"), `package cube

import "github.com/consensys/gnark/frontend"

// Cube uses both of its inputs.
type Cube struct {
	Out frontend.Variable `+"`gnark:\",public\"`"+`
	In  frontend.Variable
}

func (c *Cube) Define(api frontend.API) error {
	api.AssertIsEqual(api.Mul(c.In, c.In, c.In), c.Out)
	return nil
}
`)

	write(t, filepath.Join(dir, "hints", "hints.go"), `package hints

import (
	"math/big"

	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
)

func pair(_ *big.Int, in, out []*big.Int) error {
	out[0].Set(in[0])
	out[1].Set(in[0])
	return nil
}

// Dropper drops what one of gnark's own hints returns, and the second output
// of its own hint.
type Dropper struct {
	Square   frontend.Variable `+"`gnark:\",public\"`"+`
	Preimage frontend.Variable
}

func (c *Dropper) Define(api frontend.API) error {
	api.AssertIsEqual(api.Mul(c.Preimage, c.Preimage), c.Square)
	if _, err := api.Compiler().NewHint(solver.InvZeroHint, 1, c.Preimage); err != nil {
		return err
	}
	out, err := api.Compiler().NewHint(pair, 2, c.Preimage)
	if err != nil {
		return err
	}
	api.AssertIsDifferent(out[0], 0)
	return nil
}
`)

	// The allow files are kept outside the module, so that the module can be
	// compared with what it was before the first run.
	allowDir := t.TempDir()
	accepted := filepath.Join(allowDir, "accepted.txt")
	write(t, accepted, `// Nonce is bound by the contract that calls the verifier.
# example.org/target/zk
== Session
unconstrained-input: public input "Nonce" (wire 99) appears in no constraint

# example.org/target/hints
== Dropper
unused-hint-output: output 1 of hint "example.org/target/hints.pair"
`)
	stale := filepath.Join(allowDir, "stale.txt")
	write(t, stale, `# example.org/target/deep/cube
== Cube
unconstrained-input: secret input "In" (wire 2) appears in no constraint
== Old
unconstrained-input: public input "X" (wire 1) appears in no constraint
`)
	malformed := filepath.Join(allowDir, "malformed.txt")
	write(t, malformed, "# example.org/target/zk\nSession: Nonce\n")
	skips := filepath.Join(allowDir, "skips.txt")
	write(t, skips, `# example.org/target/zk
== Product
skipped: sized by its caller
# example.org/target/sum
== Sum
skipped
`)
	staleSkip := filepath.Join(allowDir, "stale-skip.txt")
	write(t, staleSkip, "# example.org/target/deep/cube\n== Old\nskipped: it was slow\n")

	enter(t, dir)
	runCases := func(t *testing.T, cases []runCase) { runCasesIn(t, dir, cases) }

	const sizeIt = " gnark leaves an empty slice out of the circuit, so a report would not be about the circuit you run. "
	runCases(t, []runCase{
		{
			name: "no arguments: every package below the current directory",
			args: nil,
			// Product and Sum have nothing in their slices: that is an error,
			// and an error outranks the finding in Session. As long as the
			// packages do not size them, no run without arguments gets through.
			code: exitError,
			stdout: []string{
				"# example.org/target/deep/cube\n== Cube\ngnarkspect: gnark v0.9.0, R1CS, ",
				"# example.org/target/sum\n== Sum\nerror: Terms: empty []frontend.Variable." + sizeIt +
					"Declare func GnarkspectCircuits() map[string]frontend.Circuit in a _test.go file of the package, and return the circuit from it with the slice sized.\n",
				"# example.org/target/zk\n== Product\nerror: Factors: empty []frontend.Variable." + sizeIt + "Declare func GnarkspectCircuits() ",
				"== Session\ngnarkspect: gnark v0.9.0, R1CS, ",
				`unconstrained-input: public input "Nonce" (wire 2) appears in no constraint`,
				// The last line counts the circuits. Sum forgets an input as
				// well, which nobody can tell before it is sized.
				"\ngnarkspect: 5 circuits in 4 packages: 1 with unconstrained inputs, 1 with unused hint outputs, 2 could not be checked\n",
			},
			// A package without circuits is passed over. The note about PLONK
			// is for a sparse system, and these are R1CS. The line that lists
			// the calls of a hint starts with "note: " as well.
			notStdouts: []string{"example.org/target/plain", "note: for a public input"},
		},
		{
			// One circuit needs no counting.
			name:       "one package, with nothing to report",
			args:       []string{"./deep/..."},
			code:       exitClean,
			stdout:     []string{"# example.org/target/deep/cube\n== Cube\n", "0 unconstrained"},
			notStdouts: []string{"example.org/target/zk", "error:", "unconstrained-input", " circuits in "},
		},
		{
			name:   "two packages, named",
			args:   []string{"./zk", "./deep/cube"},
			code:   exitError,
			stdout: []string{"# example.org/target/zk\n", "# example.org/target/deep/cube\n"},
		},
		{
			name:   "one circuit, named",
			args:   []string{"-circuit", "Session", "./zk"},
			code:   exitFindings,
			stdout: []string{"# example.org/target/zk\n== Session\n", `public input "Nonce"`},
		},
		{
			name:       "a circuit sized by an expression, with nothing to report",
			args:       []string{"-circuit", "NewProduct(3)", "-circuit", "&Product{Factors: make([]frontend.Variable, 2)}", "./zk"},
			code:       exitClean,
			stdout:     []string{"== NewProduct(3)\ngnarkspect: gnark v0.9.0, R1CS, ", "== &Product{Factors: make([]frontend.Variable, 2)}\n", "0 unconstrained"},
			notStdouts: []string{"error:", "unconstrained-input"},
		},
		{
			// Named by its type, it is compiled from its zero value like any
			// other, and what to do about it is another expression.
			name:       "a circuit to size, named by its type",
			args:       []string{"-circuit", "Product", "./zk"},
			code:       exitError,
			stdout:     []string{"== Product\nerror: Factors: empty []frontend.Variable." + sizeIt + "Give -circuit an expression that sizes it.\n"},
			notStdouts: []string{"GnarkspectCircuits"},
		},
		{
			// A slice that is nil is one nobody sized. One that was made with
			// no element is somebody's doing: gnark's placeholder for a
			// verifying key has such a []frontend.Variable when the circuit
			// that is proved has no commitment.
			name:       "a slice made with no element is taken to be meant",
			args:       []string{"-circuit", "NewProduct(0)", "-circuit", "&Product{Factors: []frontend.Variable{}}", "./zk"},
			code:       exitClean,
			stdout:     []string{"== NewProduct(0)\ngnarkspect: gnark v0.9.0, R1CS, ", "== &Product{Factors: []frontend.Variable{}}\n", "1 public and 0 secret inputs: 0 unconstrained"},
			notStdouts: []string{"error:"},
		},
		{
			// The line after the input says what the finding means under
			// PLONK. An R1CS report has no such line.
			name:   "sparse R1CS",
			args:   []string{"-builder", "scs", "-circuit", "Session", "./zk"},
			code:   exitFindings,
			stdout: []string{"SparseR1CS", `public input "Nonce" (wire 1) appears in no constraint` + "\nnote: for a public input, a PLONK verifier accepts only the value the proof was made with, but the circuit relates that value to nothing\n"},
		},
		{
			name:   "a name the package does not have",
			args:   []string{"-circuit", "Missing", "./zk"},
			code:   exitError,
			stdout: []string{"# example.org/target/zk\nerror: the generated test did not run\n"},
			stderr: "undefined: Missing",
		},
		{
			name:   "a circuit named without saying which package",
			args:   []string{"-circuit", "Session"},
			code:   exitError,
			stderr: "-circuit names circuits of one package, and ./... matches 5",
		},
		{
			name:   "a curve gnark-crypto does not have",
			args:   []string{"-curve", "nope-1", "./zk"},
			code:   exitError,
			stderr: "has no ecc.NOPE_1",
		},
		{
			name:   "a package without circuits",
			args:   []string{"./plain"},
			code:   exitError,
			stderr: "no type in example.org/target/plain has a Define(frontend.API) error method",
		},
		{
			name:   "a directory without Go files",
			args:   []string{"."},
			code:   exitError,
			stderr: "go list",
		},
		{
			name:   "a package of another module",
			args:   []string{"github.com/consensys/gnark/frontend"},
			code:   exitError,
			stderr: "github.com/consensys/gnark/frontend is not in the module of the current directory",
		},
		{
			// A hint output nothing reads is reported, and does not change
			// the exit status. One of gnark's own hints is only counted.
			name: "gnark's own hints are counted, not listed",
			args: []string{"./hints"},
			code: exitClean,
			stdout: []string{
				"# example.org/target/hints\n== Dropper\n",
				": 0 unconstrained; 3 hint outputs: 1 unused, 1 unused in gnark's own hints\n",
				`unused-hint-output: output 1 of hint "example.org/target/hints.pair" is read by no constraint and no other hint`,
			},
			notStdouts: []string{"InvZeroHint"},
		},
		{
			name: "gnark's own hints, listed on request",
			args: []string{"-gnark-hints", "./hints"},
			code: exitClean,
			stdout: []string{
				": 0 unconstrained; 3 hint outputs: 1 unused, 1 unused in gnark's own hints\n",
				`unused-hint-output: output 0 of hint "github.com/consensys/gnark/constraint/solver.InvZeroHint" is read by no constraint and no other hint`,
				`of hint "example.org/target/hints.pair"`,
			},
		},
		{
			// The entries about the other package are not looked at.
			name:       "an accepted input no longer fails the run",
			args:       []string{"-allow", accepted, "-circuit", "Session", "./zk"},
			code:       exitClean,
			stdout:     []string{"== Session\n", ": 0 unconstrained, 1 allowed; no hints\n"},
			notStdouts: []string{"unconstrained-input:"},
			notStderrs: []string{"accepted.txt"},
		},
		{
			name:       "an accepted hint output is counted",
			args:       []string{"-allow", accepted, "./hints"},
			code:       exitClean,
			stdout:     []string{": 0 unconstrained; 3 hint outputs: 0 unused, 1 allowed, 1 unused in gnark's own hints\n"},
			notStdouts: []string{"unused-hint-output:"},
			notStderrs: []string{"accepted.txt"},
		},
		{
			// Without the file this run is clean. An entry left behind would
			// hide its finding the day it comes back, so it is an error.
			name:   "an entry that matches nothing",
			args:   []string{"-allow", stale, "./deep/..."},
			code:   exitError,
			stdout: []string{"# example.org/target/deep/cube\n== Cube\n", "0 unconstrained; no hints\n"},
			stderr: stale + `:3: Cube in example.org/target/deep/cube has no finding unconstrained-input: "In"; delete the line` + "\n" +
				stale + ":5: example.org/target/deep/cube has no circuit Old; delete the line\n",
		},
		{
			// With -circuit the run is of a part of the package, so the
			// circuits it does not name are not missed.
			name:       "a circuit the run does not name",
			args:       []string{"-allow", stale, "-circuit", "Cube", "./deep/cube"},
			code:       exitError,
			stderr:     stale + ":3: Cube in example.org/target/deep/cube has no finding",
			notStderrs: []string{"no circuit Old"},
		},
		{
			// A circuit that is left out is not compiled, so the two that
			// cannot be no longer stand in the way of the others.
			name: "circuits left out",
			args: []string{"-allow", skips},
			code: exitFindings,
			stdout: []string{
				"# example.org/target/sum\n== Sum\nskipped\n",
				"# example.org/target/zk\n== Product\nskipped: sized by its caller\n== Session\ngnarkspect: gnark v0.9.0, R1CS, ",
				"\ngnarkspect: 5 circuits in 4 packages: 1 with unconstrained inputs, 1 with unused hint outputs, 0 could not be checked, 2 skipped\n",
			},
			notStdouts: []string{"error:"},
			notStderrs: []string{"skips.txt"},
		},
		{
			// Like an accepted finding, a circuit left out is an entry that
			// has to stand for something.
			name:   "a circuit left out that is not there",
			args:   []string{"-allow", staleSkip, "./deep/..."},
			code:   exitError,
			stderr: staleSkip + ":3: example.org/target/deep/cube has no circuit Old; delete the line\n",
		},
		{
			name:   "an allow file that is not a report",
			args:   []string{"-allow", malformed, "./zk"},
			code:   exitError,
			stderr: malformed + `:2: not a line of a gnarkspect report: "Session: Nonce"`,
		},
		{
			name:   "an allow file that is not there",
			args:   []string{"-allow", filepath.Join(allowDir, "missing.txt"), "./zk"},
			code:   exitError,
			stderr: "-allow: open ",
		},
	})
	before := snapshot(t, dir)

	// A report is its own allow file: saved and handed back, it accepts every
	// finding it lists, the outputs of gnark's own hints included.
	t.Run("a report handed back with -allow", func(t *testing.T) {
		var first, stderr bytes.Buffer
		if code := run([]string{"-gnark-hints", "./hints", "./deep/..."}, &first, &stderr); code != exitClean {
			t.Fatalf("exit status %d, want %d\nstdout:\n%s\nstderr:\n%s", code, exitClean, first.String(), stderr.String())
		}
		saved := filepath.Join(allowDir, "report.txt")
		write(t, saved, first.String())

		var second bytes.Buffer
		stderr.Reset()
		if code := run([]string{"-allow", saved, "-gnark-hints", "./hints", "./deep/..."}, &second, &stderr); code != exitClean {
			t.Errorf("exit status %d, want %d\nstderr:\n%s", code, exitClean, stderr.String())
		}
		if want := ": 0 unconstrained; 3 hint outputs: 0 unused, 2 allowed\n"; !strings.Contains(second.String(), want) {
			t.Errorf("stdout lacks %q:\n%s", want, second.String())
		}
		if strings.Contains(second.String(), "unused-hint-output:") {
			t.Errorf("an accepted finding is still listed:\n%s", second.String())
		}
		if after := snapshot(t, dir); !reflect.DeepEqual(before, after) {
			t.Errorf("the module was modified:\nbefore %v\nafter  %v", before, after)
		}
	})

	// The same holds for a report that says which circuits were left out, and
	// ends with the line that counts them: handed back, it leaves the same
	// circuits out and accepts the findings of the others. One of those is an
	// input, whose line has the place it is declared at in front.
	t.Run("a report with circuits left out, handed back with -allow", func(t *testing.T) {
		var first, stderr bytes.Buffer
		if code := run([]string{"-allow", skips}, &first, &stderr); code != exitFindings {
			t.Fatalf("exit status %d, want %d\nstdout:\n%s\nstderr:\n%s", code, exitFindings, first.String(), stderr.String())
		}
		if want := "\n" + filepath.Join("zk", "circuit.go") + `:8: unconstrained-input: public input "Nonce"`; !strings.Contains(first.String(), want) {
			t.Fatalf("stdout lacks %q:\n%s", want, first.String())
		}
		saved := filepath.Join(allowDir, "skipped-report.txt")
		write(t, saved, first.String())

		var second bytes.Buffer
		stderr.Reset()
		if code := run([]string{"-allow", saved}, &second, &stderr); code != exitClean {
			t.Errorf("exit status %d, want %d\nstderr:\n%s", code, exitClean, stderr.String())
		}
		for _, want := range []string{
			"== Sum\nskipped\n",
			"== Product\nskipped: sized by its caller\n",
			"\ngnarkspect: 5 circuits in 4 packages: 0 with unconstrained inputs, 0 with unused hint outputs, 0 could not be checked, 2 skipped\n",
		} {
			if !strings.Contains(second.String(), want) {
				t.Errorf("stdout lacks %q:\n%s", want, second.String())
			}
		}
		if after := snapshot(t, dir); !reflect.DeepEqual(before, after) {
			t.Errorf("the module was modified:\nbefore %v\nafter  %v", before, after)
		}
	})

	// The report of a sparse system has a line that is no finding: the note
	// about PLONK under an unconstrained public input. Handed back, the report
	// still reads as an allow file. With the input accepted the note is gone,
	// since no input is listed for it to be about.
	t.Run("a report with a note, handed back with -allow", func(t *testing.T) {
		args := []string{"-builder", "scs", "-circuit", "Session", "./zk"}
		var first, stderr bytes.Buffer
		if code := run(args, &first, &stderr); code != exitFindings {
			t.Fatalf("exit status %d, want %d\nstdout:\n%s\nstderr:\n%s", code, exitFindings, first.String(), stderr.String())
		}
		if want := "appears in no constraint\nnote: for a public input, a PLONK verifier accepts only "; !strings.Contains(first.String(), want) {
			t.Fatalf("stdout lacks %q:\n%s", want, first.String())
		}
		saved := filepath.Join(allowDir, "sparse-report.txt")
		write(t, saved, first.String())

		var second bytes.Buffer
		stderr.Reset()
		if code := run(append([]string{"-allow", saved}, args...), &second, &stderr); code != exitClean {
			t.Errorf("exit status %d, want %d\nstderr:\n%s", code, exitClean, stderr.String())
		}
		if want := ": 0 unconstrained, 1 allowed; "; !strings.Contains(second.String(), want) {
			t.Errorf("stdout lacks %q:\n%s", want, second.String())
		}
		// The run names its circuit, and says so in a line that is a note
		// as well.
		report := apartFromNotGiven(t, second.String())
		second.Reset()
		second.WriteString(report)
		if strings.Contains(second.String(), "note:") {
			t.Errorf("the note is printed with no public input listed:\n%s", second.String())
		}
		if after := snapshot(t, dir); !reflect.DeepEqual(before, after) {
			t.Errorf("the module was modified:\nbefore %v\nafter  %v", before, after)
		}
	})

	// The go command reports downloads on stderr while it works. This is what
	// a first run looks like, when the module cache has nothing yet.
	t.Run("a go command that writes to stderr", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("the stand-in for the go command is a shell script")
		}
		realGo, err := exec.LookPath("go")
		if err != nil {
			t.Fatal(err)
		}
		bin := t.TempDir()
		script := "#!/bin/sh\necho 'go: downloading example.org/noise v1.0.0' >&2\nexec '" + realGo + "' \"$@\"\n"
		if err := os.WriteFile(filepath.Join(bin, "go"), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

		var stdout, stderr bytes.Buffer
		if code := run([]string{"-circuit", "Session", "./zk"}, &stdout, &stderr); code != exitFindings {
			t.Errorf("exit status %d, want %d\nstdout:\n%s\nstderr:\n%s", code, exitFindings, stdout.String(), stderr.String())
		}
		if !strings.Contains(stdout.String(), `public input "Nonce"`) {
			t.Errorf("stdout lacks the finding:\n%s", stdout.String())
		}
	})

	// From here on the packages say themselves how their circuits are made.
	circuitsModule(t, dir)
	listed := filepath.Join(allowDir, "listed.txt")
	write(t, listed, `# example.org/target/zk
== Session
unconstrained-input: public input "Nonce" (wire 2) appears in no constraint
# example.org/target/sum
== Sum
unconstrained-input: public input "Spare" (wire 2) appears in no constraint
# example.org/target/hints
== Dropper
unused-hint-output: output 1 of hint "example.org/target/hints.pair"
`)
	write(t, filepath.Join(allowDir, "panics.txt"), `# example.org/target/panics
== Echo
unconstrained-input: secret input "In" (wire 2) appears in no constraint
`)
	renamed := filepath.Join(allowDir, "renamed.txt")
	write(t, renamed, `# example.org/target/zk
== Product
unconstrained-input: public input "Out" (wire 1) appears in no constraint
== Product/3
unconstrained-input: public input "Out" (wire 1) appears in no constraint
`)
	t.Run("with GnarkspectCircuits", func(t *testing.T) {
		runCases(t, []runCase{
			{
				// Nothing is left that cannot be checked. What is left is what
				// the circuits have wrong.
				name: "no arguments: every package is checked",
				args: nil,
				code: exitFindings,
				stdout: []string{
					// A name that is a type's takes the type's place.
					"# example.org/target/deep/cube\n== Cube\ngnarkspect: gnark v0.9.0, R1CS, 2 constraints, 1 public and 2 secret inputs: 0 unconstrained; no hints\n",
					// The line of an input starts with where it is declared, the
					// file named from the directory the command is run in.
					"# example.org/target/sum\n== Sum\ngnarkspect: gnark v0.9.0, R1CS, 1 constraints, 2 public and 3 secret inputs: 1 unconstrained; no hints\n" +
						filepath.Join("sum", "sum.go") + `:8: unconstrained-input: public input "Spare" (wire 2) appears in no constraint` + "\n",
					"# example.org/target/testonly\n== Echo\ngnarkspect: gnark v0.9.0, R1CS, ",
					// The circuits of a package come in the order of their
					// names. Session is still found, and Product is not
					// compiled from its zero value: two of its kind are given.
					"# example.org/target/zk\n== Pair\ngnarkspect: gnark v0.9.0, R1CS, ",
					"== Product/1\ngnarkspect: gnark v0.9.0, R1CS, 1 constraints, 1 public and 1 secret inputs: 0 unconstrained; no hints\n" +
						"== Product/3\ngnarkspect: gnark v0.9.0, R1CS, 3 constraints, 1 public and 3 secret inputs: 0 unconstrained; no hints\n" +
						"== Session\ngnarkspect: gnark v0.9.0, R1CS, ",
					"\n" + filepath.Join("zk", "circuit.go") + `:8: unconstrained-input: public input "Nonce" (wire 2) appears in no constraint` + "\n",
				},
				once:       []string{"== Cube\n", "== Sum\n"},
				notStdouts: []string{"error:", "== Product\n", "example.org/target/plain"},
			},
			{
				name:       "no arguments, with what is meant accepted",
				args:       []string{"-allow", listed},
				code:       exitClean,
				stdout:     []string{"== Sum\ngnarkspect: gnark v0.9.0, R1CS, 1 constraints, 2 public and 3 secret inputs: 0 unconstrained, 1 allowed; no hints\n"},
				notStdouts: []string{"error:", "unconstrained-input:", "unused-hint-output:"},
				notStderrs: []string{"listed.txt"},
			},
			{
				// The names are the function's: an entry under the name of the
				// type is about a circuit that is no longer reported.
				name: "entries under a name that is gone, and one that is there",
				args: []string{"-allow", renamed, "./zk"},
				code: exitError,
				stderr: renamed + ":3: example.org/target/zk has no circuit Product; delete the line\n" +
					renamed + `:5: Product/3 in example.org/target/zk has no finding unconstrained-input: "Out"; delete the line` + "\n",
			},
			{
				// -circuit names what to check, and the function is not called.
				name:       "a circuit named with -circuit",
				args:       []string{"-allow", renamed, "-circuit", "Product", "-circuit", "GnarkspectCircuits()[\"Pair\"]", "./zk"},
				code:       exitError,
				stdout:     []string{"== Product\nerror: Factors: empty []frontend.Variable." + sizeIt + "Give -circuit an expression that sizes it.\n", "== GnarkspectCircuits()[\"Pair\"]\ngnarkspect: "},
				notStdouts: []string{"Product/3", "Session"},
				notStderrs: []string{"renamed.txt"},
			},
		})
	})

	// And here some of them say it wrong.
	brokenPackages(t, dir)
	t.Run("with a GnarkspectCircuits that cannot be used", func(t *testing.T) {
		runCases(t, []runCase{
			{
				name:       "it panics",
				args:       []string{"./panics"},
				code:       exitError,
				stdout:     []string{"# example.org/target/panics\nerror: GnarkspectCircuits: panic: no parameters\n"},
				notStdouts: []string{"== "},
			},
			{
				// The entries are not stale: nothing was looked at.
				name:       "it panics, and there is an allow file",
				args:       []string{"-allow", filepath.Join(allowDir, "panics.txt"), "./panics"},
				code:       exitError,
				stdout:     []string{"# example.org/target/panics\nerror: GnarkspectCircuits: panic: no parameters\n"},
				notStderrs: []string{"panics.txt"},
			},
			{
				name: "names that are not names, and a circuit that is nil",
				args: []string{"./odd"},
				code: exitError,
				stdout: []string{
					"# example.org/target/odd\n" +
						`error: GnarkspectCircuits: "" cannot be the name of a circuit: a name is one line, with no space at either end` + "\n" +
						`error: GnarkspectCircuits: " padded" cannot be the name of a circuit: a name is one line, with no space at either end` + "\n" +
						`error: GnarkspectCircuits: "two\nlines" cannot be the name of a circuit: a name is one line, with no space at either end` + "\n" +
						"== Fine\ngnarkspect: gnark v0.9.0, R1CS, 1 constraints, 1 public and 1 secret inputs: 0 unconstrained; no hints\n" +
						"== Nothing\nerror: the circuit is nil\n",
				},
				// Echo is not compiled from its zero value as well.
				notStdouts: []string{"== Echo"},
			},
			{
				name:   "it returns another type",
				args:   []string{"./typed"},
				code:   exitError,
				stdout: []string{"# example.org/target/typed\nerror: the generated test did not run\n"},
				stderr: "\nGnarkspectCircuits has to be declared as func GnarkspectCircuits() map[string]frontend.Circuit.\n",
			},
			{
				name:   "it takes a parameter",
				args:   []string{"./shaped"},
				code:   exitError,
				stderr: "shaped_test.go:5:1: GnarkspectCircuits has to be declared as func GnarkspectCircuits() map[string]frontend.Circuit\n",
			},
			{
				name:   "it is in the external test package",
				args:   []string{"./outside"},
				code:   exitClean,
				stdout: []string{"# example.org/target/outside\n== Echo\n", "# example.org/target/outside_test [example.org/target/outside.test]\n== Echo\n"},
			},
		})
	})

	// A field tagged gnark:"-" is not part of the circuit: gnark passes over
	// it, and sizes nothing under it. A circuit holds a verifying key it is
	// built around that way, and an empty slice of the key is not one of the
	// circuit's inputs gone missing.
	write(t, filepath.Join(dir, "fixed", "fixed.go"), `package fixed

import "github.com/consensys/gnark/frontend"

// Key is what Scaled is built around, and not an input of it.
type Key struct {
	Factors []frontend.Variable
}

type Scaled struct {
	Out frontend.Variable `+"`gnark:\",public\"`"+`
	In  frontend.Variable
	Key Key `+"`gnark:\"-\"`"+`
}

func (c *Scaled) Define(api frontend.API) error {
	p := c.In
	for _, f := range c.Key.Factors {
		p = api.Mul(p, f)
	}
	api.AssertIsEqual(p, c.Out)
	return nil
}

// Listed has a tag as well, and its slice is an input all the same.
type Listed struct {
	Sum   frontend.Variable   `+"`gnark:\",public\"`"+`
	Terms []frontend.Variable `+"`gnark:\"terms,secret\"`"+`
}

func (c *Listed) Define(api frontend.API) error {
	sum := frontend.Variable(0)
	for i := range c.Terms {
		sum = api.Add(sum, c.Terms[i])
	}
	api.AssertIsEqual(sum, c.Sum)
	return nil
}
`)
	t.Run("with a field gnark leaves out of the circuit", func(t *testing.T) {
		runCases(t, []runCase{
			{
				name:       "an empty slice under it is not reported",
				args:       []string{"-circuit", "Scaled", "./fixed"},
				code:       exitClean,
				stdout:     []string{"== Scaled\ngnarkspect: gnark v0.9.0, R1CS, ", "1 public and 1 secret inputs: 0 unconstrained"},
				notStdouts: []string{"error:", "Key.Factors"},
			},
			{
				name:   "under any other tag it is",
				args:   []string{"-circuit", "Listed", "./fixed"},
				code:   exitError,
				stdout: []string{"== Listed\nerror: Terms: empty []frontend.Variable." + sizeIt},
			},
		})
	})

	// A Define that takes its slice to be sized does not get as far as the
	// check for empty slices: it fails on the zero value, and what gnark says
	// about that does not name the slice.
	write(t, filepath.Join(dir, "first", "first.go"), `package first

import "github.com/consensys/gnark/frontend"

type First struct {
	Out frontend.Variable `+"`gnark:\",public\"`"+`
	In  []frontend.Variable
}

func (c *First) Define(api frontend.API) error {
	api.AssertIsEqual(c.In[0], c.Out)
	return nil
}
`)
	t.Run("with a circuit that does not compile from its zero value", func(t *testing.T) {
		const mayBeWhy = "\nerror: In: empty []frontend.Variable. That may be why the compile failed. "
		runCases(t, []runCase{
			{
				name: "found in the package",
				args: []string{"./first"},
				code: exitError,
				stdout: []string{
					"# example.org/target/first\n== First\nerror: compile: ",
					"index out of range [0] with length 0",
					mayBeWhy + "Declare func GnarkspectCircuits() map[string]frontend.Circuit in a _test.go file of the package, and return the circuit from it with the slice sized.\n",
				},
			},
			{
				name:   "named with -circuit",
				args:   []string{"-circuit", "First", "./first"},
				code:   exitError,
				stdout: []string{mayBeWhy + "Give -circuit an expression that sizes it.\n"},
			},
			{
				name:       "sized",
				args:       []string{"-circuit", "&First{In: make([]frontend.Variable, 1)}", "./first"},
				code:       exitClean,
				stdout:     []string{"0 unconstrained"},
				notStdouts: []string{"error:"},
			},
		})
	})

	// What an expression for a circuit may give: a pointer to the circuit or
	// the circuit itself, alone or with an error. A function that sets a
	// circuit up returns one of those.
	write(t, filepath.Join(dir, "made", "made.go"), `package made

import (
	"errors"

	"github.com/consensys/gnark/frontend"
)

// Sum forgets Spare.
type Sum struct {
	Total frontend.Variable `+"`gnark:\",public\"`"+`
	Spare frontend.Variable
	Terms []frontend.Variable
}

func (c *Sum) Define(api frontend.API) error {
	total := frontend.Variable(0)
	for i := range c.Terms {
		total = api.Add(total, c.Terms[i])
	}
	api.AssertIsEqual(total, c.Total)
	return nil
}

func New(n int) (*Sum, error) {
	if n < 1 {
		return nil, errors.New("a sum needs a term")
	}
	return &Sum{Terms: make([]frontend.Variable, n)}, nil
}

func Value(n int) Sum { return Sum{Terms: make([]frontend.Variable, n)} }

func ValueOr(n int) (Sum, error) { return Value(n), nil }

func Found() (*Sum, bool) { return nil, false }
`)
	t.Run("with what an expression for a circuit may give", func(t *testing.T) {
		const report = "gnarkspect: gnark v0.9.0, R1CS, 1 constraints, 1 public and 3 secret inputs: 1 unconstrained; no hints\n" +
			"made/made.go:12: unconstrained-input: secret input \"Spare\" (wire 2) appears in no constraint\n"
		runCases(t, []runCase{
			{
				name: "a pointer or the circuit itself, alone or with an error",
				args: []string{"-circuit", "New(2)", "-circuit", "Value(2)", "-circuit", "ValueOr(2)", "./made"},
				code: exitFindings,
				stdout: []string{
					"== New(2)\n" + report,
					"== Value(2)\n" + report,
					"== ValueOr(2)\n" + report,
				},
				notStdouts: []string{"error:"},
			},
			{
				name: "an error, and what is not a circuit",
				args: []string{"-circuit", "New(0)", "-circuit", "42", "-circuit", "Found()", "-circuit", "Value(1)", "./made"},
				code: exitError,
				stdout: []string{
					"== New(0)\nerror: the expression gives an error: a sum needs a term\n",
					"== 42\nerror: the expression gives a value of type int, which is not a frontend.Circuit\n",
					"== Found()\nerror: the expression gives two values, and the second is of type bool, not an error\n",
					// The others do not keep this one from being checked.
					"== Value(1)\ngnarkspect: gnark v0.9.0, R1CS, ",
				},
			},
		})
	})

	// An expression that names other packages. It is compiled in a file of
	// its own, which has to import them, and what a name stands for is taken
	// from the imports of the package's files: the ones of wide give it a
	// package whose name is not the end of its path, one under a name of the
	// file's choosing, one whose name the generated test has a variable of,
	// one a test file imports and one a file of the external test package
	// does. rand is two packages, and strings is none.
	write(t, filepath.Join(dir, "go-sizes", "sizes.go"), `// Package sizes is not named after its directory.
package sizes

type Config struct{ Terms int }

func Default() Config { return Config{Terms: 3} }

const Max = 4
`)
	write(t, filepath.Join(dir, "check", "check.go"), "package check\n\nconst Terms = 2\n")
	write(t, filepath.Join(dir, "wide", "wide.go"), `package wide

import (
	"math/rand"

	"example.org/target/check"
	"example.org/target/go-sizes"
	"github.com/consensys/gnark/frontend"
)

// Wide forgets Spare.
type Wide struct {
	Out   frontend.Variable `+"`gnark:\",public\"`"+`
	Spare frontend.Variable
	In    []frontend.Variable
}

func New(c sizes.Config) *Wide { return &Wide{In: make([]frontend.Variable, c.Terms)} }

func Random() *Wide { return New(sizes.Config{Terms: check.Terms + rand.Intn(sizes.Max)}) }

func (c *Wide) Define(api frontend.API) error {
	sum := frontend.Variable(0)
	for i := range c.In {
		sum = api.Add(sum, c.In[i])
	}
	api.AssertIsEqual(sum, c.Out)
	return nil
}
`)
	write(t, filepath.Join(dir, "wide", "limits.go"), `package wide

import lim "example.org/target/go-sizes"

var limit = lim.Config{Terms: lim.Max}

func Default() lim.Config { return lim.Default() }
`)
	write(t, filepath.Join(dir, "wide", "wide_test.go"), `package wide

import (
	"crypto/rand"
	"strconv"
	"testing"
)

func TestRandom(t *testing.T) {
	if _, err := rand.Read(make([]byte, strconv.IntSize/8)); err != nil {
		t.Fatal(err)
	}
}
`)
	// The external test package may import a package under a name that the
	// package itself has another use for.
	write(t, filepath.Join(dir, "wide", "x_test.go"), `package wide_test

import (
	"math/bits"
	limit "strings"
	"testing"

	"example.org/target/wide"
)

func TestNew(t *testing.T) {
	if c := wide.New(wide.Default()); len(c.In) != bits.Len(4) || limit.Repeat("x", len(c.In)) != "xxx" {
		t.Fatal(len(c.In))
	}
}
`)
	t.Run("with an expression that names other packages", func(t *testing.T) {
		const (
			inputs    = "gnarkspect: gnark v0.9.0, R1CS, 1 constraints, 1 public and %d secret inputs: 1 unconstrained; no hints\n"
			twoRands  = "&Wide{In: make([]frontend.Variable, 2+0*rand.Intn(2))}"
			noStrings = `&Wide{In: make([]frontend.Variable, len(strings.Repeat("x", 4)))}`
		)
		runCases(t, []runCase{
			{
				name: "under the names the files of the package import them under",
				args: []string{
					"-circuit", "New(sizes.Config{Terms: 1})",
					"-circuit", "New(lim.Default())",
					"-circuit", "&Wide{In: make([]frontend.Variable, check.Terms)}",
					"-circuit", "&Wide{In: make([]frontend.Variable, strconv.IntSize/8)}",
					"-circuit", "&Wide{In: make([]frontend.Variable, bits.Len(1<<4))}",
					// limit is the package's variable here, and not what the
					// external test package imports under that name.
					"-circuit", "&Wide{In: make([]frontend.Variable, limit.Terms + 2)}",
					"./wide",
				},
				code: exitFindings,
				stdout: []string{
					"== New(sizes.Config{Terms: 1})\n" + fmt.Sprintf(inputs, 2),
					"== New(lim.Default())\n" + fmt.Sprintf(inputs, 4),
					"== &Wide{In: make([]frontend.Variable, check.Terms)}\n" + fmt.Sprintf(inputs, 3),
					"== &Wide{In: make([]frontend.Variable, strconv.IntSize/8)}\n" + fmt.Sprintf(inputs, 1+strconv.IntSize/8),
					"== &Wide{In: make([]frontend.Variable, bits.Len(1<<4))}\n" + fmt.Sprintf(inputs, 6),
					"== &Wide{In: make([]frontend.Variable, limit.Terms + 2)}\n" + fmt.Sprintf(inputs, 7),
				},
				notStdouts: []string{"error:"},
			},
			{
				name:   "a name two files import different packages under",
				args:   []string{"-circuit", twoRands, "./wide"},
				code:   exitError,
				stderr: `gnarkspect: -circuit "` + twoRands + `": the files of example.org/target/wide import 2 packages as rand: crypto/rand (wide_test.go), math/rand (wide.go); say which one it is with -import rand=path` + "\n",
			},
			{
				name:   "a name no file imports a package under",
				args:   []string{"-circuit", noStrings, "./wide"},
				code:   exitError,
				stderr: `: no file of example.org/target/wide imports a package as strings, and the package declares no strings; say which package it is with -import strings=path` + "\n",
			},
			{
				// With a name, and with the name the package has.
				name:       "both, settled with -import",
				args:       []string{"-import", "rand=math/rand", "-import", "strings", "-circuit", twoRands, "-circuit", noStrings, "./wide"},
				code:       exitFindings,
				stdout:     []string{"== " + twoRands + "\n" + fmt.Sprintf(inputs, 3), "== " + noStrings + "\n" + fmt.Sprintf(inputs, 5)},
				notStdouts: []string{"error:"},
			},
			{
				// The import is there, and what the compiler says is about the
				// package the expression names.
				name:   "a name the package named does not have",
				args:   []string{"-circuit", "New(sizes.Missing())", "./wide"},
				code:   exitError,
				stdout: []string{"# example.org/target/wide\nerror: the generated test did not run\n"},
				stderr: "undefined: sizes.Missing",
			},
			{
				// gnarkspect adds itself to the copy of go.mod and nothing else:
				// a package the module does not have is not fetched for it.
				name:   "a package that is not in the module",
				args:   []string{"-import", "example.org/elsewhere/sizes", "-circuit", "New(sizes.Default())", "./wide"},
				code:   exitError,
				stderr: "gnarkspect: -import example.org/elsewhere/sizes: the module cannot import that package as it is: no required module provides package example.org/elsewhere/sizes",
			},
			{
				// An expression copied from another package has the name of this
				// one in it, here the way the external test package imports it.
				name:   "the package itself, named the way a file outside it does",
				args:   []string{"-circuit", "wide.New(wide.Default())", "./wide"},
				code:   exitError,
				stderr: `gnarkspect: -circuit "wide.New(wide.Default())": the expression is compiled inside package wide, where the names of the package are written without "wide."` + "\n",
			},
			{
				name:   "the package itself, which nothing imports",
				args:   []string{"-circuit", "zk.NewProduct(3)", "./zk"},
				code:   exitError,
				stderr: `the expression is compiled inside package zk, where the names of the package are written without "zk."`,
			},
			{
				name:   "an -import for a name the package declares",
				args:   []string{"-import", "limit=strings", "-circuit", "New(limit)", "./wide"},
				code:   exitError,
				stderr: "gnarkspect: -import limit=strings: package wide declares limit itself; give the import another name, as in -import other=strings\n",
			},
			{
				name:   "two -import for one name",
				args:   []string{"-import", "rand=math/rand", "-import", "rand=crypto/rand", "-circuit", twoRands, "./wide"},
				code:   exitError,
				stderr: "gnarkspect: -import rand=crypto/rand: -import rand=math/rand gives rand to another package\n",
			},
			{
				// Like a line of the allow file that matches nothing.
				name:   "an -import no expression uses",
				args:   []string{"-import", "strings", "-circuit", "Random()", "./wide"},
				code:   exitError,
				stderr: "gnarkspect: -import strings: no -circuit expression names a package strings\n",
			},
			{
				name:   "an -import without an expression",
				args:   []string{"-import", "strings", "./wide"},
				code:   exitError,
				stderr: "gnarkspect: -import strings says what a name stands for in a -circuit expression, and there is no -circuit\n",
			},
		})
	})

	// A package that has its own name for frontend.API, and writes its Define
	// with it.
	write(t, filepath.Join(dir, "named", "api.go"), "package named\n\nimport \"github.com/consensys/gnark/frontend\"\n\ntype API = frontend.API\n")
	write(t, filepath.Join(dir, "named", "circuit.go"), `package named

import "github.com/consensys/gnark/frontend"

// Pair forgets Spare.
type Pair struct {
	Out       frontend.Variable `+"`gnark:\",public\"`"+`
	In, Spare frontend.Variable
}

func (c *Pair) Define(api API) error {
	api.AssertIsEqual(c.In, c.Out)
	return nil
}
`)
	t.Run("with a Define written with the package's name for frontend.API", func(t *testing.T) {
		runCases(t, []runCase{{
			name:   "found in the package",
			args:   []string{"./named"},
			code:   exitFindings,
			stdout: []string{"# example.org/target/named\n== Pair\ngnarkspect: gnark v0.9.0, R1CS, ", `unconstrained-input: secret input "Spare" (wire `},
		}})
	})

	// A slice of inputs does not have to be a []frontend.Variable. gnark
	// leaves an empty slice of structs out of the circuit as well, and an
	// empty slice of slices, and the zero value of the circuit has both nil.
	write(t, filepath.Join(dir, "nested", "nested.go"), `package nested

import "github.com/consensys/gnark/frontend"

// Leaf forgets its salt.
type Leaf struct{ Value, Salt frontend.Variable }

// Key has no input in it: gnark leaves its one variable out.
type Key struct {
	Factor frontend.Variable `+"`gnark:\"-\"`"+`
	Bits   int
}

// Table has two slices to size, and neither is a []frontend.Variable. Its
// other two slices hold no input, sized or not.
type Table struct {
	Sum    frontend.Variable `+"`gnark:\",public\"`"+`
	Leaves []Leaf
	Rows   [][]frontend.Variable
	Keys   []Key
	Sizes  []int
}

func (c *Table) Define(api frontend.API) error {
	sum := frontend.Variable(0)
	for _, leaf := range c.Leaves {
		sum = api.Add(sum, leaf.Value)
	}
	for _, row := range c.Rows {
		for _, v := range row {
			sum = api.Add(sum, v)
		}
	}
	api.AssertIsEqual(sum, c.Sum)
	return nil
}

// Head reads its first leaf, and does not compile from its zero value.
type Head struct {
	Out    frontend.Variable `+"`gnark:\",public\"`"+`
	Leaves []Leaf
}

func (c *Head) Define(api frontend.API) error {
	api.AssertIsEqual(api.Add(c.Leaves[0].Value, c.Leaves[0].Salt), c.Out)
	return nil
}
`)
	t.Run("with a slice of inputs that is not a []frontend.Variable", func(t *testing.T) {
		const inFlag = sizeInFlag + "\n"
		runCases(t, []runCase{
			{
				name: "nil, a slice of structs and a slice of slices",
				args: []string{"-circuit", "Table", "./nested"},
				code: exitError,
				stdout: []string{"== Table\n" +
					"error: Leaves: empty []nested.Leaf." + sizeIt + inFlag +
					"error: Rows: empty [][]frontend.Variable." + sizeIt + inFlag},
				// The slices that hold no input are nil too.
				notStdouts: []string{"Keys", "Sizes"},
			},
			{
				name:       "sized, with empty slices in it",
				args:       []string{"-circuit", "&Table{Leaves: make([]Leaf, 1), Rows: make([][]frontend.Variable, 2)}", "./nested"},
				code:       exitError,
				stdout:     []string{"\nerror: Rows[0], Rows[1]: empty []frontend.Variable." + sizeIt + inFlag},
				notStdouts: []string{"error: Leaves", "error: Rows:"},
			},
			{
				// gnark's placeholder for a proof makes its slice of
				// commitments so when the circuit that is proved has none.
				name:       "made with no element, which is taken to be meant",
				args:       []string{"-circuit", "&Table{Leaves: []Leaf{}, Rows: [][]frontend.Variable{}}", "./nested"},
				code:       exitClean,
				stdout:     []string{"1 public and 0 secret inputs: 0 unconstrained"},
				notStdouts: []string{"error:"},
			},
			{
				// The salts of the two leaves differ in an index alone, and
				// share a line.
				name: "sized all the way",
				args: []string{"-circuit", "&Table{Leaves: make([]Leaf, 2), Rows: [][]frontend.Variable{make([]frontend.Variable, 1)}}", "./nested"},
				code: exitFindings,
				stdout: []string{
					"1 public and 5 secret inputs: 2 unconstrained",
					`unconstrained-input: 2 secret inputs "Leaves_*_Salt" (first at wire 3) appear in no constraint`,
				},
				notStdouts: []string{"error:", "Leaves_0_Salt", "Leaves_1_Salt"},
			},
			{
				name: "sized all the way, with every finding on a line of its own",
				args: []string{"-each", "-circuit", "&Table{Leaves: make([]Leaf, 2), Rows: [][]frontend.Variable{make([]frontend.Variable, 1)}}", "./nested"},
				code: exitFindings,
				stdout: []string{
					"1 public and 5 secret inputs: 2 unconstrained",
					`unconstrained-input: secret input "Leaves_0_Salt" (wire 3) appears in no constraint`,
					`unconstrained-input: secret input "Leaves_1_Salt" (wire 5) appears in no constraint`,
				},
				notStdouts: []string{"error:", "Leaves_*_Salt"},
			},
			{
				name: "nil in a circuit that does not compile from its zero value",
				args: []string{"-circuit", "Head", "./nested"},
				code: exitError,
				stdout: []string{
					"== Head\nerror: compile: ",
					"index out of range [0] with length 0",
					"\nerror: Leaves: empty []nested.Leaf. That may be why the compile failed. " + inFlag,
				},
			},
		})
	})

	// A circuit whose inputs are declared in every kind of place: in its own
	// struct, in an embedded one, in a struct of another package of the
	// module, in a struct of gnark's, and in a struct that has no name.
	write(t, filepath.Join(dir, "where", "where.go"), whereSource)
	write(t, filepath.Join(dir, "where", "parts", "parts.go"), partsSource)
	var (
		whereFile = filepath.Join("where", "where.go")
		partsFile = filepath.Join("where", "parts", "parts.go")
		at        = func(file, source, declared string) string {
			return fmt.Sprintf("\n%s:%d: ", file, lineOf(t, source, declared))
		}
		none = `" (wire `
	)
	t.Run("with inputs declared in many places", func(t *testing.T) {
		runCases(t, []runCase{
			{
				name: "the run reaches the package a field is declared in",
				args: []string{"./where/..."},
				code: exitFindings,
				stdout: []string{
					"# example.org/target/where\n== Places\ngnarkspect: gnark v0.9.0, R1CS, 2 constraints, 2 public and 9 secret inputs: 8 unconstrained; no hints\n",
					at(whereFile, whereSource, "Top ") + `unconstrained-input: public input "Top" (wire 1)`,
					// Named in its tag, and found by the name of its field.
					at(whereFile, whereSource, "Named ") + `unconstrained-input: public input "other" (wire 2)`,
					at(whereFile, whereSource, "Seed ") + `unconstrained-input: secret input "Seed" (wire 3)`,
					at(whereFile, whereSource, "Row ") + `unconstrained-input: secret input "Row_1" (wire 5)`,
					at(partsFile, partsSource, "Unused ") + `unconstrained-input: secret input "Leaf_Unused" (wire 8)`,
					// A struct of gnark's is not in this module: the place is
					// the field of the circuit that holds it.
					at(whereFile, whereSource, "Far ") + `unconstrained-input: secret input "Far_X" (wire 9)`,
					at(whereFile, whereSource, "Far ") + `unconstrained-input: secret input "Far_Y" (wire 10)`,
					at(whereFile, whereSource, "Deep ") + `unconstrained-input: secret input "Inline_Deep" (wire 11)`,
				},
				// The package without a circuit is read, and not reported.
				notStdouts: []string{"example.org/target/where/parts\n", "twistededwards"},
			},
			{
				// The run is of one package, and the other is out of reach
				// like any package it was not pointed at.
				name:   "the run does not reach the package a field is declared in",
				args:   []string{"./where"},
				code:   exitFindings,
				stdout: []string{at(whereFile, whereSource, "Leaf ") + `unconstrained-input: secret input "Leaf_Unused" (wire 8)`},
			},
			{
				name:       "an expression given to -circuit",
				args:       []string{"-circuit", "&Places{}", "./where"},
				code:       exitFindings,
				stdout:     []string{"== &Places{}\n", at(whereFile, whereSource, "Top ") + `unconstrained-input: public input "Top" (wire 1)`},
				notStdouts: []string{none + "1) appears in no constraint\nunconstrained-input"},
			},
		})

		// The report is its own allow file with the places in it.
		var first, second, stderr bytes.Buffer
		if code := run([]string{"./where/..."}, &first, &stderr); code != exitFindings {
			t.Fatalf("exit status %d, want %d\nstderr:\n%s", code, exitFindings, stderr.String())
		}
		saved := filepath.Join(allowDir, "where-report.txt")
		write(t, saved, first.String())
		stderr.Reset()
		if code := run([]string{"-allow", saved, "./where/..."}, &second, &stderr); code != exitClean {
			t.Errorf("exit status %d, want %d\nstderr:\n%s", code, exitClean, stderr.String())
		}
		if want := ": 0 unconstrained, 8 allowed; no hints\n"; !strings.Contains(second.String(), want) || strings.Contains(second.String(), "unconstrained-input:") {
			t.Errorf("stdout lacks %q, or still lists an accepted finding:\n%s", want, second.String())
		}
	})

	// A circuit with arrays of inputs it does not use. The findings about the
	// elements of one array differ in an index alone, and are one line of the
	// report and one line of the allow file.
	write(t, filepath.Join(dir, "indexed", "indexed.go"), indexedSource)
	t.Run("with inputs whose names differ only in an index", func(t *testing.T) {
		var (
			file = filepath.Join("indexed", "indexed.go")
			pub  = at(file, indexedSource, "Pub ")
			path = at(file, indexedSource, "Path ")
			limb = at(file, indexedSource, "Limbs [4]")
			rows = at(file, indexedSource, "Rows ")
			last = at(file, indexedSource, "Last ")
			// Where the source calls the hint of Loop, on a line under the
			// first one that is about the hint.
			pair = fmt.Sprintf("note: hint %q is passed to NewHint at %s:%d; %s\n", "example.org/target/indexed.pair",
				file, lineOf(t, indexedSource, "out, err := api.Compiler().NewHint(pair, "), notRecorded)
		)
		const (
			batch     = "== Batch\ngnarkspect: gnark v0.9.0, R1CS, 1 constraints, 3 public and 24 secret inputs: "
			loop      = "== Loop\ngnarkspect: gnark v0.9.0, R1CS, 3 constraints, 1 public and 0 secret inputs: 0 unconstrained; 6 hint outputs: "
			unread    = `of hint "example.org/target/indexed.pair" is read by no constraint and no other hint `
			noFinding = " in example.org/target/indexed has no finding unconstrained-input: "
			note      = "note: for a public input, a PLONK verifier accepts only the value the proof was made with, but the circuit relates that value to nothing"
		)
		// The lines of the report, as they are copied into an allow file. The
		// numbers are wrong on purpose: an entry is the check and the name.
		patterns := filepath.Join(allowDir, "patterns.txt")
		write(t, patterns, `# example.org/target/indexed
== Batch
`+file+`:1: unconstrained-input: 99 public inputs "Pub_*" (first at wire 99) appear in no constraint
unconstrained-input: 1 secret inputs "Path_*" (first at wire 4) appear in no constraint
unconstrained-input: "Keys_1_Limbs_*"
unconstrained-input: 8 secret inputs "Tail_*_Limbs_*" (first at wire 15) appear in no constraint
unconstrained-input: 2 secret inputs "Rows_1_*" (first at wire 25) appear in no constraint
unconstrained-input: secret input "Last_0" (wire 27) appears in no constraint
`)
		// Entries written by hand: one wider than the line it came from, one
		// narrower, and the name of one input among those of a line. Path_1 is
		// under two of them.
		narrowed := filepath.Join(allowDir, "narrowed.txt")
		write(t, narrowed, `# example.org/target/indexed
== Batch
unconstrained-input: "Pub_*"
unconstrained-input: "Keys_*_Limbs_*"
unconstrained-input: "Tail_0_Limbs_*"
unconstrained-input: "Path_1"
unconstrained-input: "Path_*"
unconstrained-input: "Rows_*_1"
`)
		// Rows_0 is used, every element of it. Keys has no third element, an
		// index is not a name, and a "*" is an index only when it is all there
		// is between two underscores.
		stalePatterns := filepath.Join(allowDir, "stale-patterns.txt")
		write(t, stalePatterns, `# example.org/target/indexed
== Batch
unconstrained-input: "Pub_*"
unconstrained-input: "Rows_0_*"
unconstrained-input: "Keys_2_Limbs_*"
unconstrained-input: "Path_*_*"
unconstrained-input: "*_0"
unconstrained-input: "Pa*_0"
unconstrained-input: "Last_*"
`)
		runCases(t, []runCase{
			{
				name: "one line for the elements of an array",
				args: []string{"./indexed"},
				code: exitFindings,
				// The summary counts inputs, not lines.
				stdout: []string{batch + "20 unconstrained; no hints\n" +
					strings.TrimPrefix(pub, "\n") + `unconstrained-input: 2 public inputs "Pub_*" (first at wire 2) appear in no constraint` +
					path + `unconstrained-input: 3 secret inputs "Path_*" (first at wire 4) appear in no constraint` +
					// Only the second key is unused: the index that is the same
					// in all of them is left as it is.
					limb + `unconstrained-input: 4 secret inputs "Keys_1_Limbs_*" (first at wire 11) appear in no constraint` +
					limb + `unconstrained-input: 8 secret inputs "Tail_*_Limbs_*" (first at wire 15) appear in no constraint` +
					rows + `unconstrained-input: 2 secret inputs "Rows_1_*" (first at wire 25) appear in no constraint` +
					// An input alone has its line as it always was.
					last + `unconstrained-input: secret input "Last_0" (wire 27) appears in no constraint` + "\n" +
					loop + "3 unused\n" +
					"unused-hint-output: output 1 " + unread + "in 3 calls (first at wire 3)\n" + pair +
					plainRun + "gnarkspect: 2 circuits in 1 package: 1 with unconstrained inputs, 1 with unused hint outputs, 0 could not be checked\n"},
			},
			{
				// Nothing shares a line: not the inputs, and not the calls of a
				// hint.
				name: "every finding on a line of its own",
				args: []string{"-each", "./indexed"},
				code: exitFindings,
				stdout: []string{
					batch + "20 unconstrained; no hints\n" +
						strings.TrimPrefix(pub, "\n") + `unconstrained-input: public input "Pub_0" (wire 2) appears in no constraint` +
						pub + `unconstrained-input: public input "Pub_1" (wire 3) appears in no constraint` +
						path + `unconstrained-input: secret input "Path_0" (wire 4) appears in no constraint`,
					limb + `unconstrained-input: secret input "Keys_1_Limbs_3" (wire 14) appears in no constraint` +
						limb + `unconstrained-input: secret input "Tail_0_Limbs_0" (wire 15) appears in no constraint`,
					last + `unconstrained-input: secret input "Last_0" (wire 27) appears in no constraint` + "\n" +
						loop + "3 unused\n" +
						"unused-hint-output: output 1 " + unread + "(wire 3)\n" + pair +
						"unused-hint-output: output 1 " + unread + "(wire 5)\n" +
						"unused-hint-output: output 1 " + unread + "(wire 7)\n" +
						plainRun + "gnarkspect: 2 circuits in 1 package: ",
				},
				notStdouts: []string{"*", " inputs \"", " calls "},
			},
			{
				// A sparse system has the note about PLONK, since Pub is public.
				// It comes once, after the last line of the inputs and not after
				// the line it is about. Wires are numbered from 0 there.
				name: "the note of a sparse system, after the lines of the inputs",
				args: []string{"-builder", "scs", "./indexed"},
				code: exitFindings,
				stdout: []string{
					`unconstrained-input: 2 public inputs "Pub_*" (first at wire 1) appear in no constraint` + path + "unconstrained-input: 3 secret inputs ",
					last + `unconstrained-input: secret input "Last_0" (wire 26) appears in no constraint` + "\n" + note + "\n== Loop\n",
				},
				notStdouts: []string{note + "\nunconstrained-input:", note + "\n" + file},
			},
			{
				name: "the note of a sparse system, after a line for each input",
				args: []string{"-builder", "scs", "-each", "./indexed"},
				code: exitFindings,
				stdout: []string{
					pub + `unconstrained-input: public input "Pub_1" (wire 2) appears in no constraint` + path + "unconstrained-input: secret input ",
					last + `unconstrained-input: secret input "Last_0" (wire 26) appears in no constraint` + "\n" + note + "\n== Loop\n",
				},
				notStdouts: []string{note + "\nunconstrained-input:", note + "\n" + file, "*"},
			},
			{
				name:       "the lines accepted as they are printed",
				args:       []string{"-allow", patterns, "./indexed"},
				code:       exitClean,
				stdout:     []string{batch + "0 unconstrained, 20 allowed; no hints\n== Loop\n"},
				notStdouts: []string{"unconstrained-input:"},
				notStderrs: []string{"patterns.txt"},
			},
			{
				// What is left is put together again, and says what it is
				// about: the second Tail, and the Path without its middle.
				name: "entries wider and narrower than the lines",
				args: []string{"-allow", narrowed, "./indexed"},
				code: exitFindings,
				stdout: []string{batch + "6 unconstrained, 14 allowed; no hints\n" +
					strings.TrimPrefix(limb, "\n") + `unconstrained-input: 4 secret inputs "Tail_1_Limbs_*" (first at wire 19) appear in no constraint` +
					rows + `unconstrained-input: secret input "Rows_1_0" (wire 25) appears in no constraint` +
					last + `unconstrained-input: secret input "Last_0" (wire 27) appears in no constraint` + "\n== Loop\n"},
				notStderrs: []string{"narrowed.txt"},
			},
			{
				// An entry for several inputs is stale like any other, when
				// not one input is left for it.
				name:   "entries that match nothing",
				args:   []string{"-allow", stalePatterns, "-circuit", "Batch", "./indexed"},
				code:   exitError,
				stdout: []string{": 17 unconstrained, 3 allowed; no hints\n"},
				stderr: stalePatterns + ":4: Batch" + noFinding + `"Rows_0_*"; delete the line` + "\n" +
					stalePatterns + ":5: Batch" + noFinding + `"Keys_2_Limbs_*"; delete the line` + "\n" +
					stalePatterns + ":6: Batch" + noFinding + `"Path_*_*"; delete the line` + "\n" +
					stalePatterns + ":7: Batch" + noFinding + `"*_0"; delete the line` + "\n" +
					stalePatterns + ":8: Batch" + noFinding + `"Pa*_0"; delete the line` + "\n",
				notStderrs: []string{":3: ", ":9: "},
			},
		})

		// The report is its own allow file, with the inputs put together and
		// with each on a line of its own.
		for _, each := range [][]string{nil, {"-each"}} {
			var first, second, stderr bytes.Buffer
			if code := run(append(each, "./indexed"), &first, &stderr); code != exitFindings {
				t.Fatalf("%v: exit status %d, want %d\nstderr:\n%s", each, code, exitFindings, stderr.String())
			}
			saved := filepath.Join(allowDir, "indexed-report.txt")
			write(t, saved, first.String())
			stderr.Reset()
			if code := run([]string{"-allow", saved, "./indexed"}, &second, &stderr); code != exitClean {
				t.Errorf("%v: exit status %d, want %d\nstderr:\n%s", each, code, exitClean, stderr.String())
			}
			for _, want := range []string{": 0 unconstrained, 20 allowed; no hints\n", "; 6 hint outputs: 0 unused, 3 allowed\n"} {
				if !strings.Contains(second.String(), want) {
					t.Errorf("%v: stdout lacks %q:\n%s", each, want, second.String())
				}
			}
			if strings.Contains(second.String(), "unconstrained-input:") || strings.Contains(second.String(), "unused-hint-output:") {
				t.Errorf("%v: an accepted finding is still listed:\n%s", each, second.String())
			}
		}
	})

	t.Run("as JSON", func(t *testing.T) {
		before := snapshot(t, dir)
		// document is the part of the JSON these tests look at, read the way
		// a program outside this package reads it: by the names of the fields.
		type document struct {
			ExitStatus int `json:"exit_status"`
			Packages   []struct {
				Package  string
				Errors   []string
				Circuits []struct {
					Circuit       string
					UnusedInGnark *int `json:"unused_in_gnark_hints"`
					Findings      []struct {
						Check, Kind, Name, Key string
						Output                 *int
						Allowed                bool
						InGnark                bool `json:"in_gnark"`
						Position               *struct {
							File         string
							Line, Column int
						}
					}
				}
			}
		}
		// runJSON runs the command with -json and reads what it printed,
		// which has to be one document and nothing else.
		runJSON := func(t *testing.T, code int, args ...string) (document, string, string) {
			t.Helper()
			var stdout, stderr bytes.Buffer
			if got := run(append([]string{"-json"}, args...), &stdout, &stderr); got != code {
				t.Errorf("exit status %d, want %d\nstderr:\n%s", got, code, stderr.String())
			}
			var doc document
			dec := json.NewDecoder(bytes.NewReader(stdout.Bytes()))
			if err := dec.Decode(&doc); err != nil {
				t.Fatalf("stdout is not the document: %v\n%s", err, stdout.String())
			}
			if dec.More() {
				t.Errorf("stdout has more than one document:\n%s", stdout.String())
			}
			if doc.ExitStatus != code {
				t.Errorf("the document gives exit status %d, and the command exits with %d", doc.ExitStatus, code)
			}
			if after := snapshot(t, dir); !reflect.DeepEqual(before, after) {
				t.Errorf("the module was modified:\nbefore %v\nafter  %v", before, after)
			}
			return doc, stdout.String(), stderr.String()
		}

		// The whole document, so that no field changes its name or its place
		// unnoticed: programs read this. It has a circuit of each kind, which
		// are one that was checked, one that could not be and one left out,
		// and a finding of each kind, one of them accepted.
		t.Run("the whole document", func(t *testing.T) {
			allow := filepath.Join(allowDir, "json.txt")
			write(t, allow, `# example.org/target/hints
== Dropper
unused-hint-output: output 1 of hint "example.org/target/hints.pair"
== Old
unconstrained-input: public input "X" (wire 1) appears in no constraint
# example.org/target/testonly
== Echo
skipped: nothing to see
`)
			_, stdout, stderr := runJSON(t, exitError, "-gnark-hints", "-allow", allow, "./hints", "./odd", "./sum", "./testonly")
			want := strings.NewReplacer("ALLOW", allow, "\n\t\t", "\n").Replace(`
		{
			"exit_status": 2,
			"summary": {
				"packages": 4,
				"circuits": 5,
				"with_unconstrained_inputs": 1,
				"with_unused_hint_outputs": 0,
				"not_checked": 4,
				"skipped": 1
			},
			"not_in_run": [
				{
					"package": "example.org/target/deep/cube",
					"types": [
						{
							"type": "wide",
							"position": {
								"file": "deep/cube/circuits_test.go",
								"line": 5,
								"column": 6
							}
						},
						{
							"type": "Cube",
							"position": {
								"file": "deep/cube/cube.go",
								"line": 6,
								"column": 6
							}
						}
					]
				},
				{
					"package": "example.org/target/first",
					"types": [
						{
							"type": "First",
							"position": {
								"file": "first/first.go",
								"line": 5,
								"column": 6
							}
						}
					]
				},
				{
					"package": "example.org/target/fixed",
					"types": [
						{
							"type": "Scaled",
							"position": {
								"file": "fixed/fixed.go",
								"line": 10,
								"column": 6
							}
						},
						{
							"type": "Listed",
							"position": {
								"file": "fixed/fixed.go",
								"line": 26,
								"column": 6
							}
						}
					]
				},
				{
					"package": "example.org/target/indexed",
					"types": [
						{
							"type": "Batch",
							"position": {
								"file": "indexed/indexed.go",
								"line": 15,
								"column": 6
							}
						},
						{
							"type": "Loop",
							"position": {
								"file": "indexed/indexed.go",
								"line": 44,
								"column": 6
							}
						}
					]
				},
				{
					"package": "example.org/target/made",
					"types": [
						{
							"type": "Sum",
							"position": {
								"file": "made/made.go",
								"line": 10,
								"column": 6
							}
						}
					]
				},
				{
					"package": "example.org/target/named",
					"types": [
						{
							"type": "Pair",
							"position": {
								"file": "named/circuit.go",
								"line": 6,
								"column": 6
							}
						}
					]
				},
				{
					"package": "example.org/target/nested",
					"types": [
						{
							"type": "Table",
							"position": {
								"file": "nested/nested.go",
								"line": 16,
								"column": 6
							}
						},
						{
							"type": "Head",
							"position": {
								"file": "nested/nested.go",
								"line": 39,
								"column": 6
							}
						}
					]
				},
				{
					"package": "example.org/target/outside",
					"types": [
						{
							"type": "Echo",
							"position": {
								"file": "outside/outside.go",
								"line": 5,
								"column": 6
							}
						}
					]
				},
				{
					"package": "example.org/target/panics",
					"types": [
						{
							"type": "Echo",
							"position": {
								"file": "panics/panics.go",
								"line": 5,
								"column": 6
							}
						}
					]
				},
				{
					"package": "example.org/target/shaped",
					"types": [
						{
							"type": "Echo",
							"position": {
								"file": "shaped/shaped.go",
								"line": 5,
								"column": 6
							}
						}
					]
				},
				{
					"package": "example.org/target/typed",
					"types": [
						{
							"type": "Echo",
							"position": {
								"file": "typed/typed.go",
								"line": 5,
								"column": 6
							}
						}
					]
				},
				{
					"package": "example.org/target/where",
					"types": [
						{
							"type": "Places",
							"position": {
								"file": "where/where.go",
								"line": 14,
								"column": 6
							}
						}
					]
				},
				{
					"package": "example.org/target/wide",
					"types": [
						{
							"type": "Wide",
							"position": {
								"file": "wide/wide.go",
								"line": 12,
								"column": 6
							}
						}
					]
				},
				{
					"package": "example.org/target/zk",
					"types": [
						{
							"type": "Session",
							"position": {
								"file": "zk/circuit.go",
								"line": 6,
								"column": 6
							}
						},
						{
							"type": "Product",
							"position": {
								"file": "zk/circuit.go",
								"line": 18,
								"column": 6
							}
						},
						{
							"type": "Pair",
							"position": {
								"file": "zk/circuits_test.go",
								"line": 5,
								"column": 6
							}
						}
					]
				}
			],
			"packages": [
				{
					"package": "example.org/target/hints",
					"circuits": [
						{
							"circuit": "Dropper",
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
							"constraints": 3,
							"public_inputs": 1,
							"secret_inputs": 1,
							"hints_checked": true,
							"hint_outputs": 3,
							"unused_in_gnark_hints": 1,
							"findings": [
								{
									"check": "unused-hint-output",
									"kind": "hint output",
									"name": "github.com/consensys/gnark/constraint/solver.InvZeroHint",
									"wire": 4,
									"output": 0,
									"key": "unused-hint-output:github.com/consensys/gnark/constraint/solver.InvZeroHint#0",
									"allowed": false,
									"in_gnark": true,
									"call_sites": [
										{
											"file": "hints/hints.go",
											"line": 25,
											"column": 30
										}
									]
								},
								{
									"check": "unused-hint-output",
									"kind": "hint output",
									"name": "example.org/target/hints.pair",
									"wire": 6,
									"output": 1,
									"key": "unused-hint-output:example.org/target/hints.pair#1",
									"allowed": true,
									"call_sites": [
										{
											"file": "hints/hints.go",
											"line": 28,
											"column": 29
										}
									]
								}
							]
						}
					]
				},
				{
					"package": "example.org/target/odd",
					"errors": [
						"GnarkspectCircuits: \"\" cannot be the name of a circuit: a name is one line, with no space at either end",
						"GnarkspectCircuits: \" padded\" cannot be the name of a circuit: a name is one line, with no space at either end",
						"GnarkspectCircuits: \"two\\nlines\" cannot be the name of a circuit: a name is one line, with no space at either end"
					],
					"circuits": [
						{
							"circuit": "Fine",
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
							"constraints": 1,
							"public_inputs": 1,
							"secret_inputs": 1,
							"hints_checked": true,
							"hint_outputs": 0,
							"unused_in_gnark_hints": 0,
							"findings": []
						},
						{
							"circuit": "Nothing",
							"checks": [
								{
									"check": "unconstrained-input",
									"status": "not-run",
									"reason": "no-circuit"
								},
								{
									"check": "unused-hint-output",
									"status": "not-run",
									"reason": "no-circuit"
								},
								{
									"check": "free-hint-output",
									"status": "not-run",
									"reason": "no-circuit"
								},
								{
									"check": "free-public-output",
									"status": "not-run",
									"reason": "no-circuit"
								}
							],
							"errors": [
								"the circuit is nil"
							]
						}
					]
				},
				{
					"package": "example.org/target/sum",
					"circuits": [
						{
							"circuit": "Sum",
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
							"constraints": 1,
							"public_inputs": 2,
							"secret_inputs": 3,
							"hints_checked": true,
							"hint_outputs": 0,
							"unused_in_gnark_hints": 0,
							"findings": [
								{
									"check": "unconstrained-input",
									"kind": "public",
									"name": "Spare",
									"wire": 2,
									"key": "unconstrained-input:Spare",
									"allowed": false,
									"position": {
										"file": "sum/sum.go",
										"line": 8,
										"column": 2
									}
								}
							]
						}
					]
				},
				{
					"package": "example.org/target/testonly",
					"circuits": [
						{
							"circuit": "Echo",
							"checks": [
								{
									"check": "unconstrained-input",
									"status": "not-run",
									"reason": "skipped"
								},
								{
									"check": "unused-hint-output",
									"status": "not-run",
									"reason": "skipped"
								},
								{
									"check": "free-hint-output",
									"status": "not-run",
									"reason": "skipped"
								},
								{
									"check": "free-public-output",
									"status": "not-run",
									"reason": "skipped"
								}
							],
							"skipped": true,
							"reason": "nothing to see"
						}
					]
				}
			],
			"stale_allow_entries": [
				{
					"file": "ALLOW",
					"line": 5,
					"message": "example.org/target/hints has no circuit Old; delete the line"
				}
			]
		}
		`)[1:]
			if stdout != want {
				t.Errorf("stdout:\n%s\nwant:\n%s", stdout, want)
			}
			// What is wrong with the allow file is said where it always was.
			if want := allow + ":5: example.org/target/hints has no circuit Old; delete the line\n"; stderr != want {
				t.Errorf("stderr is %q, want %q", stderr, want)
			}
		})

		t.Run("a run with nothing to report", func(t *testing.T) {
			doc, stdout, stderr := runJSON(t, exitClean, "./deep/...")
			if len(doc.Packages) != 1 || len(doc.Packages[0].Circuits) != 1 || doc.Packages[0].Circuits[0].Circuit != "Cube" {
				t.Errorf("the document is not about Cube alone:\n%s", stdout)
			}
			// A list with nothing in it is a list, for whoever loops over it.
			if !strings.Contains(stdout, `"findings": []`) || stderr != "" {
				t.Errorf("stdout lacks an empty list of findings, or stderr has something:\n%s\n%s", stdout, stderr)
			}
		})

		t.Run("gnark's own hints, counted and not listed", func(t *testing.T) {
			doc, stdout, _ := runJSON(t, exitClean, "./hints")
			c := doc.Packages[0].Circuits[0]
			if c.UnusedInGnark == nil || *c.UnusedInGnark != 1 || len(c.Findings) != 1 || c.Findings[0].InGnark || c.Findings[0].Name != "example.org/target/hints.pair" {
				t.Errorf("the document does not count one output of gnark's own hints and list the other finding:\n%s", stdout)
			}
		})

		t.Run("the places of the inputs", func(t *testing.T) {
			allow := filepath.Join(allowDir, "json-where.txt")
			write(t, allow, "# example.org/target/where\n== Places\n"+whereFile+`:1: unconstrained-input: public input "Top" (wire 1) appears in no constraint`+"\n")
			doc, stdout, _ := runJSON(t, exitFindings, "-allow", allow, "./where/...")
			if len(doc.Packages) != 1 || len(doc.Packages[0].Circuits) != 1 {
				t.Fatalf("the document is not about one circuit:\n%s", stdout)
			}
			type found struct {
				name, kind, file string
				line             int
				allowed          bool
			}
			var got []found
			for _, f := range doc.Packages[0].Circuits[0].Findings {
				if f.Position == nil || f.Check != checkInput || f.Key != checkInput+":"+f.Name || f.Output != nil {
					t.Errorf("finding %+v has no place, or is not an input with its key", f)
					continue
				}
				got = append(got, found{f.Name, f.Kind, f.Position.File, f.Position.Line, f.Allowed})
			}
			// A document names its files with slashes on every system.
			const where, parts = "where/where.go", "where/parts/parts.go"
			want := []found{
				{"Top", "public", where, lineOf(t, whereSource, "Top "), true},
				{"other", "public", where, lineOf(t, whereSource, "Named "), false},
				{"Seed", "secret", where, lineOf(t, whereSource, "Seed "), false},
				{"Row_1", "secret", where, lineOf(t, whereSource, "Row "), false},
				{"Leaf_Unused", "secret", parts, lineOf(t, partsSource, "Unused "), false},
				{"Far_X", "secret", where, lineOf(t, whereSource, "Far "), false},
				{"Far_Y", "secret", where, lineOf(t, whereSource, "Far "), false},
				{"Inline_Deep", "secret", where, lineOf(t, whereSource, "Deep "), false},
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("findings:\n%+v\nwant:\n%+v", got, want)
			}
		})

		// A document has every finding, each under its own name: what the
		// report puts on one line is not put together here, and an entry for
		// several inputs accepts each of them.
		t.Run("inputs that share a line of the report", func(t *testing.T) {
			allow := filepath.Join(allowDir, "json-indexed.txt")
			write(t, allow, "# example.org/target/indexed\n== Batch\n"+`unconstrained-input: 3 secret inputs "Path_*" (first at wire 4) appear in no constraint`+"\n")
			doc, stdout, _ := runJSON(t, exitFindings, "-allow", allow, "-circuit", "Batch", "./indexed")
			if len(doc.Packages) != 1 || len(doc.Packages[0].Circuits) != 1 {
				t.Fatalf("the document is not about one circuit:\n%s", stdout)
			}
			var got []string
			for _, f := range doc.Packages[0].Circuits[0].Findings {
				if f.Position == nil || f.Key != checkInput+":"+f.Name || f.Allowed != strings.HasPrefix(f.Name, "Path_") {
					t.Errorf("finding %+v has no place, or not its own key, or is accepted when it is not one of Path", f)
				}
				got = append(got, f.Name)
			}
			want := []string{"Pub_0", "Pub_1", "Path_0", "Path_1", "Path_2",
				"Keys_1_Limbs_0", "Keys_1_Limbs_1", "Keys_1_Limbs_2", "Keys_1_Limbs_3",
				"Tail_0_Limbs_0", "Tail_0_Limbs_1", "Tail_0_Limbs_2", "Tail_0_Limbs_3",
				"Tail_1_Limbs_0", "Tail_1_Limbs_1", "Tail_1_Limbs_2", "Tail_1_Limbs_3",
				"Rows_1_0", "Rows_1_1", "Last_0"}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("findings:\n%v\nwant:\n%v", got, want)
			}
		})

		// The document says which package it was, and the go command says why
		// on stderr, as it does without -json.
		t.Run("a generated test that does not build", func(t *testing.T) {
			doc, stdout, stderr := runJSON(t, exitError, "-circuit", "Missing", "./zk")
			if len(doc.Packages) != 1 || doc.Packages[0].Package != "example.org/target/zk" ||
				!reflect.DeepEqual(doc.Packages[0].Errors, []string{"the generated test did not run"}) || !strings.Contains(stdout, `"circuits": []`) {
				t.Errorf("the document does not say that the test did not run:\n%s", stdout)
			}
			if !strings.Contains(stderr, "undefined: Missing") {
				t.Errorf("stderr lacks the compiler's error:\n%s", stderr)
			}
		})

		// A run that fails before there is anything to report prints no
		// document: stdout is a whole one or empty.
		t.Run("a run that does not get as far as a report", func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if code := run([]string{"-json", "-allow", filepath.Join(allowDir, "missing.txt"), "./zk"}, &stdout, &stderr); code != exitError {
				t.Errorf("exit status %d, want %d", code, exitError)
			}
			if stdout.Len() != 0 || !strings.Contains(stderr.String(), "-allow: open ") {
				t.Errorf("stdout is not empty, or stderr lacks the reason:\n%s\n%s", stdout.String(), stderr.String())
			}
		})
	})
}

// The sources of the two packages TestRun declares inputs in many places
// with. Places uses three of its eleven inputs.
const (
	whereSource = `package where

import (
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/algebra/native/twistededwards"

	"example.org/target/where/parts"
)

type Base struct {
	Seed frontend.Variable
}

type Places struct {
	Base
	Top    frontend.Variable ` + "`gnark:\",public\"`" + `
	Named  frontend.Variable ` + "`gnark:\"other,public\"`" + `
	Row    [3]frontend.Variable
	Leaf   parts.Leaf
	Far    twistededwards.Point
	Inline struct {
		Deep frontend.Variable
	}
}

func (c *Places) Define(api frontend.API) error {
	api.AssertIsEqual(api.Mul(c.Row[0], c.Row[2]), c.Leaf.Used)
	return nil
}
`
	partsSource = `package parts

import "github.com/consensys/gnark/frontend"

type Leaf struct {
	Used   frontend.Variable
	Unused frontend.Variable
}
`
)

// The source of the package TestRun has inputs that differ only in an index
// with. Batch uses 7 of its 27 inputs, and Loop drops the same output of a
// hint three times.
const indexedSource = `package indexed

import (
	"math/big"

	"github.com/consensys/gnark/frontend"
)

// Number is a number in four limbs.
type Number struct {
	Limbs [4]frontend.Variable
}

// Batch adds up its first key and its first row, and leaves the rest alone.
type Batch struct {
	Root frontend.Variable    ` + "`gnark:\",public\"`" + `
	Pub  [2]frontend.Variable ` + "`gnark:\",public\"`" + `
	Path [3]frontend.Variable
	Keys [2]Number
	Tail [2]Number
	Rows [2][2]frontend.Variable
	Last [1]frontend.Variable
}

func (c *Batch) Define(api frontend.API) error {
	sum := frontend.Variable(0)
	for _, limb := range c.Keys[0].Limbs {
		sum = api.Add(sum, limb)
	}
	for _, v := range c.Rows[0] {
		sum = api.Add(sum, v)
	}
	api.AssertIsEqual(sum, c.Root)
	return nil
}

func pair(_ *big.Int, in, out []*big.Int) error {
	out[0].Set(in[0])
	out[1].Set(in[0])
	return nil
}

// Loop calls its hint three times and reads the first output each time.
type Loop struct {
	In frontend.Variable ` + "`gnark:\",public\"`" + `
}

func (c *Loop) Define(api frontend.API) error {
	for i := 0; i < 3; i++ {
		out, err := api.Compiler().NewHint(pair, 2, c.In)
		if err != nil {
			return err
		}
		api.AssertIsEqual(out[0], c.In)
	}
	return nil
}
`

// lineOf returns the number of the line of source on which a struct field is
// declared, given how its declaration starts.
func lineOf(t *testing.T, source, declared string) int {
	t.Helper()
	for i, line := range strings.Split(source, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), declared) {
			return i + 1
		}
	}
	t.Fatalf("no line of the source starts with %q", declared)
	return 0
}

// circuitsModule gives the packages of TestRun's module the function that
// says how their circuits are made, which is what the owner of a module writes
// once. Every package below the module root can then be checked.
func circuitsModule(t *testing.T, dir string) {
	// Product is given at two sizes, under names of their own, and Pair is a
	// circuit the package has in its tests alone. Session is not mentioned.
	write(t, filepath.Join(dir, "zk", "circuits_test.go"), `package zk

import "github.com/consensys/gnark/frontend"

type Pair struct {
	Left  frontend.Variable `+"`gnark:\",public\"`"+`
	Right frontend.Variable
}

func (c *Pair) Define(api frontend.API) error {
	api.AssertIsEqual(c.Left, c.Right)
	return nil
}

func GnarkspectCircuits() map[string]frontend.Circuit {
	return map[string]frontend.Circuit{
		"Product/3": NewProduct(3),
		"Product/1": NewProduct(1),
		"Pair":      &Pair{},
	}
}
`)
	write(t, filepath.Join(dir, "sum", "circuits_test.go"), `package sum

import "github.com/consensys/gnark/frontend"

func GnarkspectCircuits() map[string]frontend.Circuit {
	return map[string]frontend.Circuit{"Sum": &Sum{Terms: make([]frontend.Variable, 3)}}
}
`)
	// A circuit that is not a Cube, under Cube's name.
	write(t, filepath.Join(dir, "deep", "cube", "circuits_test.go"), `package cube

import "github.com/consensys/gnark/frontend"

type wide struct {
	Out frontend.Variable `+"`gnark:\",public\"`"+`
	In  [2]frontend.Variable
}

func (c *wide) Define(api frontend.API) error {
	api.AssertIsEqual(api.Mul(c.In[0], c.In[1]), c.Out)
	return nil
}

func GnarkspectCircuits() map[string]frontend.Circuit {
	return map[string]frontend.Circuit{"Cube": &wide{}}
}
`)
	// A package that is nothing but a test file.
	write(t, filepath.Join(dir, "testonly", "echo_test.go"), `package testonly

import "github.com/consensys/gnark/frontend"

type Echo struct {
	Out frontend.Variable `+"`gnark:\",public\"`"+`
	In  frontend.Variable
}

func (c *Echo) Define(api frontend.API) error {
	api.AssertIsEqual(c.In, c.Out)
	return nil
}

func GnarkspectCircuits() map[string]frontend.Circuit {
	return map[string]frontend.Circuit{"Echo": &Echo{}}
}
`)
}

// brokenPackages adds packages whose GnarkspectCircuits cannot be used, each
// in a way of its own.
func brokenPackages(t *testing.T, dir string) {
	const echo = `
import "github.com/consensys/gnark/frontend"

type Echo struct {
	Out frontend.Variable ` + "`gnark:\",public\"`" + `
	In  frontend.Variable
}

func (c *Echo) Define(api frontend.API) error {
	api.AssertIsEqual(c.In, c.Out)
	return nil
}
`
	write(t, filepath.Join(dir, "panics", "panics.go"), "package panics\n"+echo)
	write(t, filepath.Join(dir, "panics", "panics_test.go"), `package panics

import "github.com/consensys/gnark/frontend"

func GnarkspectCircuits() map[string]frontend.Circuit { panic("no parameters") }
`)

	write(t, filepath.Join(dir, "odd", "odd.go"), "package odd\n"+echo)
	write(t, filepath.Join(dir, "odd", "odd_test.go"), `package odd

import "github.com/consensys/gnark/frontend"

func GnarkspectCircuits() map[string]frontend.Circuit {
	return map[string]frontend.Circuit{
		"":           &Echo{},
		" padded":    &Echo{},
		"two\nlines": &Echo{},
		"Nothing":    nil,
		"Fine":       &Echo{},
	}
}
`)

	write(t, filepath.Join(dir, "typed", "typed.go"), "package typed\n"+echo)
	write(t, filepath.Join(dir, "typed", "typed_test.go"), `package typed

func GnarkspectCircuits() map[string]*Echo { return map[string]*Echo{"Echo": {}} }
`)

	write(t, filepath.Join(dir, "shaped", "shaped.go"), "package shaped\n"+echo)
	write(t, filepath.Join(dir, "shaped", "shaped_test.go"), `package shaped

import "github.com/consensys/gnark/frontend"

func GnarkspectCircuits(n int) map[string]frontend.Circuit { return nil }
`)

	write(t, filepath.Join(dir, "outside", "outside.go"), "package outside\n"+echo)
	write(t, filepath.Join(dir, "outside", "outside_test.go"), `package outside_test

import (
	"example.org/target/outside"
	"github.com/consensys/gnark/frontend"
)

func GnarkspectCircuits() map[string]frontend.Circuit {
	return map[string]frontend.Circuit{"Echo": &outside.Echo{}}
}
`)
}

// mutationModule gives a module the packages TestRunMutate runs -mutate on.
//
// div has a division that leaves its remainder free: in Division, which
// publishes the quotient, and in Shares, which divides in a loop. bad has a
// witness for every way a witness can be of no use. plain has no witness.
func mutationModule(t *testing.T, dir string) {
	write(t, filepath.Join(dir, "div", "circuit.go"), `package div

import (
	"math/big"

	"github.com/consensys/gnark/frontend"
)

func divMod(_ *big.Int, in, out []*big.Int) error {
	out[0].DivMod(in[0], in[1], out[1])
	return nil
}

// divide returns total divided by parts. The quotient and the remainder are
// held to 8 bits, and the remainder is not held below parts.
func divide(api frontend.API, total, parts frontend.Variable) (frontend.Variable, error) {
	out, err := api.Compiler().NewHint(divMod, 2, total, parts)
	if err != nil {
		return nil, err
	}
	api.AssertIsEqual(api.Add(api.Mul(out[0], parts), out[1]), total)
	api.ToBinary(out[0], 8)
	api.ToBinary(out[1], 8)
	return out[0], nil
}

// Division publishes the quotient.
type Division struct {
	Total    frontend.Variable `+"`"+`gnark:",public"`+"`"+`
	Parts    frontend.Variable `+"`"+`gnark:",public"`+"`"+`
	Quotient frontend.Variable `+"`"+`gnark:",public"`+"`"+`
}

func (c *Division) Define(api frontend.API) error {
	quotient, err := divide(api, c.Total, c.Parts)
	if err != nil {
		return err
	}
	api.AssertIsEqual(quotient, c.Quotient)
	return nil
}

// Shares divides in a loop and keeps no quotient.
type Shares struct {
	Totals [3]frontend.Variable `+"`"+`gnark:",public"`+"`"+`
	Parts  frontend.Variable    `+"`"+`gnark:",public"`+"`"+`
}

func (c *Shares) Define(api frontend.API) error {
	for _, total := range c.Totals {
		if _, err := divide(api, total, c.Parts); err != nil {
			return err
		}
	}
	return nil
}

// Square calls no hint.
type Square struct {
	Square frontend.Variable `+"`"+`gnark:",public"`+"`"+`
	Root   frontend.Variable
}

func (c *Square) Define(api frontend.API) error {
	api.AssertIsEqual(api.Mul(c.Root, c.Root), c.Square)
	return nil
}

// Idle is given no witness.
type Idle struct {
	Quotient frontend.Variable `+"`"+`gnark:",public"`+"`"+`
}

func (c *Idle) Define(api frontend.API) error {
	api.AssertIsEqual(c.Quotient, 1)
	return nil
}
`)
	write(t, filepath.Join(dir, "div", "witnesses_test.go"), `package div

import (
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
)

func init() { solver.RegisterHint(divMod) }

func GnarkspectWitnesses() map[string][]frontend.Circuit {
	return map[string][]frontend.Circuit{
		"Division": {
			&Division{Total: 17, Parts: 5, Quotient: 3},
			&Division{Total: 23, Parts: 5, Quotient: 4},
		},
		"Shares": {&Shares{Totals: [3]frontend.Variable{17, 23, 17}, Parts: 5}},
		"Square": {&Square{Square: 9, Root: 3}},
	}
}
`)
	write(t, filepath.Join(dir, "bad", "circuit.go"), `package bad

import (
	"math/big"

	"github.com/consensys/gnark/frontend"
)

func half(_ *big.Int, in, out []*big.Int) error {
	out[0].Rsh(in[0], 1)
	return nil
}

// Halved calls a hint that the package registers nowhere.
type Halved struct {
	Whole frontend.Variable `+"`"+`gnark:",public"`+"`"+`
}

func (c *Halved) Define(api frontend.API) error {
	out, err := api.Compiler().NewHint(half, 1, c.Whole)
	if err != nil {
		return err
	}
	api.AssertIsEqual(api.Add(out[0], out[0]), c.Whole)
	return nil
}

type Sum struct {
	Total frontend.Variable `+"`"+`gnark:",public"`+"`"+`
	A, B  frontend.Variable
}

func (c *Sum) Define(api frontend.API) error {
	api.AssertIsEqual(api.Add(c.A, c.B), c.Total)
	return nil
}

type Empty struct {
	One frontend.Variable `+"`"+`gnark:",public"`+"`"+`
}

func (c *Empty) Define(api frontend.API) error {
	api.AssertIsEqual(c.One, 1)
	return nil
}
`)
	write(t, filepath.Join(dir, "bad", "witnesses_test.go"), `package bad

import "github.com/consensys/gnark/frontend"

func GnarkspectWitnesses() map[string][]frontend.Circuit {
	return map[string][]frontend.Circuit{
		"Halved": {&Halved{Whole: 8}},
		"Sum": {
			&Sum{Total: 5, A: 2, B: 3},
			&Sum{Total: 6, A: 2, B: 3},
			nil,
			&Halved{Whole: 8},
			&Sum{Total: 5, A: 2},
		},
		"Empty": {},
		"Gone":  {&Sum{Total: 5, A: 2, B: 3}},
	}
}
`)
	write(t, filepath.Join(dir, "plain", "circuit.go"), `package plain

import "github.com/consensys/gnark/frontend"

type Echo struct {
	In  frontend.Variable
	Out frontend.Variable `+"`"+`gnark:",public"`+"`"+`
}

func (c *Echo) Define(api frontend.API) error {
	api.AssertIsEqual(c.In, c.Out)
	return nil
}
`)
}

// TestRunMutate runs the command with -mutate on a module of its own: what a
// run reports, what it exits with, and that a report passed back with -allow
// accepts what it lists.
func TestRunMutate(t *testing.T) {
	if v := os.Getenv("GNARKSPECT_WANT_GNARK"); v != "" {
		t.Skipf("scripts/test-gnark-versions.sh runs the command on gnark %s itself", v)
	}
	dir := targetModule(t)
	mutationModule(t, dir)
	allowDir := t.TempDir()
	enter(t, dir)

	const (
		divMod     = "example.org/target/div.divMod"
		division   = "== Division\ngnarkspect: gnark v0.9.0, R1CS, 21 constraints, 3 public and 0 secret inputs: 0 unconstrained; 18 hint outputs: 0 unused\n"
		freeShares = `free-hint-output: outputs 0, 1 of hint "` + divMod + `" can be 2, 7 in place of 3, 2 with every constraint still satisfied (inputs 17, 5, in 2 calls)`
		// 23 = 4⋅5 + 3, and 3⋅5 + 8 is as good.
		freeSharesNext = `free-hint-output: outputs 0, 1 of hint "` + divMod + `" can be 3, 8 in place of 4, 3 with every constraint still satisfied (inputs 23, 5)`
		freeQuotient   = `free-public-output: public input "Quotient" can be 2 in place of 3 for the same secret inputs, with outputs 0, 1 of hint "` + divMod + `" 2, 7 in place of 3, 2 (inputs 17, 5)`
		freeQuotient2  = `free-public-output: public input "Quotient" can be 3 in place of 4 for the same secret inputs, with outputs 0, 1 of hint "` + divMod + `" 3, 8 in place of 4, 3 (inputs 23, 5)`
		noOutputs      = "; 3 mutated: 1 with free hint outputs, 0 with free public outputs\n"
		// Where the source of div calls divMod, on a line under the first
		// one of a circuit that is about the hint.
		called  = `note: hint "` + divMod + `" is passed to NewHint at div/circuit.go:17; ` + notRecorded + "\n"
		declare = "Declare func GnarkspectWitnesses() map[string][]frontend.Circuit in a _test.go file of the package"
	)
	// An entry for a circuit whose witness is of no use is not known to be
	// out of date, and the run has its error to report.
	unusable := filepath.Join(allowDir, "unusable.txt")
	write(t, unusable, "# example.org/target/bad\n== Halved\n"+
		`free-hint-output: output 0 of hint "example.org/target/bad.half" can be 5 in place of 4 with every constraint still satisfied (inputs 8)`+"\n")

	runCasesIn(t, dir, []runCase{
		{
			// The quotient is a public input, which the witness fixes, and
			// the remainder follows from it: nothing is found in Division
			// while only the hint is replaced. Shares keeps no quotient.
			name: "the hints alone",
			args: []string{"-mutate", "./div"},
			// A hint output that is free is listed and counted. Whether it
			// matters is for a reader to say, so it does not fail the run.
			code: exitClean,
			stdout: []string{
				"# example.org/target/div\n" + division +
					"gnarkspect: witness 1 of 2: 3 hint calls, 2 of gnark's own left as they are; 17 of 17 mutations tried: 0 accepted\n" +
					"gnarkspect: witness 2 of 2: 3 hint calls, 2 of gnark's own left as they are; 18 of 18 mutations tried: 0 accepted\n" +
					// Idle has no witness and is checked as without -mutate.
					"== Idle\ngnarkspect: gnark v0.9.0, R1CS, 1 constraints, 1 public and 0 secret inputs: 0 unconstrained; no hints\n" + saidNoWitness + "== Shares\n",
				// The call with 17 and 5 is made twice, and the two are
				// replaced together. The call with 23 and 5 is the other.
				"gnarkspect: witness 1 of 1: 9 hint calls, 6 of gnark's own left as they are; 35 of 35 mutations tried: 2 accepted\n" +
					freeShares + "; likewise in 1 other call\n" + called + "== Square\n",
				"gnarkspect: witness 1 of 1: 0 hint calls; 0 of 0 mutations tried: 0 accepted\n" + saidNoOutput + saidNotSound +
					"gnarkspect: 4 circuits in 1 package: 0 with unconstrained inputs, 0 with unused hint outputs, 0 could not be checked" + noOutputs,
			},
			notStdouts: []string{"free-public-output", freeSharesNext},
		},
		{
			name: "a public input named as an output",
			args: []string{"-mutate", "-output", "Quotient", "./div"},
			code: exitFindings,
			stdout: []string{
				division +
					`gnarkspect: witness 1 of 2: 3 hint calls, 2 of gnark's own left as they are, "Quotient" named as an output; 71 of 71 mutations tried: 1 accepted` + "\n" +
					freeQuotient + "\n" + called +
					`gnarkspect: witness 2 of 2: 3 hint calls, 2 of gnark's own left as they are, "Quotient" named as an output; 77 of 77 mutations tried: 1 accepted` + "\n" +
					freeQuotient2 + "\n== Idle\n",
				// Shares has no input of the name, and is solved as before.
				"gnarkspect: witness 1 of 1: 9 hint calls, 6 of gnark's own left as they are; 35 of 35 mutations tried: 2 accepted\n",
				"; 3 mutated: 1 with free hint outputs, 1 with free public outputs\n",
			},
		},
		{
			name: "each finding on a line of its own",
			args: []string{"-mutate", "-each", "./div"},
			code: exitClean,
			stdout: []string{
				freeShares + "\n" + called + freeSharesNext + "\n== Square\n",
				noOutputs,
			},
			notStdouts: []string{"likewise in"},
		},
		{
			// A witness for Division is not a mistake in a run on Shares.
			// gnark's own hints are replaced too, which makes 87 mutations,
			// and the run stops at 40 of them.
			name: "one circuit, gnark's hints, and a limit",
			args: []string{"-mutate", "-gnark-hints", "-mutate-runs", "40", "-circuit", "Shares", "./div"},
			code: exitClean,
			stdout: []string{
				"== Shares\n",
				"gnarkspect: witness 1 of 1: 9 hint calls; 75 of 87 mutations tried: 2 accepted\n",
				// 40 is the limit of each: the 35 of divMod are all tried, as
				// without -gnark-hints, and 40 of the 52 of gnark's own hints.
				// So the run finds what it finds without -gnark-hints.
				"75 of 87 mutations tried: 2 accepted\n" + freeShares + "; likewise in 1 other call\n" + called,
			},
			notStdouts: []string{"== Division", "error: ", "left as they are"},
		},
		{
			name: "witnesses that cannot be used",
			args: []string{"-mutate", "-allow", unusable, "./bad"},
			code: exitError,
			stdout: []string{
				"# example.org/target/bad\n" +
					`error: GnarkspectWitnesses: "Gone" is not the name of a circuit of the package; a key is the name a circuit is reported under, after "== "` + "\n== Empty\n",
				"error: GnarkspectWitnesses has the name of the circuit and no witness under it\n" + saidNoUsable + "== Halved\n",
				`error: witness 1 of 1: the solver has no function for hint "example.org/target/bad.half". Register it for the tests of the package, in a _test.go file: func init() { solver.RegisterHint(...) }` + "\n" + saidNoUsable + "== Sum\n",
				// The witnesses of a circuit are solved one by one, and one
				// that fails does not hide the others.
				"gnarkspect: witness 1 of 5: 0 hint calls; 0 of 0 mutations tried: 0 accepted\n" +
					"error: witness 2 of 5: the witness does not solve the system as it is: ",
				"\nerror: witness 3 of 5: the witness is nil\n" +
					"error: witness 4 of 5: the witness is a bad.Halved, and the circuit is a bad.Sum\n" +
					"error: witness 5 of 5: the values do not make a witness: ",
				"gnarkspect: 3 circuits in 1 package: 0 with unconstrained inputs, 0 with unused hint outputs, 4 could not be checked; 1 mutated: 0 with free hint outputs, 0 with free public outputs\n",
			},
			notStderrs: []string{"has no finding"},
		},
		{
			name:   "no package with a witness",
			args:   []string{"-mutate", "./plain"},
			code:   exitError,
			stderr: "gnarkspect: -mutate needs a witness to solve a circuit with, and no package gives one. " + declare,
		},
		{
			// A package without witnesses is checked as without -mutate, next
			// to one that has them.
			name: "a package with witnesses and one without",
			args: []string{"-mutate", "./div", "./plain"},
			code: exitClean,
			stdout: []string{
				"# example.org/target/plain\n== Echo\ngnarkspect: gnark v0.9.0, R1CS, 1 constraints, 1 public and 1 secret inputs: 0 unconstrained; no hints\n" +
					saidNoWitness + saidNoOutput + saidNotSound +
					"gnarkspect: 5 circuits in 2 packages: 0 with unconstrained inputs, 0 with unused hint outputs, 0 could not be checked" + noOutputs,
			},
		},
		{
			// Idle has a public input Quotent, and no witness to move it in.
			name:   "an output no circuit with a witness has",
			args:   []string{"-mutate", "-output", "Quotient", "-output", "Quotent", "./div"},
			code:   exitError,
			stdout: []string{freeQuotient + "\n"},
			stderr: "gnarkspect: -output Quotent: no circuit that has a witness has a public input of that name\n",
		},
		{
			name:   "-output without -mutate",
			args:   []string{"-output", "Quotient", "./div"},
			code:   exitError,
			stderr: "gnarkspect: -output Quotient names a public input for -mutate to move, and there is no -mutate\n",
		},
		{
			name:   "-mutate-runs without -mutate",
			args:   []string{"-mutate-runs", "3", "./div"},
			code:   exitError,
			stderr: "gnarkspect: -mutate-runs says how many replacements -mutate tries, and there is no -mutate\n",
		},
		{
			name:   "a negative -mutate-runs",
			args:   []string{"-mutate", "-mutate-runs", "-1", "./div"},
			code:   exitError,
			stderr: "gnarkspect: -mutate-runs -1: want how many replacements to try\n",
		},
	})

	// A report is an allow file. The one of the run with -output lists a
	// finding in Division under each witness, and the one in Shares.
	var report, stderr bytes.Buffer
	if code := run([]string{"-mutate", "-output", "Quotient", "./div"}, &report, &stderr); code != exitFindings {
		t.Fatalf("exit status %d, want %d\nstderr:\n%s", code, exitFindings, stderr.String())
	}
	accepted := filepath.Join(allowDir, "accepted.txt")
	write(t, accepted, report.String())
	// Only what Shares has, for the run with -json below.
	shares := filepath.Join(allowDir, "shares.txt")
	write(t, shares, "# example.org/target/div\n== Shares\n"+freeShares+"; likewise in 1 other call\n")
	stale := "Division in example.org/target/div has no finding free-public-output: \"Quotient\" with outputs 0, 1 of hint \"" + divMod + "\"; delete the line\n"

	runCasesIn(t, dir, []runCase{
		{
			name: "a report passed back",
			args: []string{"-mutate", "-output", "Quotient", "-allow", accepted, "./div"},
			code: exitClean,
			stdout: []string{
				`"Quotient" named as an output; 71 of 71 mutations tried: 1 accepted; 1 finding allowed` + "\n",
				`"Quotient" named as an output; 77 of 77 mutations tried: 1 accepted; 1 finding allowed` + "\n",
				// One entry accepts the outputs in every call of the hint.
				"35 of 35 mutations tried: 2 accepted; 2 findings allowed\n",
				"; 3 mutated: 0 with free hint outputs, 0 with free public outputs\n",
			},
			notStdouts: []string{"free-hint-output", "free-public-output"},
		},
		{
			// Without -output the run does not move Quotient, and what the
			// file accepts in Division is not found: the two lines about it
			// are out of date for this run.
			name:   "a report passed back to a run made another way",
			args:   []string{"-mutate", "-allow", accepted, "./div"},
			code:   exitError,
			stdout: []string{"35 of 35 mutations tried: 2 accepted; 2 findings allowed\n"},
			stderr: accepted + ":5: " + stale + accepted + ":8: " + stale,
		},
		{
			// A run without -mutate solves nothing, and has nothing to say
			// about the entries of a run with it. One file serves both.
			name:       "a report passed back to a run without -mutate",
			args:       []string{"-allow", accepted, "./div"},
			code:       exitClean,
			stdout:     []string{"gnarkspect: 4 circuits in 1 package: 0 with unconstrained inputs, 0 with unused hint outputs, 0 could not be checked\n"},
			notStdouts: []string{"witness", "mutated"},
			notStderrs: []string{"delete the line"},
		},
	})

	t.Run("json", func(t *testing.T) {
		// The document as a reader of it has it: the fields of a witness in
		// one object, the numbers absent where there is an error.
		type mutation struct {
			Witness        int        `json:"witness"`
			Error          string     `json:"error"`
			HintCalls      *int       `json:"hint_calls"`
			GnarkHintCalls int        `json:"gnark_hint_calls"`
			GnarkHints     bool       `json:"gnark_hints_mutated"`
			Outputs        []string   `json:"outputs"`
			Mutations      int        `json:"mutations"`
			Tried          int        `json:"tried"`
			Accepted       int        `json:"accepted"`
			Rejected       int        `json:"rejected"`
			Undecided      int        `json:"undecided"`
			Findings       []jsonFree `json:"findings"`
		}
		type document struct {
			ExitStatus int `json:"exit_status"`
			Summary    struct {
				Errors   int                  `json:"not_checked"`
				Mutation *jsonMutationSummary `json:"mutation"`
			} `json:"summary"`
			Packages []struct {
				Circuits []struct {
					Circuit   string     `json:"circuit"`
					Mutations []mutation `json:"mutations"`
				} `json:"circuits"`
			} `json:"packages"`
			Stale   []jsonStale `json:"stale_allow_entries"`
			Unmoved []string    `json:"outputs_not_found"`
		}
		document1 := func(args ...string) (document, string) {
			t.Helper()
			var stdout, stderr bytes.Buffer
			code := run(append([]string{"-json"}, args...), &stdout, &stderr)
			var doc document
			if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil {
				t.Fatalf("%v\nstdout:\n%s\nstderr:\n%s", err, stdout.String(), stderr.String())
			}
			if doc.ExitStatus != code {
				t.Errorf("exit status %d, and exit_status %d in the document", code, doc.ExitStatus)
			}
			if len(doc.Packages) != 1 {
				t.Fatalf("the document is of %d packages, want 1:\n%s", len(doc.Packages), stdout.String())
			}
			return doc, stdout.String()
		}

		doc, text := document1("-mutate", "-output", "Quotient", "-allow", shares, "./div")
		if doc.ExitStatus != exitFindings || len(doc.Stale) != 0 || len(doc.Unmoved) != 0 {
			t.Errorf("exit_status %d with %d stale entries and outputs_not_found %q", doc.ExitStatus, len(doc.Stale), doc.Unmoved)
		}
		// What Shares has is accepted, so no circuit is left with a free hint
		// output of its own.
		if m := doc.Summary.Mutation; m == nil || *m != (jsonMutationSummary{Circuits: 3, FreeHints: 0, FreePublic: 1}) {
			t.Errorf("summary.mutation = %+v", m)
		}
		byName := map[string][]mutation{}
		for _, c := range doc.Packages[0].Circuits {
			byName[c.Circuit] = c.Mutations
		}
		if len(byName) != 4 {
			t.Fatalf("the document is of %d circuits, want 4:\n%s", len(byName), text)
		}
		// Idle has no witness, and so no "mutations" at all.
		if strings.Count(text, `"mutations": [`) != 3 || strings.Contains(text, "null") {
			t.Errorf("the document has \"mutations\" for a circuit without a witness, or a null:\n%s", text)
		}

		division := byName["Division"]
		if len(division) != 2 || division[0].HintCalls == nil || division[1].HintCalls == nil {
			t.Fatalf("Division has mutations %+v, want those of two witnesses", division)
		}
		first := division[0]
		if first.Witness != 1 || first.Error != "" || *first.HintCalls != 3 || first.GnarkHintCalls != 2 || first.GnarkHints ||
			first.Mutations != 71 || first.Tried != 71 || first.Accepted != 1 || first.Rejected != 70 || first.Undecided != 0 ||
			!reflect.DeepEqual(first.Outputs, []string{"Quotient"}) {
			t.Errorf("the first witness of Division: %+v", first)
		}
		want := jsonFree{
			Check: checkFreePublic, Hint: divMod, Outputs: []int{0, 1}, Inputs: []string{"17", "5"}, Calls: 1,
			From: []string{"3", "2"}, To: []string{"2", "7"},
			Public: "Quotient", PublicFrom: "3", PublicTo: "2",
			Key:       "free-public-output:Quotient@" + divMod + "#0,1",
			CallSites: []jsonPosition{{File: "div/circuit.go", Line: 17, Column: 29}},
		}
		if len(first.Findings) != 1 || !reflect.DeepEqual(first.Findings[0], want) {
			t.Errorf("the first witness of Division has findings\n%+v\nwant\n%+v", first.Findings, want)
		}
		if got := division[1].Findings; division[1].Witness != 2 || len(got) != 1 || got[0].Key != want.Key || got[0].PublicTo != "3" {
			t.Errorf("the second witness of Division: %+v", division[1])
		}

		// An accepted finding stays in the document, marked.
		got := byName["Shares"]
		if len(got) != 1 || len(got[0].Findings) != 2 || got[0].Outputs == nil || len(got[0].Outputs) != 0 {
			t.Fatalf("Shares has mutations %+v, want one witness with two findings and no output", got)
		}
		for i, f := range got[0].Findings {
			if f.Check != checkFreeHint || f.Key != "free-hint-output:"+divMod+"#0,1" || !f.Allowed || f.Public != "" || f.Calls != 2-i {
				t.Errorf("finding %d of Shares: %+v", i, f)
			}
		}
		if square := byName["Square"]; len(square) != 1 || square[0].HintCalls == nil || square[0].Findings == nil || len(square[0].Findings) != 0 {
			t.Errorf("Square has mutations %+v", square)
		}

		// A witness that could not be used has its error in place of the
		// numbers, and the name that matched nothing is in the document.
		doc, text = document1("-mutate", "-output", "Total", "-output", "Missing", "-circuit", "Sum", "./bad")
		if !reflect.DeepEqual(doc.Unmoved, []string{"Missing"}) || doc.ExitStatus != exitError {
			t.Errorf("outputs_not_found %q and exit_status %d", doc.Unmoved, doc.ExitStatus)
		}
		if len(doc.Packages[0].Circuits) != 1 || len(doc.Packages[0].Circuits[0].Mutations) != 5 {
			t.Fatalf("the document is not of Sum with its five witnesses:\n%s", text)
		}
		sum := doc.Packages[0].Circuits[0].Mutations
		if sum[0].HintCalls == nil || sum[0].Error != "" || !reflect.DeepEqual(sum[0].Outputs, []string{"Total"}) {
			t.Errorf("the first witness of Sum: %+v", sum[0])
		}
		if sum[2].HintCalls != nil || sum[2].Findings != nil || sum[2].Witness != 3 || sum[2].Error != "the witness is nil" {
			t.Errorf("the third witness of Sum: %+v", sum[2])
		}
		if m := doc.Summary.Mutation; m == nil || m.Circuits != 1 || doc.Summary.Errors != 1 {
			t.Errorf("summary: %+v, mutation %+v", doc.Summary, m)
		}
	})
}

// targetModule makes a module for the command to check: an empty one, named
// example.org/target, that requires what this module requires. It returns
// the directory.
func targetModule(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if !isLibModule(root) {
		t.Fatalf("%s is not the gnarkspect module", root)
	}
	dir := t.TempDir()
	gomod, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(dir, "go.mod"), strings.Replace(string(gomod), "module "+libModule, "module example.org/target", 1))
	gosum, err := os.ReadFile(filepath.Join(root, "go.sum"))
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(dir, "go.sum"), string(gosum))
	return dir
}

// enter makes dir the working directory for the rest of the test.
func enter(t *testing.T, dir string) {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chdir(wd) })
}

type runCase struct {
	name       string
	args       []string
	code       int
	stdout     []string // each has to appear
	once       []string // each has to appear exactly once
	stderr     string   // has to appear, when not empty
	notStdouts []string // none may appear
	notStderrs []string // none may appear
}

// runCasesIn runs the command once for each case, in the working directory,
// on the module in dir as it is when runCasesIn is called. No run may change
// a file of the module.
func runCasesIn(t *testing.T, dir string, cases []runCase) {
	before := snapshot(t, dir)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run(tc.args, &stdout, &stderr)
			// The cases are about the report apart from its lines about
			// the packages the run was not given.
			report := apartFromNotGiven(t, stdout.String())
			stdout.Reset()
			stdout.WriteString(report)
			if code != tc.code {
				t.Errorf("exit status %d, want %d", code, tc.code)
			}
			for _, want := range tc.stdout {
				if !strings.Contains(stdout.String(), want) {
					t.Errorf("stdout lacks %q", want)
				}
			}
			for _, want := range tc.once {
				if n := strings.Count(stdout.String(), want); n != 1 {
					t.Errorf("stdout has %q %d times, want once", want, n)
				}
			}
			for _, unwanted := range tc.notStdouts {
				if strings.Contains(stdout.String(), unwanted) {
					t.Errorf("stdout has %q", unwanted)
				}
			}
			if tc.stderr != "" && !strings.Contains(stderr.String(), tc.stderr) {
				t.Errorf("stderr lacks %q", tc.stderr)
			}
			for _, unwanted := range tc.notStderrs {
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

func write(t *testing.T, name, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// snapshot maps every file under dir to a hash of its content.
func snapshot(t *testing.T, dir string) map[string]string {
	t.Helper()
	files := map[string]string{}
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		files[rel] = fmt.Sprintf("%x", sha256.Sum256(data))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}
