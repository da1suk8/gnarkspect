package main

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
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
	got, listed, err := discover(&listedPackage{Dir: dir, Name: "p", GoFiles: []string{"a.go", "b.go"}})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"Aliased", "ByPointer", "ByValue"}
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
		{
			name:   "in the external test package",
			xtests: map[string]string{"x_test.go": external},
			err:    "example.org/p: GnarkspectCircuits is declared in package p_test; it has to be in package p itself",
		},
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

func TestRenderTest(t *testing.T) {
	data := testData{
		Package: "zk",
		Curve:   "BLS12_381",
		Builder: "scs",
		Circuits: []circuit{
			{Label: "Transfer", Expr: "&Transfer{}"},
			{Label: `New("a")`, Expr: `New("a")`},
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
		ReportFile: `/tmp/a "b"/report.txt`,
		StaleFile:  "/tmp/stale.txt",
		StatusFile: "/tmp/status.txt",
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
		`{"Transfer", "Give -circuit an expression that sizes it.", func() frontend.Circuit { return &Transfer{} }},`,
		`{"New(\"a\")", "Give -circuit an expression that sizes it.", func() frontend.Circuit { return New("a") }},`,
		"allowed := map[string][]gnarkspectAllowed{\n\t\t\"New(\\\"a\\\")\": {\n",
		`{4, gnarkspectLib.Finding{Check: "unconstrained-input", Name: "odd\"name", Output: 0}},`,
		`{7, gnarkspectLib.Finding{Check: "unused-hint-output", Name: "example.org/zk.pair", Output: 2}},`,
		"skipped := map[string]gnarkspectSkipped{\n\t\t\"Transfer\": {9, \"sized \\\"elsewhere\\\"\"},\n",
		`gnarkspectFmt.Fprint(&out, report.String())`,
		`gnarkspectOS.WriteFile("/tmp/a \"b\"/report.txt", `,
		`gnarkspectOS.WriteFile("/tmp/stale.txt", `,
		`gnarkspectOS.WriteFile("/tmp/status.txt", `,
	} {
		if !strings.Contains(string(src), want) {
			t.Errorf("generated test lacks %q", want)
		}
	}

	// The package's own function is called only where there is one: the name
	// would not compile anywhere else.
	for _, unwanted := range []string{"GnarkspectCircuits()", `gnarkspectSort "sort"`} {
		if strings.Contains(string(src), unwanted) {
			t.Errorf("generated test has %q", unwanted)
		}
	}

	data.GnarkHints = true
	if src, err = renderTest(data); err != nil {
		t.Fatal(err)
	}
	if want := `gnarkspectFmt.Fprint(&out, report.Verbose())`; !strings.Contains(string(src), want) {
		t.Errorf("with -gnark-hints the generated test lacks %q", want)
	}

	data.Listed, data.Sizing = true, sizeInFunc
	if src, err = renderTest(data); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`gnarkspectSort "sort"`,
		"return GnarkspectCircuits(), nil\n",
		`{"Transfer", "Declare func GnarkspectCircuits() map[string]frontend.Circuit in a _test.go file of the package, and return the circuit from it with the slice sized.", func() frontend.Circuit { return &Transfer{} }},`,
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
gnarkspect: 4 circuits in 2 packages: 1 with unconstrained inputs, 2 with unused hint outputs, 1 could not be checked, 2 skipped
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
	}
	if len(got) != len(want) {
		t.Fatalf("got %d entries, want %d", len(got), len(want))
	}
	for i := range want {
		if *got[i] != want[i] {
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

	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	defer os.Chdir(wd)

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
	// runCases runs the command once for each case, on the module as it is
	// when runCases is called.
	runCases := func(t *testing.T, cases []runCase) {
		before := snapshot(t, dir)
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var stdout, stderr bytes.Buffer
				code := run(tc.args, &stdout, &stderr)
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
			// A package without circuits is passed over.
			notStdouts: []string{"example.org/target/plain"},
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
			name:   "sparse R1CS",
			args:   []string{"-builder", "scs", "-circuit", "Session", "./zk"},
			code:   exitFindings,
			stdout: []string{"SparseR1CS", `public input "Nonce" (wire 1)`},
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
	// circuits out and accepts the findings of the others.
	t.Run("a report with circuits left out, handed back with -allow", func(t *testing.T) {
		var first, stderr bytes.Buffer
		if code := run([]string{"-allow", skips}, &first, &stderr); code != exitFindings {
			t.Fatalf("exit status %d, want %d\nstdout:\n%s\nstderr:\n%s", code, exitFindings, first.String(), stderr.String())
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
					"# example.org/target/sum\n== Sum\ngnarkspect: gnark v0.9.0, R1CS, 1 constraints, 2 public and 3 secret inputs: 1 unconstrained; no hints\n" +
						`unconstrained-input: public input "Spare" (wire 2) appears in no constraint` + "\n",
					"# example.org/target/testonly\n== Echo\ngnarkspect: gnark v0.9.0, R1CS, ",
					// The circuits of a package come in the order of their
					// names. Session is still found, and Product is not
					// compiled from its zero value: two of its kind are given.
					"# example.org/target/zk\n== Pair\ngnarkspect: gnark v0.9.0, R1CS, ",
					"== Product/1\ngnarkspect: gnark v0.9.0, R1CS, 1 constraints, 1 public and 1 secret inputs: 0 unconstrained; no hints\n" +
						"== Product/3\ngnarkspect: gnark v0.9.0, R1CS, 3 constraints, 1 public and 3 secret inputs: 0 unconstrained; no hints\n" +
						"== Session\ngnarkspect: gnark v0.9.0, R1CS, ",
					`unconstrained-input: public input "Nonce" (wire 2) appears in no constraint`,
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
				code:   exitError,
				stderr: "example.org/target/outside: GnarkspectCircuits is declared in package outside_test; it has to be in package outside itself, in a _test.go file\n",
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
