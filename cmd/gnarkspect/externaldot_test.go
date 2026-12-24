package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

// The files of an external test package may import the package they test
// with a dot, and every exported name of that package's test files is then a
// name of theirs. The generated test of the package is such a file. So the
// two generated tests share no exported name: the test of the external test
// package has a name of its own, and declares nothing else that is exported.
func TestExternalTestSharesNoExportedName(t *testing.T) {
	exported := func(d testData) []string {
		t.Helper()
		src, err := renderTest(d)
		if err != nil {
			t.Fatal(err)
		}
		f, err := parser.ParseFile(token.NewFileSet(), "generated_test.go", src, 0)
		if err != nil {
			t.Fatalf("the generated test does not parse: %v", err)
		}
		var names []string
		add := func(id *ast.Ident) {
			if id.IsExported() {
				names = append(names, id.Name)
			}
		}
		for _, d := range f.Decls {
			switch d := d.(type) {
			case *ast.FuncDecl:
				if d.Recv == nil {
					add(d.Name)
				}
			case *ast.GenDecl:
				for _, s := range d.Specs {
					switch s := s.(type) {
					case *ast.ValueSpec:
						for _, id := range s.Names {
							add(id)
						}
					case *ast.TypeSpec:
						add(s.Name)
					}
				}
			}
		}
		sort.Strings(names)
		return names
	}
	data := testData{Package: "rec", Curve: "BN254", Builder: "r1cs", Listed: true, Mutate: true, Each: true, ResultFile: "result.json"}

	own := data
	own.InTests, own.Export = []string{"helper"}, true
	if got, want := strings.Join(exported(own), " "), exportedInTests+" "+testName; got != want {
		t.Errorf("the generated test of a package declares the exported names %q, want %q", got, want)
	}

	external := data
	external.Package, external.External, external.WitnessesOf, external.Tested = "rec_test", true, "rec", "example.org/zk/rec"
	if got := strings.Join(exported(external), " "); got != externalTestName {
		t.Errorf("the generated test of an external test package declares the exported names %q, want %q alone", got, externalTestName)
	}
	if externalTestName == testName || externalTestName == exportedInTests {
		t.Errorf("the test of an external test package is named %s, a name the generated test of the package it tests exports", externalTestName)
	}
}

// dotBase is a package with a circuit of its own.
const dotBase = `package PKG

import "github.com/consensys/gnark/frontend"

type Base struct {
	A frontend.Variable ` + "`" + `gnark:",public"` + "`" + `
	B frontend.Variable
}

func (c *Base) Define(api frontend.API) error {
	api.AssertIsEqual(c.A, c.B)
	return nil
}
`

// dotFunc is its external test package, which imports it with a dot and
// gives a circuit of its type.
const dotFunc = `package PKG_test

import (
	"github.com/consensys/gnark/frontend"

	. "example.org/target/PKG"
)

func GnarkspectCircuits() map[string]frontend.Circuit {
	return map[string]frontend.Circuit{"sized": &Base{}}
}
`

// dotHelper is a test file of package helped: a circuit type of the tests,
// which the external test package reaches through NewHelper.
const dotHelper = `package helped

import "github.com/consensys/gnark/frontend"

type helper struct {
	X frontend.Variable ` + "`" + `gnark:",public"` + "`" + `
}

func (c *helper) Define(api frontend.API) error {
	api.AssertIsEqual(c.X, 1)
	return nil
}

func NewHelper() frontend.Circuit { return &helper{} }
`

// dotDivision is the external test package of helped. It imports the package
// with a dot, has a circuit that calls a hint, and gives that circuit, one of
// the type of the package's test file and a witness.
const dotDivision = `package helped_test

import (
	"math/big"

	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"

	. "example.org/target/helped"
)

func init() { solver.RegisterHint(divMod) }

func divMod(_ *big.Int, in, out []*big.Int) error {
	out[0].DivMod(in[0], in[1], out[1])
	return nil
}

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

func GnarkspectCircuits() map[string]frontend.Circuit {
	return map[string]frontend.Circuit{"division": &division{}, "helper": NewHelper(), "base": &Base{}}
}

func GnarkspectWitnesses() map[string][]frontend.Circuit {
	return map[string][]frontend.Circuit{"division": {&division{Total: 17, Parts: 5, Quotient: 3}}}
}
`

// An external test package that imports the package it tests with a dot and
// declares GnarkspectCircuits is checked beside that package: the two
// generated tests are compiled into one test binary, and the names the
// generated test of the package exports are names of the external test
// package's files.
func TestRunExternalDotImport(t *testing.T) {
	if v := os.Getenv("GNARKSPECT_WANT_GNARK"); v != "" {
		t.Skipf("scripts/test-gnark-versions.sh runs the command on gnark %s itself", v)
	}
	dir := targetModule(t)
	write(t, filepath.Join(dir, "dotted", "dotted.go"), named(dotBase, "dotted"))
	write(t, filepath.Join(dir, "dotted", "ext_test.go"), named(dotFunc, "dotted"))
	write(t, filepath.Join(dir, "helped", "helped.go"), named(dotBase, "helped"))
	write(t, filepath.Join(dir, "helped", "helper_test.go"), dotHelper)
	write(t, filepath.Join(dir, "helped", "division_test.go"), dotDivision)
	enter(t, dir)
	before := snapshot(t, dir)

	const (
		base     = "gnarkspect: gnark v0.9.0, R1CS, 1 constraints, 1 public and 1 secret inputs: 0 unconstrained; no hints\n"
		helper   = "gnarkspect: gnark v0.9.0, R1CS, 1 constraints, 1 public and 0 secret inputs: 0 unconstrained; no hints\n"
		division = "gnarkspect: gnark v0.9.0, R1CS, 21 constraints, 3 public and 0 secret inputs: 0 unconstrained; 18 hint outputs: 0 unused\n"
	)

	// The module of the report that found this: a circuit of the package,
	// and one that the function of the external test package gives.
	t.Run("a circuit in each", func(t *testing.T) {
		wantRun(t, []string{"./dotted"}, exitClean,
			"# example.org/target/dotted\n== Base\n"+base+
				"# "+extName("dotted")+"\n== sized\n"+base+
				saidNoMutate+saidNotSound+
				"gnarkspect: 2 circuits in 2 packages: 0 with unconstrained inputs, 0 with unused hint outputs, 0 could not be checked\n", "")
	})

	// The generated test of the package also exports the types of its test
	// files, for the function that returns a circuit of one: helper is not
	// named as passed over.
	t.Run("a circuit of a type of the package's test files", func(t *testing.T) {
		wantRun(t, []string{"./helped"}, exitClean,
			"# example.org/target/helped\n== Base\n"+base+
				"# "+extName("helped")+"\n== base\n"+base+"== division\n"+division+"== helper\n"+helper+
				saidNoMutate+saidNotSound+
				"gnarkspect: 4 circuits in 2 packages: 0 with unconstrained inputs, 0 with unused hint outputs, 0 could not be checked\n", "")
	})

	t.Run("-mutate", func(t *testing.T) {
		stdout, stderr, code := runOnce(t, "-mutate", "-output", "Quotient", "./helped")
		if code != exitFindings || stderr != "" {
			t.Fatalf("exit status %d, want %d, and standard error %q\n%s", code, exitFindings, stderr, stdout)
		}
		for _, want := range []string{
			"# example.org/target/helped\n== Base\n" + base + saidNoWitness,
			"# " + extName("helped") + "\n== base\n" + base + saidNoWitness + "== division\n" + division +
				"gnarkspect: witness 1 of 1: 3 hint calls, 2 of gnark's own left as they are, \"Quotient\" named as an output; 71 of 71 mutations tried: 1 accepted\n",
			"free-public-output: public input \"Quotient\" can be 2 in place of 3 for the same secret inputs, with outputs 0, 1 of hint \"example.org/target/helped_test.divMod\" 2, 7 in place of 3, 2",
			"== helper\n" + helper + saidNoWitness,
			"gnarkspect: 4 circuits in 2 packages: ",
		} {
			if !strings.Contains(stdout, want) {
				t.Errorf("the report lacks %q:\n%s", want, stdout)
			}
		}
	})

	// With the flag the package is not in the run, as before.
	t.Run("-external-circuit", func(t *testing.T) {
		wantRun(t, []string{"-external-circuit", "&Base{}", "./dotted"}, exitClean,
			"# "+extName("dotted")+"\n== &Base{}\n"+base+saidNoMutate+saidNotSound, "")
	})

	if after := snapshot(t, dir); !reflect.DeepEqual(after, before) {
		t.Errorf("the run left the module changed: its files are\n%v\nand were\n%v", after, before)
	}
}
