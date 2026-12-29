package main

import (
	"fmt"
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
	external.Package, external.External, external.WitnessesOf, external.Tested = "rec_test", externalTestName, "rec", "example.org/zk/rec"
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

// The name of the test of an external test package is one that no file of
// the run has, so that the go command, asked for it, runs no test of the
// module: the fixed name, or that name with the first number that is free.
// A run whose files have the name of the package's generated test in them is
// given that one name for both, which is what a release before the second
// name did.
func TestExternalTestNameIn(t *testing.T) {
	for _, c := range []struct {
		name  string
		files []string
		want  string
	}{
		{"no file", nil, "TestGnarkspectGeneratedExternal"},
		{"files without the names", []string{"package a\n\nfunc TestOther(t *testing.T) {}\n", "package a_test\n"}, "TestGnarkspectGeneratedExternal"},
		{"a test of the name", []string{"package a\n", "package a\n\nfunc TestGnarkspectGeneratedExternal(t *testing.T) {}\n"}, "TestGnarkspectGeneratedExternal2"},
		{"the name in a comment", []string{"package a\n\n// not TestGnarkspectGeneratedExternal\n"}, "TestGnarkspectGeneratedExternal2"},
		{"the name and the next", []string{"package a\n\nvar TestGnarkspectGeneratedExternal2 = 1\n", "package a_test\n\nfunc TestGnarkspectGeneratedExternal(t *testing.T) {}\n"}, "TestGnarkspectGeneratedExternal3"},
		{"the next alone, which has the name in it", []string{"package a\n\nconst TestGnarkspectGeneratedExternal2 = 1\n"}, "TestGnarkspectGeneratedExternal3"},
		{"a longer name", []string{"package a\n\nfunc TestGnarkspectGeneratedExternally(t *testing.T) {}\n"}, "TestGnarkspectGeneratedExternal2"},
		{"the name of the package's test", []string{"package a_test\n\nfunc TestGnarkspectGenerated(t *testing.T) {}\n"}, "TestGnarkspectGenerated"},
		{"the name of the package's test, at the end of a file", []string{"package a_test\n\nvar _ = TestGnarkspectGenerated"}, "TestGnarkspectGenerated"},
		{"a longer name that ends with the name of the package's test", []string{"package a\n\nfunc NotTestGnarkspectGenerated() {}\n"}, "TestGnarkspectGenerated"},
		{"the name of the package's test in a comment, before a full stop", []string{"package a\n\n// Not TestGnarkspectGenerated.\n"}, "TestGnarkspectGenerated"},
		{"the name of the package's test in a string", []string{"package a\n\nconst name = \"TestGnarkspectGenerated\"\n"}, "TestGnarkspectGenerated"},
		{"the name of the package's test before a digit", []string{"package a\n\nfunc TestGnarkspectGenerated2() {}\n"}, "TestGnarkspectGeneratedExternal"},
		{"the name of the package's test before an underscore", []string{"package a\n\nfunc TestGnarkspectGenerated_x() {}\n"}, "TestGnarkspectGeneratedExternal"},
		{"the name of the package's test before a character outside ASCII", []string{"package a\n\n// TestGnarkspectGenerated\u3002\n"}, "TestGnarkspectGeneratedExternal"},
		{"both names", []string{"package a\n\nfunc TestGnarkspectGeneratedExternal(t *testing.T) {}\n", "package a_test\n\nfunc TestGnarkspectGenerated(t *testing.T) {}\n"}, "TestGnarkspectGenerated"},
	} {
		var files [][]byte
		for _, f := range c.files {
			files = append(files, []byte(f))
		}
		if got := externalTestNameIn(files); got != c.want {
			t.Errorf("%s: the test of an external test package is named %s, want %s", c.name, got, c.want)
		}
	}
}

// dotByName is an external test package that imports the package it tests
// by its name and gives a circuit of its type.
const dotByName = `package PKG_test

import (
	"github.com/consensys/gnark/frontend"

	"example.org/target/PKG"
)

func GnarkspectCircuits() map[string]frontend.Circuit {
	return map[string]frontend.Circuit{"sized": &PKG.Base{}}
}
`

// A module can have a test of its own with the name the command gives the
// test of an external test package. The command does not run it: the report
// and the exit status are those of the release that had one name for both
// generated tests, which asked the go command for that one name.
func TestRunExternalOwnTestName(t *testing.T) {
	if v := os.Getenv("GNARKSPECT_WANT_GNARK"); v != "" {
		t.Skipf("scripts/test-gnark-versions.sh runs the command on gnark %s itself", v)
	}
	const (
		base  = "gnarkspect: gnark v0.9.0, R1CS, 1 constraints, 1 public and 1 secret inputs: 0 unconstrained; no hints\n"
		ran   = "the-module's-own-test-ran"
		fails = "\n\nimport (\n\t\"os\"\n\t\"testing\"\n)\n\n" +
			"func NAME(t *testing.T) {\n\tos.WriteFile(\"" + ran + "\", nil, 0o644)\n\tt.Fatal(\"the module's own test ran\")\n}\n"
	)
	// ownTest is a test of the module: it leaves a file in the directory of
	// its package, and fails.
	ownTest := func(pkg, name string) string {
		return "package " + pkg + strings.ReplaceAll(fails, "NAME", name)
	}
	dir := targetModule(t)
	notRun := func(t *testing.T, pkgs ...string) {
		t.Helper()
		for _, pkg := range pkgs {
			if _, err := os.Stat(filepath.Join(dir, pkg, ran)); err == nil {
				t.Errorf("the run ran the test that package %s declares", pkg)
			}
		}
	}
	// taken: a function in the external test package, and a test of the
	// name in the package, which fails when it is run.
	write(t, filepath.Join(dir, "taken", "taken.go"), named(dotBase, "taken"))
	write(t, filepath.Join(dir, "taken", "ext_test.go"), named(dotByName, "taken"))
	write(t, filepath.Join(dir, "taken", "in_test.go"), ownTest("taken", "TestGnarkspectGeneratedExternal"))
	// exits: no external test package, and a test of the name that ends the
	// test binary.
	write(t, filepath.Join(dir, "exits", "exits.go"), named(dotBase, "exits"))
	write(t, filepath.Join(dir, "exits", "a_test.go"), `package exits

import (
	"os"
	"testing"
)

func TestGnarkspectGeneratedExternal(t *testing.T) { os.Exit(3) }
`)
	// clean: a function in the external test package, and the name nowhere.
	write(t, filepath.Join(dir, "clean", "clean.go"), named(dotBase, "clean"))
	write(t, filepath.Join(dir, "clean", "ext_test.go"), named(dotByName, "clean"))
	// outside: the test of the name is in an external test package that is
	// not in the run.
	write(t, filepath.Join(dir, "outside", "outside.go"), named(dotBase, "outside"))
	write(t, filepath.Join(dir, "outside", "own_test.go"), ownTest("outside_test", "TestGnarkspectGeneratedExternal"))
	// dottaken: the external test package imports the package with a dot,
	// and the package's test file has the name, which is then a name of the
	// external test package's files too.
	write(t, filepath.Join(dir, "dottaken", "dottaken.go"), named(dotBase, "dottaken"))
	write(t, filepath.Join(dir, "dottaken", "ext_test.go"), named(dotFunc, "dottaken"))
	write(t, filepath.Join(dir, "dottaken", "in_test.go"), ownTest("dottaken", "TestGnarkspectGeneratedExternal"))
	// third: the external test package imports with a dot another package,
	// which is not in the run and exports the name.
	write(t, filepath.Join(dir, "exporter", "exporter.go"), "package exporter\n\nfunc TestGnarkspectGeneratedExternal() {}\n\nfunc Other() {}\n")
	write(t, filepath.Join(dir, "third", "third.go"), named(dotBase, "third"))
	write(t, filepath.Join(dir, "third", "ext_test.go"), `package third_test

import (
	"github.com/consensys/gnark/frontend"

	. "example.org/target/exporter"
	"example.org/target/third"
)

var _ = Other

func GnarkspectCircuits() map[string]frontend.Circuit {
	return map[string]frontend.Circuit{"sized": &third.Base{}}
}
`)
	// old: the external test package, which is in the run, has a test of
	// the name the package's generated test has.
	write(t, filepath.Join(dir, "old", "old.go"), named(dotBase, "old"))
	write(t, filepath.Join(dir, "old", "ext_test.go"), named(dotByName, "old"))
	write(t, filepath.Join(dir, "old", "own_test.go"), ownTest("old_test", "TestGnarkspectGenerated"))
	// oldout: the same test in an external test package that is not in the
	// run.
	write(t, filepath.Join(dir, "oldout", "oldout.go"), named(dotBase, "oldout"))
	write(t, filepath.Join(dir, "oldout", "own_test.go"), ownTest("oldout_test", "TestGnarkspectGenerated"))
	// twice: both packages declare GnarkspectCircuits, and the external test
	// package imports the package with a dot, which Go refuses.
	write(t, filepath.Join(dir, "twice", "twice.go"), named(dotBase, "twice"))
	write(t, filepath.Join(dir, "twice", "ext_test.go"), named(dotFunc, "twice"))
	write(t, filepath.Join(dir, "twice", "own_test.go"), `package twice

import "github.com/consensys/gnark/frontend"

func GnarkspectCircuits() map[string]frontend.Circuit {
	return map[string]frontend.Circuit{"own": &Base{}}
}
`)
	enter(t, dir)

	both := func(pkg string) string {
		return "# example.org/target/" + pkg + "\n== Base\n" + base + "# " + extName(pkg) + "\n== sized\n" + base
	}
	counted := func(circuits, packages int) string {
		return plainRun + fmt.Sprintf("gnarkspect: %d circuits in %d packages: 0 with unconstrained inputs, 0 with unused hint outputs, 0 could not be checked\n", circuits, packages)
	}

	// The module of the report that found this, with what the release with
	// one name printed for it.
	t.Run("a test of the name in a package with an external test package and in one without", func(t *testing.T) {
		wantRun(t, []string{"./taken", "./exits"}, exitClean,
			both("taken")+"# example.org/target/exits\n== Base\n"+base+counted(3, 3), "")
		notRun(t, "taken")
	})
	t.Run("a test of the name in an external test package that is not in the run", func(t *testing.T) {
		wantRun(t, []string{"./clean", "./outside"}, exitClean,
			both("clean")+"# example.org/target/outside\n== Base\n"+base+counted(3, 3), "")
		notRun(t, "outside")
	})
	t.Run("the name in the package, which the external test package imports with a dot", func(t *testing.T) {
		wantRun(t, []string{"./dottaken"}, exitClean, both("dottaken")+counted(2, 2), "")
		notRun(t, "dottaken")
	})
	t.Run("the name in another package that the external test package imports with a dot", func(t *testing.T) {
		wantRun(t, []string{"./third"}, exitClean, both("third")+counted(2, 2), "")
	})

	// A module with a test of the name of the package's generated test in
	// an external test package that is in the run did not compile with one
	// name for both, and does not now: its test is not run in place of that.
	t.Run("the name of the package's generated test in the external test package", func(t *testing.T) {
		stdout, stderr, code := runOnce(t, "./old")
		wantOut := "# example.org/target/old\nerror: the generated test did not run\n# " + extName("old") + "\nerror: the generated test did not run\n"
		if code != exitError || !strings.HasPrefix(stdout, wantOut) || !strings.Contains(stderr, "TestGnarkspectGenerated redeclared in this block") || strings.Contains(stderr, "the module's own test ran") {
			t.Errorf("exit status %d, want %d; the report is\n%s\nand standard error\n%s", code, exitError, stdout, stderr)
		}
		notRun(t, "old")
	})
	// In an external test package that is not in the run, such a test has
	// always been left to the go command, and the report is the same.
	t.Run("the name of the package's generated test in an external test package that is not in the run", func(t *testing.T) {
		wantRun(t, []string{"./oldout"}, exitClean, "# example.org/target/oldout\n== Base\n"+base+plainRun, "")
	})

	// A module that Go itself refuses: the function in both packages, with a
	// dot import. The run says why under the compiler's error.
	t.Run("the function in both packages, with a dot import", func(t *testing.T) {
		_, stderr, code := runOnce(t, "./twice")
		for _, want := range []string{
			"GnarkspectCircuits already declared through dot-import of package twice",
			"\nA package and its external test package cannot both declare the function when a file of the external test package imports the package with a dot: to Go the two are then one name, declared twice.\n",
		} {
			if !strings.Contains(stderr, want) {
				t.Errorf("standard error lacks %q:\n%s", want, stderr)
			}
		}
		if code != exitError || strings.Contains(stderr, "has to be declared as") {
			t.Errorf("exit status %d, want %d, and standard error\n%s", code, exitError, stderr)
		}
	})
}
