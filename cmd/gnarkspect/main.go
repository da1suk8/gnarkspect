// Command gnarkspect checks the circuits of Go packages and leaves the module
// they are in untouched.
//
// Run it from inside the module that defines the circuits:
//
//	gnarkspect [flags] [packages]
//
// The packages default to ./..., every package below the current directory.
// In each, every type that is not generic and has its Define(frontend.API)
// error method in a non-test file is compiled from its zero value and
// checked; a package without such a type is passed over, and the other types
// with such a method are named at the end of the report (passed.go).
// -circuit names the circuits of one package instead, each by its type
// or by a Go expression. The expression may name other packages the way the
// files of the package do; -import says what a name stands for when they do
// not. See expressionImports.
//
// A circuit whose zero value is not the circuit that is run, because it has to
// be sized or set up first, is given by the package itself. It declares, in a
// _test.go file,
//
//	func GnarkspectCircuits() map[string]frontend.Circuit
//
// and the circuits that returns are checked under the names it gives them,
// together with the types that are found. A type is no longer compiled from
// its zero value once the function returns a circuit of that type, or uses its
// name.
//
// The circuits have to be compiled by the module's own gnark, so this command
// cannot do the work itself: it is built against a gnark of its own, or none.
// It writes the test file docs/test-file.md describes, and runs it with
// `go test`.
// Two flags of the go command keep the module as it was:
//
//   - -modfile points the go command at a copy of go.mod, kept in a temporary
//     directory, to which gnarkspect has been added. The module's go.mod and
//     go.sum are read and never written.
//   - -overlay makes the go command see the generated test file inside each
//     package directory without the file existing there.
//
// The unused outputs of gnark's own hints are counted and not listed, unless
// -gnark-hints is given. -allow names a file of findings that are accepted as
// they are, of circuits to leave out and of types that are passed over on
// purpose; see allow.go.
//
// Those checks read a compiled system. -mutate runs one as well: for each
// circuit the package gives a witness for, the system is solved with it, and
// then solved again with what one hint call returned replaced, once for each
// replacement the library has. A replacement that every constraint accepts is
// a finding. The witnesses come from the package the way the circuits do. It
// declares, in a _test.go file,
//
//	func GnarkspectWitnesses() map[string][]frontend.Circuit
//
// where a key is the name a circuit is reported under and the values are that
// circuit with its inputs set, as gnark's own tests give an assignment. A
// hint the module hands to the prover with solver.WithHints has to be
// registered for the test, with solver.RegisterHint in an init function of a
// _test.go file. -output names a public input that is a result of the
// circuit, to be moved together with what the hints return; it goes for every
// circuit that has a public input of that name. See docs/hint-mutation.md.
//
// A report in which a circuit has a summary line says, after its packages,
// what no circuit of the run was checked for, and that a circuit without a
// finding is not shown to be sound. A circuit says under its own lines what
// it alone was not checked for. See checks.go. A report of more than one
// circuit then ends with a line that counts them. The line of an
// unconstrained input starts with the file and the line the input is
// declared at, where that could be found. Under the first line of a
// circuit that is about a hint comes a line that starts with "note: " and
// lists where the source calls the hint. See position.go. Findings that
// belong together share a line: the inputs whose names differ only in an
// index, and the calls of a hint that leave the same outputs unused. -each
// prints every finding on a line of its own. The report of a sparse system
// with an unconstrained public input has one line more, which starts with
// "note: " and says what that finding means under PLONK. -json prints one
// JSON document in place of the report; see result.go. A run on a part of
// the module names, in the report and in the document, the types with a
// Define method that are in the packages the run was not given; see
// outside.go.
//
// When the go command cannot load some of the packages, the run checks the
// others and names each that did not load in the report, as a package with an
// error; see listPackages.
//
// The exit status is 0 when no input is unconstrained, 1 when one is, and 2
// when a circuit could not be checked, a package did not load or the allow
// file has an entry that matches nothing. With -mutate it is 1 as well when a public input named
// with -output took another value, and 2 when a witness does not solve its
// circuit or an -output names nothing. A value of a hint that is free on its
// own is reported and does not change the status, like an output that nothing
// reads.
//
// gnarkspect -compare old.json new.json checks nothing. It reads two
// documents that earlier runs printed with -json and says what changed from
// the first to the second, and whether each change is worse, better or
// neither; -json prints that as a JSON document. Its exit status is 0 when
// nothing is worse, 1 when something is, and 2 when the documents, or a part
// of them, could not be compared. See compare.go.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"text/template"
)

const (
	libModule   = "github.com/da1suk8/gnarkspect"
	gnarkModule = "github.com/consensys/gnark"

	// A directory replacement needs a require line to hang on; this is the
	// version the go command itself writes for one.
	placeholderVersion = "v0.0.0-00010101000000-000000000000"

	exitClean    = 0
	exitFindings = 1
	exitError    = 2

	// minGnark is the gnark that gnarkspect's own go.mod asks for. A module on
	// an older one would be moved to it by adding gnarkspect, and the report
	// would be about a circuit compiled by a gnark the module does not use.
	minGnark   = "v0.9.0"
	movesGnark = "this module uses gnark %s, and adding gnarkspect would move it to %s; gnarkspect supports gnark " + minGnark + " and later"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

type options struct {
	circuits []string
	// externals are the circuits named with -external-circuit, which are
	// compiled in the external test package of the one package of the run.
	externals []string
	imports   []importFlag // what a name stands for in the -circuit expressions
	builder   string
	curve     string
	lib       string
	verbose   bool
	patterns  []string

	allow      string // file of accepted findings
	gnarkHints bool   // list the unused outputs of gnark's own hints, and mutate those hints
	each       bool   // print every finding on a line of its own
	json       bool   // print one JSON document, not the report

	mutate     bool     // solve the circuits that have a witness, with what their hints return replaced
	outputs    []string // public inputs to move with what the hints return
	mutateRuns int      // how many replacements to try with one witness; 0 is the library's number

	// compare says that the two arguments are documents of -json, the old
	// one first, to say what changed between; see compare.go.
	compare bool
}

func parseFlags(args []string, stderr io.Writer) (*options, error) {
	o := &options{}
	fs := flag.NewFlagSet("gnarkspect", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprint(stderr, "usage: gnarkspect [flags] [packages]\n"+
			"       gnarkspect -compare [-json] old.json new.json\n\n"+
			"Checks the circuits of the packages named; by default ./..., every package\n"+
			"below the current directory. The module they are in is not modified.\n\n"+
			"A circuit is a type with a Define(frontend.API) error method, compiled from\n"+
			"its zero value. One that has to be sized or set up first is taken from the\n"+
			"package itself, which declares in a _test.go file\n\n"+
			"\t"+circuitsDecl+"\n\n"+
			"The keys are the names the circuits are reported under.\n\n")
		fs.PrintDefaults()
	}
	fs.Func("circuit", "circuit to check: a type name (`Transfer`) or a Go expression giving a\n"+
		"circuit, written as it would be inside the package (\"NewTransfer(8)\"). It may\n"+
		"give a pointer to the circuit or the circuit itself, alone or with an error.\n"+
		"It may name another package by the name a file of the package imports it\n"+
		"under (\"NewTransfer(config.Default())\").\n"+
		"May be repeated. Needs exactly one package, whose "+circuitsFunc+" is\n"+
		"then not called.\n"+
		"Default: every type that is not generic and has its Define(frontend.API)\n"+
		"error method in a non-test file, and what "+circuitsFunc+" returns: the\n"+
		"one of the package, and the one of its external test package, whose\n"+
		"circuits are reported apart.",
		func(s string) error {
			o.circuits = append(o.circuits, s)
			return nil
		})
	fs.Func("external-circuit", "circuit of the external test package to check, the files of the package's\n"+
		"directory that say \"package name_test\": a type name (`wrapper`) or a Go\n"+
		"expression giving a circuit, written as it would be in one of those files\n"+
		"(\"newWrapper(8)\", \"&name.Transfer{}\"). The rest is as for -circuit, which it\n"+
		"does not go with: the two are compiled in two packages, so they are two\n"+
		"runs. May be repeated. Needs exactly one package, whose external test\n"+
		"package's "+circuitsFunc+" is then not called.",
		func(s string) error {
			o.externals = append(o.externals, s)
			return nil
		})
	var imports []string
	fs.Func("import", "package a -circuit or -external-circuit expression names, as `[name=]path`:\n"+
		"the name stands for the package at that import path, and is the package's\n"+
		"own when none is given. For a name that no file of the package imports a\n"+
		"package under, or that its files import more than one under. The package\n"+
		"has to be one the module can import as it is. May be repeated.",
		func(s string) error {
			imports = append(imports, s)
			return nil
		})
	fs.StringVar(&o.builder, "builder", "r1cs", "constraint system to compile to: r1cs (Groth16) or scs (PLONK)")
	fs.StringVar(&o.curve, "curve", "bn254", "curve whose scalar field the circuit is compiled over, as gnark-crypto\nnames it: bn254, bls12-381, bw6-761, ...")
	fs.StringVar(&o.allow, "allow", "", "`file` of findings to accept as they are, written in the lines of a report:\n"+
		"\"# package\", \"== circuit\", then the finding lines, copied from the output.\n"+
		"They are counted and no longer listed, and do not change the exit status.\n"+
		"A \"*\" in the name of an input stands for any index, as in the line of a\n"+
		"report that is about several inputs.\n"+
		"A line \""+skipWord+": reason\" under a circuit leaves that circuit out.\n"+
		"A line \""+passedWord+": Type\" under a package says that a type the run\n"+
		"passed over is not there to be checked, and the run no longer names it.\n"+
		"An entry that matches nothing is an error.")
	fs.BoolVar(&o.gnarkHints, "gnark-hints", false, "list the unused outputs of gnark's own hints as well. By default they are\n"+
		"only counted: nothing in the circuit can be changed about them.\n"+
		"With -mutate, what gnark's own hints return is replaced as well. By default\n"+
		"it is left as it is.")
	fs.BoolVar(&o.mutate, "mutate", false, "solve each circuit that has a witness, then solve it again with what one\n"+
		"hint call returned replaced by other values, and report the replacements\n"+
		"that every constraint accepts. The witnesses are taken from the package,\n"+
		"which declares in a _test.go file\n\n"+
		"\t"+witnessesDecl+"\n\n"+
		"A key is the name a circuit is reported under, and the values are that\n"+
		"circuit with its inputs set. A circuit without a witness is checked as it\n"+
		"is without -mutate.")
	fs.Func("output", "public input that is a result of the circuit, by the `name` a report has\n"+
		"for it. With -mutate, it is moved together with what the hints return, in\n"+
		"every circuit that has a public input of that name, and reported if it\n"+
		"takes another value. An input that takes one makes the exit status 1.\n"+
		"May be repeated. A name no circuit with a witness has is an error.",
		func(s string) error {
			if s == "" {
				return errors.New("want the name of a public input")
			}
			for _, name := range o.outputs {
				if name == s {
					return nil
				}
			}
			o.outputs = append(o.outputs, s)
			return nil
		})
	fs.IntVar(&o.mutateRuns, "mutate-runs", 0, "how many replacements -mutate tries with one witness, each a solve of the\n"+
		"whole system: this many of the ones it has for every hint call, and this\n"+
		"many of the ones it makes from the constraints. With -gnark-hints, this\n"+
		"many more of the ones it has for every call of gnark's own hints. The\n"+
		"report says how many there were to try. Default: the library's, 1000.")
	fs.BoolVar(&o.each, "each", false, "print every finding on a line of its own. By default the inputs whose names\n"+
		"differ only in an index share a line, and so do the calls of a hint that\n"+
		"leave the same outputs unused.")
	fs.BoolVar(&o.json, "json", false, "print one JSON document in place of the report: every package and circuit,\n"+
		"with the numbers of its summary line, its findings and the exit status.")
	fs.BoolVar(&o.compare, "compare", false, "check nothing, and compare two documents that earlier runs printed with\n"+
		"-json, given as the two arguments, the old one first: say what is worse in\n"+
		"the new one, what is better, and what could not be compared. With -json,\n"+
		"print that as a JSON document. The exit status is 0 when nothing is worse,\n"+
		"1 when something is, and 2 when the documents, or a part of them, could\n"+
		"not be compared.")
	fs.StringVar(&o.lib, "lib", "", "gnarkspect to check with: a directory or a version.\nDefault: the one this command was built from.")
	fs.BoolVar(&o.verbose, "x", false, "print the go commands as they are run")
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	if o.compare {
		// Nothing is checked, so no flag of a check goes with it.
		var other string
		fs.Visit(func(f *flag.Flag) {
			if other == "" && f.Name != "compare" && f.Name != "json" {
				other = f.Name
			}
		})
		if other != "" {
			return nil, fmt.Errorf("-compare reads two documents and checks nothing, so -%s does not go with it", other)
		}
		if fs.NArg() != 2 {
			return nil, fmt.Errorf("-compare takes two files, the document of the old run and that of the new one, and was given %d", fs.NArg())
		}
		o.patterns = fs.Args()
		return o, nil
	}
	o.patterns = fs.Args()
	if len(o.patterns) == 0 {
		o.patterns = []string{"./..."}
	}
	if o.builder != "r1cs" && o.builder != "scs" {
		return nil, fmt.Errorf("-builder must be r1cs or scs, not %q", o.builder)
	}
	for _, s := range imports {
		f, err := newImportFlag(s)
		if err != nil {
			return nil, err
		}
		o.imports = append(o.imports, f)
	}
	if len(o.circuits) > 0 && len(o.externals) > 0 {
		return nil, errors.New("-circuit names circuits of a package and -external-circuit circuits of its external test package, which are compiled apart: give them in two runs")
	}
	if len(o.imports) > 0 && len(o.circuits) == 0 && len(o.externals) == 0 {
		return nil, fmt.Errorf("-import %s says what a name stands for in a -circuit expression, and there is no -circuit", o.imports[0].arg)
	}
	switch {
	case o.mutateRuns < 0:
		return nil, fmt.Errorf("-mutate-runs %d: want how many replacements to try", o.mutateRuns)
	case len(o.outputs) > 0 && !o.mutate:
		return nil, fmt.Errorf("-output %s names a public input for -mutate to move, and there is no -mutate", o.outputs[0])
	case o.mutateRuns > 0 && !o.mutate:
		return nil, errors.New("-mutate-runs says how many replacements -mutate tries, and there is no -mutate")
	}
	return o, nil
}

func run(args []string, stdout, stderr io.Writer) int {
	o, err := parseFlags(args, stderr)
	if err != nil {
		if !errors.Is(err, flag.ErrHelp) {
			fmt.Fprintf(stderr, "gnarkspect: %v\n", err)
		}
		return exitError
	}
	if o.compare {
		code, err := compareFiles(o.patterns[0], o.patterns[1], o.json, stdout)
		if err != nil {
			fmt.Fprintf(stderr, "gnarkspect: %v\n", err)
			return exitError
		}
		return code
	}
	code, err := check(o, stdout, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "gnarkspect: %v\n", err)
		return exitError
	}
	return code
}

// target is one package with circuits to check.
type target struct {
	pkg      *listedPackage
	circuits []circuit

	// listed says that the circuits the package's GnarkspectCircuits returns
	// are checked as well. Their names are not known before the test runs.
	listed bool

	// witnessed says that the package declares GnarkspectWitnesses, which a
	// run with -mutate calls.
	witnessed bool

	// imports holds the packages the -circuit expressions name, for the
	// generated test to import under the names the expressions use.
	imports []importSpec

	// allowed holds the findings the allow file accepts in this package, by
	// the name of the circuit they are about.
	allowed map[string]*allowedCircuit

	// skipped holds the circuits the allow file leaves out of this package,
	// by name.
	skipped map[string]skippedCircuit

	testFile   string // the generated test, in the temporary directory
	shownAs    string // the name the go command sees it under, in the package
	resultFile string // what the test writes for the command to print
}

// flag is the flag that names circuits of the target's package.
func (t *target) flag() string {
	if t.pkg.tests != nil {
		return "-external-circuit"
	}
	return "-circuit"
}

// tally counts the circuits of a run, for the line that ends a report of more
// than one. A circuit that could not be checked is one the report has an
// "error: " line for, and so is a circuit a package's GnarkspectCircuits
// failed to give.
type tally struct {
	packages int
	circuits int // named in the report, the skipped ones included
	checked  int // with a summary line: compiled, and read by the checks
	inputs   int // with an unconstrained input
	hints    int // with an unused output of a hint that is not gnark's own
	errors   int // could not be checked
	skipped  int

	// What a run with -mutate counts as well, and whether it is one.
	mutate     bool
	mutated    int // solved with a witness, and with replacements
	freeHints  int // with a free output of a hint that is not gnark's own
	freePublic int // with a public input named as an output that took another value
}

// add counts the circuits of one more package.
func (n *tally) add(pkg tally) {
	n.circuits += pkg.circuits
	n.checked += pkg.checked
	n.inputs += pkg.inputs
	n.hints += pkg.hints
	n.errors += pkg.errors
	n.skipped += pkg.skipped
	n.mutated += pkg.mutated
	n.freeHints += pkg.freeHints
	n.freePublic += pkg.freePublic
}

func (n tally) String() string {
	packages := "packages"
	if n.packages == 1 {
		packages = "package"
	}
	s := fmt.Sprintf("gnarkspect: %d circuits in %d %s: %d with unconstrained inputs, %d with unused hint outputs, %d could not be checked",
		n.circuits, n.packages, packages, n.inputs, n.hints, n.errors)
	if n.skipped > 0 {
		s += fmt.Sprintf(", %d skipped", n.skipped)
	}
	if n.mutate {
		s += fmt.Sprintf("; %d mutated: %d with free hint outputs, %d with free public outputs", n.mutated, n.freeHints, n.freePublic)
	}
	return s
}

// The names of the generated tests: that of a package, and that of its
// external test package, which is shown in the same directory.
const (
	generatedName         = "gnarkspect_generated_test.go"
	generatedExternalName = "gnarkspect_generated_external_test.go"
)

// check does the work of one invocation. An error means the run did not get
// as far as a report for every package; otherwise the returned exit status
// says what the reports contain.
func check(o *options, stdout, stderr io.Writer) (code int, err error) {
	curve, err := curveID(o.curve)
	if err != nil {
		return 0, err
	}
	g := &goTool{stderr: stderr, verbose: o.verbose}

	var allowed []*allowEntry
	if o.allow != "" {
		data, err := os.ReadFile(o.allow)
		if err != nil {
			return 0, fmt.Errorf("-allow: %v", err)
		}
		if allowed, err = parseAllow(o.allow, data); err != nil {
			return 0, err
		}
	}

	listed, err := g.listPackages(o.patterns)
	if err != nil {
		return 0, err
	}
	// The packages the go command loaded, which are the ones the run is of
	// from here on. What it knows of the others is that they are there: it
	// names each in the report, and it does not judge what it would need
	// them for, an entry of the allow file about one of them among that.
	var pkgs []*listedPackage
	// The packages whose GnarkspectCircuits did not say what it accounts
	// for: one that did not load may have one, and more are found below.
	unknown := map[string]bool{}
	for _, p := range listed {
		if p.notLoaded == "" {
			pkgs = append(pkgs, p)
		} else {
			unknown[p.ImportPath] = true
		}
	}
	if said := notLoadedLine(listed, strings.Join(o.patterns, " ")); said != "" {
		// The last line of standard error, however the run ends and in one
		// form, and the exit status that goes with it.
		defer func() {
			if err != nil {
				err = fmt.Errorf("%w\ngnarkspect: %s", err, said)
				return
			}
			fmt.Fprintf(stderr, "gnarkspect: %s\n", said)
			code = exitError
		}()
	}
	// named says the run is of the circuits it names, with -circuit or with
	// -external-circuit, and of nothing else of the package.
	named := len(o.circuits) > 0 || len(o.externals) > 0
	// The types that have a Define method and that this run does not make a
	// circuit of. A run of the circuits it names misses none.
	var passed []passedType
	if !named {
		for _, p := range pkgs {
			passed = append(passed, passedOver(p)...)
		}
	}
	// The ones a generated test can tell from a type of the same name that
	// a function declares: those of the package's own test files, and for
	// the test of an external test package the types of that package, under
	// the name that one has in the run.
	inTests := map[string][]string{}
	for _, t := range passed {
		switch {
		case t.Reason == passedTestFile:
			inTests[t.Package] = append(inTests[t.Package], t.Name)
		case t.Reason == passedExternalTest && !t.generic:
			inTests[t.declaredIn()] = append(inTests[t.declaredIn()], t.Name)
		}
	}
	targets, err := chooseTargets(pkgs, len(listed)-len(pkgs), o)
	if err != nil {
		// A module whose circuits are all in test files, or all generic, has
		// nothing to check as it is. The types that are there are named under
		// the error, which says what to do about one.
		// No function was called, so every one of them is still to be said,
		// but for those the allow file accepts. For the same reason the run
		// knows which entries of the file stand for nothing: one about a
		// type that is not among them, unless a file that did not parse may
		// have it, and every one about a circuit of a package of the run,
		// which has none. It says so here, having no report to say it after.
		if errors.Is(err, errNoCircuits) && !named {
			assignAllowed(allowed, pkgs, nil, o.mutate)
			left := notGiven(passed, newAccounted(), unknown)
			allowPassed(allowed, pkgs, passed, left, newAccounted())
			lines := passedLines(notAllowed(left), newSources(pkgs).shown)
			for _, e := range allowed {
				if e.stale != "" {
					lines = append(lines, fmt.Sprintf("%s:%d: %s; delete the line%s", o.allow, e.line, e.stale, e.advice))
				}
			}
			if len(lines) > 0 {
				return 0, fmt.Errorf("%w\n%s", err, strings.Join(lines, "\n"))
			}
		}
		return 0, err
	}
	if named {
		// The circuits are those of one package, as chooseTargets has seen to.
		if targets[0].imports, err = expressionImports(g, targets[0], o.imports); err != nil {
			return 0, err
		}
	}
	sections := allowSections(pkgs, targets, len(o.externals) > 0)
	assignAllowed(allowed, sections, targets, o.mutate)
	if o.mutate {
		witnessed := false
		for _, t := range targets {
			witnessed = witnessed || t.witnessed
		}
		if !witnessed && len(o.externals) > 0 {
			return 0, fmt.Errorf("-mutate needs a witness to solve a circuit with, and package %s gives none. Declare %s in a _test.go file of that package, the external test package: a key is the name a circuit is reported under, and the values are that circuit with its inputs set", targets[0].pkg.Name, witnessesDecl)
		}
		if !witnessed {
			return 0, fmt.Errorf("-mutate needs a witness to solve a circuit with, and no package gives one. Declare %s in a _test.go file of the package: a key is the name a circuit is reported under, and the values are that circuit with its inputs set", witnessesDecl)
		}
	}

	tmp, err := os.MkdirTemp("", "gnarkspect-")
	if err != nil {
		return 0, err
	}
	defer os.RemoveAll(tmp)

	gnarkBefore, err := gnarkVersion(g, "")
	if err != nil {
		return 0, fmt.Errorf("this module does not use gnark\n%v", err)
	}
	// Said here, before the go command is asked to load the packages with
	// gnarkspect added: a module on an older gnark may import a package that
	// minGnark no longer has, and the go command would stop at that.
	if olderGnark(gnarkBefore) {
		return 0, fmt.Errorf(movesGnark, gnarkBefore, minGnark)
	}
	modfile, err := prepareModfile(g, tmp, targets[0].pkg.Module.GoMod, o.lib)
	if err != nil {
		return 0, err
	}

	// One generated test for each package, each shown to the go command inside
	// its package. The name is long and specific so that it is not one a
	// package already has.
	replace := map[string]string{}
	var importPaths []string
	tested := map[string]bool{}
	// beside has, for a package, its external test package when that one
	// gives circuits in this run. exports are the packages among them that
	// have types with a Define in a test file: the function of the external
	// test package can return a circuit of one, and its test is told which
	// types they are by the package itself; see testData.Export.
	beside := map[*listedPackage]*listedPackage{}
	exports := map[*listedPackage]bool{}
	// written are the packages that have a generated test.
	written := map[*listedPackage]bool{}
	// externalName is the name of the test of an external test package, in
	// a run that has one.
	externalName := ""
	for _, t := range targets {
		if t.pkg.tests != nil {
			externalName = g.externalTestNameFor(pkgs, targets)
			break
		}
	}
	for _, t := range targets {
		if p := t.pkg.tests; p != nil && t.listed {
			beside[p] = t.pkg
			exports[p] = len(inTests[p.ImportPath]) > 0
		}
	}
	for i, t := range targets {
		dir := filepath.Join(tmp, fmt.Sprintf("pkg%d", i))
		if err := os.Mkdir(dir, 0o755); err != nil {
			return 0, err
		}
		t.testFile = filepath.Join(dir, generatedName)
		t.resultFile = filepath.Join(dir, "result.json")
		t.shownAs = filepath.Join(t.pkg.Dir, generatedName)
		// The test of an external test package is one more file of the same
		// directory, and is run by the go test of the package it tests.
		run := t.pkg.ImportPath
		if t.pkg.tests != nil {
			t.shownAs = filepath.Join(t.pkg.Dir, generatedExternalName)
			run = t.pkg.tests.ImportPath
		}
		if _, err := os.Stat(t.shownAs); err == nil {
			return 0, fmt.Errorf("%s exists; gnarkspect needs that name for the test it generates", t.shownAs)
		}
		sizing := sizeInFunc
		switch {
		case len(o.circuits) > 0:
			sizing = sizeInFlag
		case len(o.externals) > 0:
			sizing = sizeInExternalFlag
		case !t.listed && beside[t.pkg] != nil:
			sizing = fmt.Sprintf(sizeBesideExternal, t.pkg.Name, t.pkg.Name, beside[t.pkg].ImportPath)
		}
		data := testData{
			Package:    t.pkg.Name,
			Curve:      curve,
			Builder:    o.builder,
			Circuits:   t.circuits,
			Imports:    t.imports,
			Sizing:     sizing,
			Listed:     t.listed,
			InTests:    inTests[t.pkg.ImportPath],
			Export:     exports[t.pkg],
			Allowed:    t.sortedAllowed(),
			Skipped:    t.sortedSkipped(),
			GnarkHints: o.gnarkHints,
			Each:       o.each,
			Mutate:     o.mutate && t.witnessed,
			Partial:    named,
			Outputs:    o.outputs,
			MaxRuns:    o.mutateRuns,
			ResultFile: t.resultFile,
		}
		if p := t.pkg.tests; p != nil {
			data.External = externalName
			data.WitnessesOf = p.Name
			if exports[p] {
				data.Tested = p.ImportPath
			}
		}
		src, err := renderTest(data)
		if err != nil {
			return 0, err
		}
		if err := os.WriteFile(t.testFile, src, 0o644); err != nil {
			return 0, err
		}
		replace[t.shownAs] = t.testFile
		if !tested[run] {
			tested[run] = true
			importPaths = append(importPaths, run)
		}
		written[t.pkg] = true
	}
	// A package that has no circuits of its own to check has no generated
	// test to say which of its types have their Define in a test file, and
	// gets a file that says that and nothing else.
	for i, t := range targets {
		p := t.pkg.tests
		if p == nil || !exports[p] || written[p] {
			continue
		}
		shownAs := filepath.Join(p.Dir, generatedName)
		if _, err := os.Stat(shownAs); err == nil {
			return 0, fmt.Errorf("%s exists; gnarkspect needs that name for the test it generates", shownAs)
		}
		src, err := renderExport(testData{Package: p.Name, InTests: inTests[p.ImportPath]})
		if err != nil {
			return 0, err
		}
		file := filepath.Join(tmp, fmt.Sprintf("pkg%d", i), "export_"+generatedName)
		if err := os.WriteFile(file, src, 0o644); err != nil {
			return 0, err
		}
		replace[shownAs] = file
	}
	overlay, err := json.Marshal(map[string]map[string]string{"Replace": replace})
	if err != nil {
		return 0, err
	}
	overlayFile := filepath.Join(tmp, "overlay.json")
	if err := os.WriteFile(overlayFile, overlay, 0o644); err != nil {
		return 0, err
	}
	goFlags := []string{"-modfile=" + modfile, "-mod=mod", "-overlay=" + overlayFile}

	// gnarkspect asks for gnark v0.9.0, so a module on an older gnark would be
	// moved to it, and the report would be about a circuit compiled by a gnark
	// the module does not use. Refuse instead.
	//
	// The versions are settled when the go command loads the packages, not
	// when the requirement is added to go.mod: asked for one module's version
	// before that, it answers from the go.mod line. So the packages are
	// loaded first, test files included.
	if out, err := g.run(nil, concat([]string{"list"}, goFlags, []string{"-test", "-deps"}, importPaths)...); err != nil {
		return 0, fmt.Errorf("go list: %v\n%s", err, out.all())
	}
	gnarkAfter, err := gnarkVersion(g, modfile)
	if err != nil {
		return 0, err
	}
	if gnarkAfter != gnarkBefore {
		return 0, fmt.Errorf(movesGnark, gnarkBefore, gnarkAfter)
	}

	// One go test for all the packages: it builds them together and runs them
	// side by side. vet is off because it would report on the module's own
	// code, which is not what was asked.
	// The test of an external test package has a name of its own, and is
	// asked for only in a run that has one.
	tests := testName
	if externalName != "" && externalName != testName {
		tests = "(" + testName + "|" + externalName + ")"
	}
	out, testErr := g.run(nil, concat([]string{"test"}, goFlags,
		[]string{"-vet=off", "-count=1", "-timeout=0", "-run=^" + tests + "$"}, importPaths)...)

	src := newSources(pkgs)
	// The packages of the report, in the order the go command listed them
	// in: those with circuits, and among them those that did not load.
	// The target of an external test package comes after that of the package
	// it tests, as chooseTargets has them.
	var reported []*target
	notLoaded := 0
	for _, p := range listed {
		if p.notLoaded != "" {
			reported, notLoaded = append(reported, &target{pkg: p}), notLoaded+1
			continue
		}
		for len(reported)-notLoaded < len(targets) {
			t := targets[len(reported)-notLoaded]
			if t.pkg != p && t.pkg.tests != p {
				break
			}
			reported = append(reported, t)
		}
	}
	code = exitClean
	total := tally{packages: len(reported), mutate: o.mutate}
	doc := &jsonReport{Packages: []jsonPackage{}}
	var notRun []string
	// The names given with -output that some circuit with a witness has.
	moved := map[string]bool{}
	// What each package's GnarkspectCircuits accounts for. A package whose
	// function did not say is one more of unknown: it failed, or the
	// generated test that calls it did not run.
	given := newAccounted()
	for _, t := range reported {
		res, err := readResult(t.resultFile)
		switch {
		case t.pkg.notLoaded != "":
			// No test was made for it. Its line is an error of the package.
			res = &packageResult{Errors: []string{t.pkg.notLoaded}}
		case errors.Is(err, os.ErrNotExist):
			// The test never got to its last line: it did not build, or it died.
			res = &packageResult{Errors: []string{"the generated test did not run"}}
			notRun = append(notRun, t.pkg.ImportPath)
		case err != nil:
			return 0, fmt.Errorf("the generated test of %s left a result that cannot be read: %v", t.pkg.ImportPath, err)
		}
		if t.listed && !res.Asked {
			unknown[t.pkg.ImportPath] = true
		}
		res.locate(src.in(t.pkg))
		res.mutate, res.outputs = o.mutate, len(o.outputs)
		if o.json {
			doc.Packages = append(doc.Packages, res.json(t.pkg.ImportPath))
		} else {
			fmt.Fprintf(stdout, "# %s\n", t.pkg.ImportPath)
			res.writeText(stdout)
		}
		for _, s := range res.Stale {
			if s.ID < 0 || s.ID >= len(allowed) || (s.Lacks != "finding" && s.Lacks != "circuit") {
				return 0, fmt.Errorf("the generated test of %s named allow entry %+v", t.pkg.ImportPath, s)
			}
			e := allowed[s.ID]
			switch {
			case s.Lacks == "finding":
				e.stale = fmt.Sprintf("%s in %s has no finding %s", e.circuit, e.pkg, e.finding())
			case !named:
				// A run of the circuits it names is of a part of the package,
				// and the circuits it does not name are not missed.
				e.stale = fmt.Sprintf("%s has no circuit %s", e.pkg, e.circuit)
			}
		}
		for _, name := range res.Outputs {
			moved[name] = true
		}
		given.add(t.pkg.ImportPath, res)
		if p := t.pkg.tests; p != nil {
			given.addTested(p.ImportPath, res)
		}
		n := res.tally()
		total.add(n)
		switch {
		case n.errors > 0:
			code = exitError
		case (n.inputs > 0 || n.freePublic > 0) && code == exitClean:
			code = exitFindings
		}
	}
	// The types that were passed over come after the packages and before the
	// line that counts the circuits, which is the last one. They are not
	// findings and not errors: the exit status is what it is without them.
	// One that the allow file accepts has no line, and is in the document
	// with that said. A run with -circuit or -external-circuit has found
	// none, and does not look at the entries about them.
	found := passed
	passed = notGiven(found, given, unknown)
	if !named {
		allowPassed(allowed, sections, found, passed, given)
	}
	if len(passed) > 0 {
		if o.json {
			doc.PassedOver = passedJSON(passed, src.shown)
		} else {
			for _, line := range passedLines(notAllowed(passed), src.shown) {
				fmt.Fprintln(stdout, line)
			}
		}
	}
	// After them, the run names the types of the packages of the module that
	// it was not given; see outside.go. The document has them in a list,
	// which is there when the run looked, with nothing in it when there is
	// no such type. The report has lines that count them and name the first
	// few, and no line when there is none. A generic type that a function of
	// the run returned a circuit of is accounted for, as one of a package of
	// the run is, and is not among them. A run of the circuits it names is
	// of those alone and does not look, and a run that the go command did
	// not list every package for has not seen them all: the document then
	// has no list, and the report one line that says the run did not look.
	switch {
	case named && !o.json:
		fmt.Fprintln(stdout, outsideNamedRun)
	case named:
	default:
		beyond, err := g.outside(listed, targets[0].pkg.Module.GoMod, given)
		switch {
		case err != nil && o.json:
			fmt.Fprintf(stderr, "gnarkspect: the packages of the module that the run was not given could not be listed, so the document has no not_in_run: %s\n", strings.TrimSuffix(err.Error(), "\n"))
		case err != nil:
			fmt.Fprintln(stdout, outsideNotListed)
			fmt.Fprintf(stderr, "gnarkspect: the packages of the module that the run was not given could not be listed, so the report does not name the types in them: %s\n", strings.TrimSuffix(err.Error(), "\n"))
		case o.json:
			list := outsideJSON(beyond, src.shown)
			doc.NotInRun = &list
		default:
			for _, line := range outsideLines(beyond, src.shown) {
				fmt.Fprintln(stdout, line)
			}
		}
	}
	// After them come the checks that ran on no circuit of the run, and what
	// a circuit without a finding has not been shown to be: once in a run
	// that has a circuit with a summary line, also when the run then ends
	// with an error. A run without such a circuit has checked nothing, which
	// its error lines and skipped lines say.
	if total.checked > 0 && !o.json {
		for _, line := range runLines(o.mutate, len(o.outputs)) {
			fmt.Fprintln(stdout, line)
		}
	}
	// finish prints the document of a -json run, which is whole or not there:
	// nothing of it is written before this.
	finish := func(code int) error {
		if !o.json {
			return nil
		}
		doc.ExitStatus, doc.Summary = code, total.json()
		return doc.write(stdout)
	}
	if len(notRun) > 0 {
		// The packages whose test did run are in the document, as they are in
		// the report.
		if err := finish(exitError); err != nil {
			return 0, err
		}
		// The go command names each generated file by where it really is; show
		// the name it stands in for, which says which package it belongs to.
		shown := out.all()
		for _, t := range targets {
			shown = strings.ReplaceAll(shown, t.testFile, t.shownAs)
		}
		fmt.Fprint(stderr, shown)
		// Newer compilers name the package by its alias in the file, older
		// ones by its own name.
		if strings.Contains(shown, "undefined: gnarkspectECC."+curve) || strings.Contains(shown, "undefined: ecc."+curve) {
			return 0, fmt.Errorf("-curve %s: the gnark-crypto this module uses has no ecc.%s", o.curve, curve)
		}
		if testErr == nil {
			testErr = errors.New("the generated test did not run")
		}
		hint := ""
		switch {
		// The function is declared as it should be, in a package and in its
		// external test package, and a dot import makes the two one name.
		case strings.Contains(shown, circuitsFunc+" already declared through dot-import"), strings.Contains(shown, witnessesFunc+" already declared through dot-import"):
			hint = "\nA package and its external test package cannot both declare the function when a file of the external test package imports the package with a dot: to Go the two are then one name, declared twice."
		case strings.Contains(shown, witnessesFunc):
			hint = "\n" + witnessesFunc + " has to be declared as " + witnessesDecl + "."
		case len(o.circuits) > 0:
			hint = "\nA -circuit expression is compiled inside the package and has to give a frontend.Circuit there."
		case len(o.externals) > 0:
			hint = "\nAn -external-circuit expression is compiled inside the external test package and has to give a frontend.Circuit there."
		case strings.Contains(shown, circuitsFunc):
			hint = "\n" + circuitsFunc + " has to be declared as " + circuitsDecl + "."
		}
		return 0, fmt.Errorf("go test: %v, in %s%s", testErr, strings.Join(notRun, ", "), hint)
	}
	// One circuit needs no counting, unless a package did not load: the line
	// then says that not all was checked. The line starts like the summary
	// of a circuit, so a report that is saved as an allow file still reads
	// as one.
	if (total.circuits > 1 || notLoaded > 0) && !o.json {
		fmt.Fprintln(stdout, total)
	}
	// An entry that stands for nothing is an error and not a note: left in
	// the file, it would hide the finding the day it comes back.
	for _, e := range allowed {
		if e.stale != "" {
			message := e.stale + "; delete the line" + e.advice
			fmt.Fprintf(stderr, "%s:%d: %s\n", o.allow, e.line, message)
			doc.Stale = append(doc.Stale, jsonStale{File: o.allow, Line: e.line, Message: message})
			code = exitError
		}
	}
	// A name given with -output that nothing was moved under is an error for
	// the same reason: mistyped, it would have the run look for nothing and
	// say that it found nothing.
	for _, name := range o.outputs {
		if !moved[name] {
			fmt.Fprintf(stderr, "gnarkspect: -output %s: no circuit that has a witness has a public input of that name\n", name)
			doc.Unmoved = append(doc.Unmoved, name)
			code = exitError
		}
	}
	return code, finish(code)
}

// errNoCircuits marks the error of a run that found nothing to check. It has
// no text of its own: the message is the one chooseTargets writes.
var errNoCircuits = noCircuits{}

type noCircuits struct{}

func (noCircuits) Error() string { return "" }

// chooseTargets decides what to check in which package. With -circuit it is
// those circuits, in the one package named. Without, it is every circuit type
// of every package that has one, and the circuits of every package that gives
// its own; the others are passed over, so that ./... can be pointed at a whole
// module. notLoaded is how many packages the run was given besides pkgs,
// which the go command could not load.
//
// The external test package of a package is a package of its own here, with
// a target of its own, which comes right after that of the package it tests;
// see externalTest. It has one when it declares GnarkspectCircuits, or when
// the run names its circuits with -external-circuit. It has no type that is
// compiled from its zero value, all its files being test files, so without
// either it has nothing to check and is not in the run.
func chooseTargets(pkgs []*listedPackage, notLoaded int, o *options) ([]*target, error) {
	if len(o.circuits) > 0 {
		if len(pkgs)+notLoaded != 1 {
			return nil, fmt.Errorf("-circuit names circuits of one package, and %s matches %d", strings.Join(o.patterns, " "), len(pkgs)+notLoaded)
		}
		t := &target{pkg: pkgs[0]}
		if o.mutate {
			var err error
			if t.witnessed, err = witnessed(pkgs[0], false, true); err != nil {
				return nil, err
			}
		}
		for _, s := range o.circuits {
			c, err := circuitOf(s, t.flag())
			if err != nil {
				return nil, err
			}
			t.circuits = append(t.circuits, c)
		}
		return []*target{t}, nil
	}
	if len(o.externals) > 0 {
		if len(pkgs)+notLoaded != 1 {
			return nil, fmt.Errorf("-external-circuit names circuits of the external test package of one package, and %s matches %d", strings.Join(o.patterns, " "), len(pkgs)+notLoaded)
		}
		ext := externalTest(pkgs[0])
		if ext == nil {
			return nil, fmt.Errorf("-external-circuit names circuits of the external test package of %s, and that package has none: no _test.go file of its directory says package %s_test", pkgs[0].ImportPath, pkgs[0].Name)
		}
		t := &target{pkg: ext}
		if o.mutate {
			var err error
			if t.witnessed, err = declaresIn(ext.Dir, ext.TestGoFiles, witnessesFunc, witnessesDecl); err != nil {
				return nil, err
			}
			// The witnesses of the package itself are for its own circuits,
			// and would go unused here without a word.
			if p := pkgs[0]; !t.witnessed {
				own, err := declaresIn(p.Dir, concat(p.GoFiles, p.TestGoFiles), witnessesFunc, witnessesDecl)
				if err != nil {
					return nil, err
				}
				if own {
					return nil, fmt.Errorf("%s: %s is declared in package %s, and its witnesses are for the circuits of that package, which -circuit names; for a circuit named with -external-circuit it has to be in package %s_test, in a _test.go file of the same directory", p.ImportPath, witnessesFunc, p.Name, p.Name)
				}
			}
		}
		for _, s := range o.externals {
			c, err := circuitOf(s, t.flag())
			if err != nil {
				return nil, err
			}
			t.circuits = append(t.circuits, c)
		}
		return []*target{t}, nil
	}

	var targets []*target
	for _, p := range pkgs {
		names, listed, err := discover(p)
		if err != nil {
			return nil, err
		}
		// What the external test package has to check is what its own
		// GnarkspectCircuits returns.
		ext, gives := externalTest(p), false
		if ext != nil {
			if gives, err = declaresIn(ext.Dir, ext.TestGoFiles, circuitsFunc, circuitsDecl); err != nil {
				return nil, err
			}
		}
		if len(names) > 0 || listed {
			t := &target{pkg: p, listed: listed}
			if o.mutate {
				if t.witnessed, err = witnessed(p, gives, false); err != nil {
					return nil, err
				}
			}
			for _, name := range names {
				c, err := newCircuit(name)
				if err != nil {
					return nil, err
				}
				t.circuits = append(t.circuits, c)
			}
			targets = append(targets, t)
		}
		if gives {
			t := &target{pkg: ext, listed: true}
			if o.mutate {
				if t.witnessed, err = declaresIn(ext.Dir, ext.TestGoFiles, witnessesFunc, witnessesDecl); err != nil {
					return nil, err
				}
			}
			targets = append(targets, t)
		}
	}
	if len(targets) == 0 {
		where := pkgs[0].ImportPath
		switch {
		case len(pkgs) > 1 && notLoaded > 0:
			where = fmt.Sprintf("the %d packages matching %s that loaded", len(pkgs), strings.Join(o.patterns, " "))
		case len(pkgs) > 1:
			where = fmt.Sprintf("the %d packages matching %s", len(pkgs), strings.Join(o.patterns, " "))
		}
		return nil, fmt.Errorf("%wno type in %s has a Define(frontend.API) error method; a circuit defined in a _test.go file has to be returned by %s or named with -circuit", errNoCircuits, where, circuitsFunc)
	}
	return targets, nil
}

// allowSections returns the packages whose sections of the allow file the
// run looks at: the ones it checks. They are the packages it was given, and
// each external test package that has a target. An external test package
// that gives the run nothing is no more in it than a package the run was not
// given, and an entry about it is not looked at; nor is one about the package
// itself in a run of the circuits -external-circuit names, which external
// says, where the package is not in the run.
func allowSections(pkgs []*listedPackage, targets []*target, external bool) []*listedPackage {
	var sections []*listedPackage
	if !external {
		sections = append(sections, pkgs...)
	}
	for _, t := range targets {
		if t.pkg.tests != nil {
			sections = append(sections, t.pkg)
		}
	}
	return sections
}

// witnessed says whether a run with -mutate has witnesses for the circuits
// of p: whether p declares GnarkspectWitnesses in its own files.
//
// One that the external test package of p declares gives witnesses to the
// circuits of that package, and to none of p. checked says that this run
// checks circuits of that package, which is then where the function belongs.
// A run that checks none stops at it, as it would leave the witnesses
// unused without a word: always when that package gives no circuits, where
// the function can only be meant for p, and in a run with -circuit, which
// named says, when p has no witnesses of its own.
func witnessed(p *listedPackage, checked, named bool) (bool, error) {
	if checked {
		return declaresIn(p.Dir, concat(p.GoFiles, p.TestGoFiles), witnessesFunc, witnessesDecl)
	}
	if !named || len(p.XTestGoFiles) == 0 {
		return declares(p, witnessesFunc, witnessesDecl)
	}
	gives, err := declaresIn(p.Dir, p.XTestGoFiles, circuitsFunc, circuitsDecl)
	if err != nil || !gives {
		// A file of the external test package that has the name of the
		// other function and does not parse is not this run's to read.
		return declares(p, witnessesFunc, witnessesDecl)
	}
	own, err := declaresIn(p.Dir, concat(p.GoFiles, p.TestGoFiles), witnessesFunc, witnessesDecl)
	if err != nil || own {
		return own, err
	}
	outside, err := declaresIn(p.Dir, p.XTestGoFiles, witnessesFunc, witnessesDecl)
	if err != nil {
		return false, err
	}
	if outside {
		return false, fmt.Errorf("%s: %s is declared in package %s_test, and its witnesses are for the circuits of that package, which -external-circuit names; for a circuit named with -circuit it has to be in package %s itself, in a _test.go file", p.ImportPath, witnessesFunc, p.Name, p.Name)
	}
	return false, nil
}

// freeNames returns the names an expression uses and does not declare
// itself, without the ones after a dot and the keys of a composite literal,
// which may be fields. An expression that does not parse has none.
func freeNames(expr string) []string {
	// As in qualifiers: the parser resolves names for a file.
	f, err := parser.ParseFile(token.NewFileSet(), "", "package p\n\nvar _ = "+expr, 0)
	if err != nil {
		return nil
	}
	var names []string
	for _, id := range f.Unresolved {
		names = append(names, id.Name)
	}
	return names
}

// topLevelOf returns the names that files of a directory declare at their
// top level. A file that does not parse is read past: it stops the build,
// and the go command says so.
func topLevelOf(dir string, files []string) map[string]bool {
	fset := token.NewFileSet()
	names := map[string]bool{}
	for _, name := range files {
		f, err := parser.ParseFile(fset, filepath.Join(dir, name), nil, parser.SkipObjectResolution)
		if err != nil {
			continue
		}
		topLevel(f, names)
	}
	return names
}

// topLevel adds to names what a file declares at its top level: functions,
// types, variables and constants.
func topLevel(f *ast.File, names map[string]bool) {
	for _, decl := range f.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if d.Recv == nil {
				names[d.Name.Name] = true
			}
		case *ast.GenDecl:
			for _, spec := range d.Specs {
				switch s := spec.(type) {
				case *ast.TypeSpec:
					names[s.Name.Name] = true
				case *ast.ValueSpec:
					for _, id := range s.Names {
						names[id.Name] = true
					}
				}
			}
		}
	}
}

func concat(parts ...[]string) []string {
	var all []string
	for _, p := range parts {
		all = append(all, p...)
	}
	return all
}

// curveID turns the name given on the command line into the identifier of an
// ecc.ID constant: bls12-381 is ecc.BLS12_381. Which curves exist depends on
// the gnark-crypto the module pins, so the name is not checked against a list;
// one that module does not have fails to compile, with the name in the error.
func curveID(name string) (string, error) {
	id := strings.ToUpper(strings.ReplaceAll(name, "-", "_"))
	if !regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`).MatchString(id) {
		return "", fmt.Errorf("-curve %q is not a curve name", name)
	}
	return id, nil
}

// circuit is one thing to check: a label for the report and the expression
// that makes the frontend.Circuit.
type circuit struct {
	Label string
	Expr  string
}

// allowedFinding is an allow entry as the generated test is given it. ID is
// the entry's number, which the test hands back if the entry matches nothing.
type allowedFinding struct {
	ID     int
	Check  string
	Name   string
	Output int
}

// allowedFree is an allow entry about a finding of -mutate, as the generated
// test is given it: the hint, the outputs that took other values together,
// and the public input that moved with them, if one did.
type allowedFree struct {
	ID      int
	Check   string
	Hint    string
	Outputs []int
	Public  string
}

// allowedCircuit holds the findings the allow file accepts for the circuit
// reported under Label: Findings those of the checks that read the system,
// and Free those of -mutate.
type allowedCircuit struct {
	Label    string
	Findings []allowedFinding
	Free     []allowedFree
}

// sortedAllowed returns the accepted findings of the package in the order of
// the circuits' names, so that the same run generates the same test.
func (t *target) sortedAllowed() []allowedCircuit {
	all := make([]allowedCircuit, 0, len(t.allowed))
	for _, c := range t.allowed {
		all = append(all, *c)
	}
	sort.Slice(all, func(i, j int) bool { return all[i].Label < all[j].Label })
	return all
}

// skippedCircuit is a "skipped" entry of the allow file as the generated test
// is given it: the circuit reported under Label is left out. ID is the entry's
// number, which the test hands back if no circuit has that name, and Reason is
// what the report repeats.
type skippedCircuit struct {
	Label  string
	ID     int
	Reason string
}

// sortedSkipped returns the circuits the allow file leaves out of the package,
// in the order of their names.
func (t *target) sortedSkipped() []skippedCircuit {
	all := make([]skippedCircuit, 0, len(t.skipped))
	for _, s := range t.skipped {
		all = append(all, s)
	}
	sort.Slice(all, func(i, j int) bool { return all[i].Label < all[j].Label })
	return all
}

// The function a package declares to give its circuits itself, and what a
// report says to do about an empty slice, which depends on where the circuit
// came from.
const (
	circuitsFunc = "GnarkspectCircuits"
	circuitsDecl = "func " + circuitsFunc + "() map[string]frontend.Circuit"

	sizeInFunc = "Declare " + circuitsDecl + " in a _test.go file of the package, and return the circuit from it with the slice sized."
	sizeInFlag = "Give -circuit an expression that sizes it."

	// For a circuit of an external test package that -external-circuit named.
	sizeInExternalFlag = "Give -external-circuit an expression that sizes it."

	// For a type of a package that is compiled from its zero value while the
	// external test package gives circuits and the package itself does not:
	// the function that is there replaces nothing here. The names are those
	// of the package, twice, and the one the report has for the other.
	sizeBesideExternal = "Declare " + circuitsDecl + " in a _test.go file of package %s itself, and return the circuit from it with the slice sized. The function that package %s_test declares gives the circuits under \"# %s\", and stands in for no type here."
	sizeInListed       = circuitsFunc + " has to size it."
)

// The function a package declares to give the witnesses that -mutate solves
// its circuits with. A key is the name a circuit is reported under, and the
// values are that circuit with its inputs set: several, for a circuit whose
// branches no one witness takes.
const (
	witnessesFunc = "GnarkspectWitnesses"
	witnessesDecl = "func " + witnessesFunc + "() map[string][]frontend.Circuit"
)

var identifier = regexp.MustCompile(`^[\pL_][\pL\pN_]*$`)

func newCircuit(s string) (circuit, error) { return circuitOf(s, "-circuit") }

// circuitOf is newCircuit for what was given to flag.
func circuitOf(s, flag string) (circuit, error) {
	s = strings.TrimSpace(s)
	if identifier.MatchString(s) {
		return circuit{Label: s, Expr: "&" + s + "{}"}, nil
	}
	if _, err := parser.ParseExpr(s); err != nil {
		return circuit{}, fmt.Errorf("%s %q is not a Go expression: %v", flag, s, err)
	}
	return circuit{Label: s, Expr: s}, nil
}

// importSpec is an import the generated test has for the sake of a -circuit
// expression: the name the expression uses, and the package it stands for.
type importSpec struct {
	Name string
	Path string
}

// importFlag is one -import: name stands for the package at path in the
// -circuit expressions. A flag that gives no name has none until the go
// command has been asked for the package's own.
type importFlag struct {
	arg  string // as it was given
	name string
	path string
}

func newImportFlag(s string) (importFlag, error) {
	f := importFlag{arg: s, path: s}
	if i := strings.IndexByte(s, '='); i >= 0 {
		f.name, f.path = s[:i], s[i+1:]
		if err := importName(f.name); err != nil {
			return f, fmt.Errorf("-import %s: %v", s, err)
		}
	}
	// What the path names is for the go command to say. One that starts with
	// a hyphen it would read as a flag of its own.
	if f.path == "" || strings.HasPrefix(f.path, "-") {
		return f, fmt.Errorf("-import %s: want an import path, or name=path", s)
	}
	return f, nil
}

// importName says why a -circuit expression cannot be given name for a
// package, if it cannot: the generated test has to import the package under
// that name, next to the imports of its own.
func importName(name string) error {
	switch {
	case !identifier.MatchString(name) || name == "_" || token.IsKeyword(name):
		return fmt.Errorf("%q is not a name a package can be imported under", name)
	case name == "frontend":
		return errors.New("frontend is gnark's frontend in a -circuit expression, and stays that")
	case strings.HasPrefix(name, "gnarkspect"):
		return errors.New("a name that starts with gnarkspect is one of the generated test's own")
	}
	return nil
}

// qualifiers returns the names an expression uses for packages: the x of every
// x.Name whose x the expression does not declare itself, as a parameter or a
// variable of a function literal. Whether such an x is a package after all, or
// a variable of the package the expression is compiled in, the syntax does not
// say; see expressionImports. Left out are frontend, which the generated test
// imports for every expression, the names of that test's own, and the few
// names every Go file has, error among them.
func qualifiers(expr string) ([]string, error) {
	// The parser works out what a name refers to for a file, not for an
	// expression, so the expression is given a file. That work is deprecated
	// for what it cannot know, the fields and the methods of a type. Which
	// names a function literal declares it does know, and that is all that is
	// asked of it here: such a name is the only one left with an Obj.
	f, err := parser.ParseFile(token.NewFileSet(), "", "package p\n\nvar _ = "+expr, 0)
	if err != nil {
		return nil, err
	}
	var names []string
	seen := map[string]bool{}
	ast.Inspect(f, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		x, ok := sel.X.(*ast.Ident)
		if !ok || x.Obj != nil || seen[x.Name] {
			return true
		}
		seen[x.Name] = true
		if x.Name == "_" || x.Name == "frontend" || strings.HasPrefix(x.Name, "gnarkspect") || types.Universe.Lookup(x.Name) != nil {
			return true
		}
		names = append(names, x.Name)
		return true
	})
	return names, nil
}

// sourceNames is what the files of a package say about the names a -circuit
// expression can use.
type sourceNames struct {
	// declared holds the names the package declares at its top level, in its
	// own files and in the test files that are compiled with them.
	declared map[string]bool

	// imports holds every import of every file that gives the package a name
	// to be used by. The files of the external test package are among them.
	imports []fileImport

	// dots holds the packages that a file imports with a dot, by import path.
	dots map[string]bool
}

// fileImport is one import of one file. The name is empty when the file gives
// none, and the package is then known by its own.
type fileImport struct {
	name, path, file string
}

func readNames(p *listedPackage) (*sourceNames, error) {
	names := &sourceNames{declared: map[string]bool{}, dots: map[string]bool{}}
	fset := token.NewFileSet()
	read := func(files []string, mode parser.Mode) error {
		for _, name := range files {
			f, err := parser.ParseFile(fset, filepath.Join(p.Dir, name), nil, mode)
			if err != nil {
				return err
			}
			for _, spec := range f.Imports {
				path, err := strconv.Unquote(spec.Path.Value)
				// "C" is no package, and a test file cannot import it.
				if err != nil || path == "C" {
					continue
				}
				imp := fileImport{path: path, file: name}
				if spec.Name != nil {
					// A blank import gives the package no name, and a dot
					// import gives the file the package's names instead.
					if spec.Name.Name == "." {
						names.dots[path] = true
					}
					if spec.Name.Name == "_" || spec.Name.Name == "." {
						continue
					}
					imp.name = spec.Name.Name
				}
				names.imports = append(names.imports, imp)
			}
			topLevel(f, names.declared)
		}
		return nil
	}
	for _, files := range [][]string{p.GoFiles, p.CgoFiles, p.TestGoFiles} {
		if err := read(files, parser.SkipObjectResolution); err != nil {
			return nil, err
		}
	}
	// The external test package is another package: what it declares is out
	// of an expression's reach, and only its imports are read.
	if err := read(p.XTestGoFiles, parser.ImportsOnly); err != nil {
		return nil, err
	}
	return names, nil
}

// expressionImports works out which packages the -circuit expressions of t
// name, and returns the imports that give the generated test those names.
//
// An expression is compiled inside the package, in a file of its own, and a
// file sees no import but its own. So that an expression can still be written
// the way the code next to it is, a name it uses for a package is looked up
// in the imports of the package's files, the test files included: one that
// they import a single package under stands for that package. A name they do
// not settle, because none imports a package under it or because two import
// different ones, is an error that says so, and -import settles it. Two
// packages under one name are an error and not a choice by rank, a file of
// the package before a test file, say: a circuit that imports gnark's
// std/hash/mimc is often tested against gnark-crypto's mimc, either may be
// meant, and a silent choice would show up as a compile error about the
// wrong package. A name the package declares itself is that, whatever a file
// of the external test package imports under it.
//
// Only what an expression uses is imported, since an import nothing uses
// does not compile; an -import no expression uses is an error for the same
// reason a line of the allow file that matches nothing is.
//
// The packages come from the module's own files, or are checked against the
// module as it is: gnarkspect is the one thing added to the copy of go.mod,
// and with -mod=mod the go command would otherwise go and get a module for a
// path it does not know, and move the versions of others to suit it.
//
// An expression that is compiled in the external test package (externalTest)
// is written the way that package's files are. They see the package they
// test from outside: under the name one of them imports it by, under its own
// name when none of them gives it one, or with no name in front when one of
// them imports it with a dot.
func expressionImports(g *goTool, t *target, flags []importFlag) ([]importSpec, error) {
	imports, err := namedImports(g, t, flags)
	if err != nil {
		return nil, err
	}
	if tested := t.pkg.tests; tested != nil {
		dot, err := dotImport(t, tested)
		if err != nil {
			return nil, err
		}
		if dot {
			imports = append(imports, importSpec{".", tested.ImportPath})
		}
	}
	// In the order of the names, so that the same run generates the same test.
	sort.Slice(imports, func(i, j int) bool { return imports[i].Name < imports[j].Name })
	return imports, nil
}

// dotImport says whether the generated test of an external test package has
// to import the package it tests with a dot: a file of that package does,
// and an expression uses, with nothing in front, a name that the tested
// package exports and the external test package does not declare.
func dotImport(t *target, tested *listedPackage) (bool, error) {
	src, err := readNames(t.pkg)
	if err != nil {
		return false, err
	}
	if !src.dots[tested.ImportPath] {
		return false, nil
	}
	exported := topLevelOf(tested.Dir, concat(tested.GoFiles, tested.CgoFiles, tested.TestGoFiles))
	for _, c := range t.circuits {
		for _, name := range freeNames(c.Expr) {
			if ast.IsExported(name) && exported[name] && !src.declared[name] {
				return true, nil
			}
		}
	}
	return false, nil
}

func namedImports(g *goTool, t *target, flags []importFlag) ([]importSpec, error) {
	p := t.pkg
	// The names to look up, each with the expression it was first seen in.
	var used []string
	usedIn := map[string]string{}
	for _, c := range t.circuits {
		names, err := qualifiers(c.Expr)
		if err != nil {
			return nil, fmt.Errorf("%s %q: %v", t.flag(), c.Label, err)
		}
		for _, name := range names {
			if _, ok := usedIn[name]; !ok {
				used = append(used, name)
				usedIn[name] = c.Label
			}
		}
	}
	if len(used) == 0 && len(flags) == 0 {
		return nil, nil
	}

	src, err := readNames(p)
	if err != nil {
		return nil, err
	}
	var need []string
	for _, name := range used {
		if !src.declared[name] {
			need = append(need, name)
		}
	}

	// A file that imports a package without giving it a name knows it by the
	// name the package has, which is not always the end of its path. The go
	// command knows the names, and whether the module has a package at all.
	var paths []string
	for _, f := range flags {
		paths = append(paths, f.path)
	}
	if len(need) > 0 {
		for _, imp := range src.imports {
			if imp.name == "" {
				paths = append(paths, imp.path)
			}
		}
	}
	listed, err := g.packageNames(paths)
	if err != nil {
		return nil, err
	}

	given := map[string]importFlag{}
	for _, f := range flags {
		pkg := listed[f.path]
		if pkg.name == "" {
			reason := pkg.err
			if reason == "" {
				reason = "the go command finds no package at that import path"
			}
			return nil, fmt.Errorf("-import %s: the module cannot import that package as it is: %s", f.arg, reason)
		}
		if f.name == "" {
			f.name = pkg.name
			if err := importName(f.name); err != nil {
				return nil, fmt.Errorf("-import %s: the package is named %s, and %v; give it another name, as in -import other=%s", f.arg, f.name, err, f.path)
			}
		}
		switch prev, twice := given[f.name]; {
		case f.path == p.ImportPath:
			return nil, fmt.Errorf("-import %s: that is the package the expression is compiled in, where its names are written as they are", f.arg)
		case src.declared[f.name]:
			return nil, fmt.Errorf("-import %s: package %s declares %s itself; give the import another name, as in -import other=%s", f.arg, p.Name, f.name, f.path)
		case twice && prev.path != f.path:
			return nil, fmt.Errorf("-import %s: -import %s gives %s to another package", f.arg, prev.arg, f.name)
		}
		given[f.name] = f
	}

	var specs []importSpec
	settled := map[string]bool{}
	for _, name := range need {
		where := fmt.Sprintf("%s %q", t.flag(), usedIn[name])
		if f, ok := given[name]; ok {
			specs = append(specs, importSpec{name, f.path})
			settled[name] = true
			continue
		}
		// The packages the files import under the name, each with the first
		// file that does.
		var found []string
		file := map[string]string{}
		for _, imp := range src.imports {
			as := imp.name
			if as == "" {
				as = listed[imp.path].name
			}
			if as != name {
				continue
			}
			if _, ok := file[imp.path]; !ok {
				found = append(found, imp.path)
				file[imp.path] = imp.file
			}
		}
		switch {
		case len(found) == 0 && name == p.Name, len(found) == 1 && found[0] == p.ImportPath:
			return nil, fmt.Errorf("%s: the expression is compiled inside package %s, where the names of the package are written without %q", where, p.Name, name+".")
		case len(found) == 0 && p.tests != nil && name == p.tests.Name:
			// The package the external test package tests, by its own name.
			specs = append(specs, importSpec{name, p.tests.ImportPath})
			continue
		case len(found) == 0:
			return nil, fmt.Errorf("%s: no file of %s imports a package as %s, and the package declares no %s; say which package it is with -import %s=path", where, p.ImportPath, name, name, name)
		case len(found) > 1:
			sort.Strings(found)
			for i, path := range found {
				found[i] = fmt.Sprintf("%s (%s)", path, file[path])
			}
			return nil, fmt.Errorf("%s: the files of %s import %d packages as %s: %s; say which one it is with -import %s=path", where, p.ImportPath, len(found), name, strings.Join(found, ", "), name)
		}
		specs = append(specs, importSpec{name, found[0]})
	}
	for _, f := range flags {
		if f.name == "" {
			f.name = listed[f.path].name
		}
		if !settled[f.name] {
			return nil, fmt.Errorf("-import %s: no %s expression names a package %s", f.arg, t.flag(), f.name)
		}
	}
	return specs, nil
}

// discover returns the names of the types in the package that have a method
//
//	Define(api frontend.API) error
//
// which is what makes a type a frontend.Circuit. The match is on the syntax:
// one parameter whose type is written pkg.API, or with a name the package
// declares for that (see apiAliases), and one result written error.
// Generic types are left out, since there is no telling what to instantiate
// them with. The types are looked for in the package's non-test files.
//
// listed says whether the package declares GnarkspectCircuits, the function
// that gives its circuits; see declares.
func discover(p *listedPackage) (names []string, listed bool, err error) {
	fset := token.NewFileSet()
	var files []*ast.File
	for _, name := range p.GoFiles {
		f, err := parser.ParseFile(fset, filepath.Join(p.Dir, name), nil, parser.SkipObjectResolution)
		if err != nil {
			return nil, false, err
		}
		files = append(files, f)
	}
	// The name may be declared in another file than the Define written with
	// it, so the files are all read first.
	api := apiAliases(files)
	seen := map[string]bool{}
	for _, f := range files {
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Recv == nil || len(fn.Recv.List) != 1 || fn.Name.Name != "Define" {
				continue
			}
			if !isDefineSignature(fn.Type, api) {
				continue
			}
			recv := fn.Recv.List[0].Type
			if star, ok := recv.(*ast.StarExpr); ok {
				recv = star.X
			}
			if id, ok := recv.(*ast.Ident); ok {
				seen[id.Name] = true
			}
		}
	}
	for name := range seen {
		names = append(names, name)
	}
	sort.Strings(names)

	if listed, err = declaresIn(p.Dir, concat(p.GoFiles, p.TestGoFiles), circuitsFunc, circuitsDecl); err != nil {
		return nil, false, err
	}
	return names, listed, nil
}

// declares reports whether the package declares the function name, which is
// GnarkspectCircuits or GnarkspectWitnesses: a function the generated test
// calls. decl is how it has to be declared, for the message that says so.
//
// The function is looked for in the files of the package and in its test
// files, which is where it belongs: the generated test is one more test file
// of the package. One that the external test package declares is that
// package's (externalTest), and this answer is for a run that checks nothing
// there: the function would go unused, and the package would be checked
// without it, so it is an error.
func declares(p *listedPackage, name, decl string) (bool, error) {
	found, err := declaresIn(p.Dir, concat(p.GoFiles, p.TestGoFiles), name, decl)
	if err != nil {
		return false, err
	}
	if declared, err := declaresIn(p.Dir, p.XTestGoFiles, name, decl); err != nil {
		return false, err
	} else if declared {
		return false, fmt.Errorf("%s: %s is declared in package %s_test; it has to be in package %s itself, in a _test.go file", p.ImportPath, name, p.Name, p.Name)
	}
	return found, nil
}

// declaresIn reports whether one of the files of a directory declares the
// function name. A file is parsed only if it has the name in it: the others
// are not this command's to complain about.
func declaresIn(dir string, files []string, name, decl string) (bool, error) {
	fset := token.NewFileSet()
	found := false
	for _, file := range files {
		path := filepath.Join(dir, file)
		src, err := os.ReadFile(path)
		if err != nil {
			return false, err
		}
		if !bytes.Contains(src, []byte(name)) {
			continue
		}
		f, err := parser.ParseFile(fset, path, src, parser.SkipObjectResolution)
		if err != nil {
			return false, err
		}
		declared, err := declaresFunc(fset, f, name, decl)
		if err != nil {
			return false, err
		}
		found = found || declared
	}
	return found, nil
}

// declaresFunc reports whether the file declares the function name. Its shape
// is checked as far as the syntax shows it, for the sake of a message that
// says what is wanted; the compiler checks the result type.
func declaresFunc(fset *token.FileSet, f *ast.File, name, decl string) (bool, error) {
	for _, d := range f.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok || fn.Recv != nil || fn.Name.Name != name {
			continue
		}
		if fn.Type.TypeParams != nil || fn.Type.Params.NumFields() != 0 || fn.Type.Results.NumFields() != 1 {
			return false, fmt.Errorf("%s: %s has to be declared as %s", fset.Position(fn.Pos()), name, decl)
		}
		return true, nil
	}
	return false, nil
}

// apiAliases returns the names the files of a package declare for
// frontend.API, as in
//
//	type API = frontend.API
//
// A Define written with such a name, Define(api API) error, is the method
// that makes a circuit all the same. Like the rest, this goes by the syntax:
// an alias, with =, of a type written pkg.API. A type declared without the =
// is another type, and a Define that takes it is another method.
func apiAliases(files []*ast.File) map[string]bool {
	names := map[string]bool{}
	for _, f := range files {
		for _, decl := range f.Decls {
			gen, ok := decl.(*ast.GenDecl)
			if !ok || gen.Tok != token.TYPE {
				continue
			}
			for _, spec := range gen.Specs {
				ts, ok := spec.(*ast.TypeSpec)
				if !ok || !ts.Assign.IsValid() || ts.TypeParams != nil {
					continue
				}
				if sel, ok := ts.Type.(*ast.SelectorExpr); ok && sel.Sel.Name == "API" {
					names[ts.Name.Name] = true
				}
			}
		}
	}
	return names
}

// isDefineSignature reports whether t is func(pkg.API) error, the parameter
// written that way or with one of the names in api.
func isDefineSignature(t *ast.FuncType, api map[string]bool) bool {
	if t.Params == nil || len(t.Params.List) != 1 || len(t.Params.List[0].Names) > 1 {
		return false
	}
	switch param := t.Params.List[0].Type.(type) {
	case *ast.SelectorExpr:
		if param.Sel.Name != "API" {
			return false
		}
	case *ast.Ident:
		if !api[param.Name] {
			return false
		}
	default:
		return false
	}
	if t.Results == nil || len(t.Results.List) != 1 || len(t.Results.List[0].Names) > 1 {
		return false
	}
	res, ok := t.Results.List[0].Type.(*ast.Ident)
	return ok && res.Name == "error"
}

// testName is the test a generated file declares in a package, and
// externalTestName the one it declares in an external test package, unless
// a file of the run has that name already; see externalTestNameFor. They
// are two names because the two are compiled into one test binary, and a
// file of the external test package that imports the package it tests with
// a dot has every exported name of that package's test files as its own:
// one name for both would be declared twice there.
const (
	testName         = "TestGnarkspectGenerated"
	externalTestName = testName + "External"
)

// externalTestNameFor chooses the name of the test of an external test
// package for a run of pkgs, from the files a test of that name could be
// declared in or collide with:
//
//   - every Go file of the packages of the run, test files and those of the
//     external test packages included. The go command is asked for the name
//     in each of those packages, and would run a test of the module's own
//     that has it;
//   - every Go file of a package that a file of an external test package of
//     the run imports with a dot. Its exported names are names of that file,
//     and the generated test cannot declare one of them.
//
// Files the go command leaves out of the build are not compiled into the
// tests, and are not read. A file that cannot be read, and a package that
// cannot be listed, stop the go command later on, and are passed by here.
func (g *goTool) externalTestNameFor(pkgs []*listedPackage, targets []*target) string {
	var files [][]byte
	read := func(p *listedPackage, lists ...[]string) {
		for _, name := range concat(lists...) {
			if src, err := os.ReadFile(filepath.Join(p.Dir, name)); err == nil {
				files = append(files, src)
			}
		}
	}
	inRun := map[string]bool{}
	for _, p := range pkgs {
		inRun[p.ImportPath] = true
		read(p, p.GoFiles, p.CgoFiles, p.TestGoFiles, p.XTestGoFiles)
	}
	var dotted []string
	for _, t := range targets {
		if t.pkg.tests == nil {
			continue
		}
		for _, name := range t.pkg.TestGoFiles {
			f, err := parser.ParseFile(token.NewFileSet(), filepath.Join(t.pkg.Dir, name), nil, parser.ImportsOnly)
			if err != nil {
				continue
			}
			for _, spec := range f.Imports {
				if spec.Name == nil || spec.Name.Name != "." {
					continue
				}
				if path, err := strconv.Unquote(spec.Path.Value); err == nil && !inRun[path] {
					inRun[path] = true
					dotted = append(dotted, path)
				}
			}
		}
	}
	if len(dotted) > 0 {
		if out, err := g.run(nil, append([]string{"list", "-e", "-json"}, dotted...)...); err == nil {
			if listed, err := decodeListing(out.stdout); err == nil {
				for _, p := range listed {
					read(p, p.GoFiles, p.CgoFiles)
				}
			}
		}
	}
	return externalTestNameIn(files)
}

// externalTestNameIn chooses the name from the text of the files: the first
// of externalTestName, externalTestName2, externalTestName3 and so on that
// is in none of them, anywhere. A file that has the name in a comment is
// taken to have it, which costs a number and nothing else.
//
// When a file has testName itself, as a word, the name is testName: the two
// generated tests then have one name and the go command is asked for one,
// as before there was a second. What such a module got then, a test of its
// own run or two tests that do not compile together, it gets still, and no
// test of it runs that did not.
func externalTestNameIn(files [][]byte) string {
	in := func(name string, word bool) bool {
		for _, src := range files {
			for at := 0; ; {
				i := bytes.Index(src[at:], []byte(name))
				if i < 0 {
					break
				}
				at += i + len(name)
				if !word || at == len(src) || !identByte(src[at]) {
					return true
				}
			}
		}
		return false
	}
	if in(testName, true) {
		return testName
	}
	name := externalTestName
	for n := 2; in(name, false); n++ {
		name = externalTestName + strconv.Itoa(n)
	}
	return name
}

// identByte says whether b can be a byte of a Go name after its first.
func identByte(b byte) bool {
	return b == '_' || b >= 0x80 || '0' <= b && b <= '9' || 'a' <= b && b <= 'z' || 'A' <= b && b <= 'Z'
}

// exportedInTests is the one name a generated file exports beside its test,
// and only the file of a package does: the generated test of an external
// test package exports its test and nothing else, so the two share no
// exported name. The test of an external test package reads it from the
// package it tests, which is the only way a type of that package's test
// files is told from a type of the same name that one of its functions
// declares.
const exportedInTests = "GnarkspectGeneratedInTests"

// exportTemplate declares it, in a file that imports reflect as
// gnarkspectReflect and has the types in .InTests.
const exportTemplate = `// ` + exportedInTests + ` are the types of this package that have their Define in
// a test file and are not generic, for the generated test of the external
// test package, whose ` + circuitsFunc + ` may return a circuit of one.
var ` + exportedInTests + ` = map[gnarkspectReflect.Type]bool{
{{range .InTests}}	gnarkspectReflect.TypeOf((*{{.}})(nil)).Elem(): true,
{{end}}}
`

var exportFile = template.Must(template.New("export").Parse(`// Code generated by gnarkspect. DO NOT EDIT.

package {{.Package}}

import gnarkspectReflect "reflect"

` + exportTemplate))

type testData struct {
	Package  string
	Curve    string
	Builder  string
	Circuits []circuit

	// Imports holds the packages the expressions of Circuits name, under the
	// names they use for them.
	Imports []importSpec

	// Sizing is what the report says to do about an empty slice in one of
	// Circuits.
	Sizing string

	// Listed has the test call the package's GnarkspectCircuits and check
	// what it returns as well.
	Listed bool

	// InTests names the types of the package that have their Define in a
	// test file and are not generic. The test tells by them whether a
	// circuit the function returns is of one of these types or of a type
	// with the same name that a function declares.
	InTests []string

	// Export has the test declare GnarkspectGeneratedInTests, the types of
	// InTests under a name that the external test package can read: that
	// package gives circuits in this run, and may return one of a type of
	// these. Tested, in the test of that package, is the import path of the
	// package to read them from; empty when the package has no such type.
	Export bool
	Tested string

	// External, in the test of an external test package, is the name of
	// that test, which externalTestNameFor chose for the run.
	External string

	// WitnessesOf, in the test of an external test package, is the name of
	// the package it tests, for what is said of a witness that is under the
	// name of no circuit: it may be meant for a circuit of that package.
	WitnessesOf string

	// Allowed holds the findings the allow file accepts in the package.
	Allowed []allowedCircuit

	// Skipped holds the circuits the allow file leaves out of the package.
	Skipped []skippedCircuit

	// GnarkHints has the report list the unused outputs of gnark's own hints.
	GnarkHints bool

	// Each has the report print every finding on a line of its own.
	Each bool

	// Mutate has the test call the package's GnarkspectWitnesses, and solve
	// each circuit that has a witness with what its hints return replaced.
	// GnarkHints then has the hints of gnark's own replaced as well.
	Mutate bool

	// Partial says the run is of the circuits named with -circuit, so that a
	// witness for another circuit of the package is not one for nothing.
	Partial bool

	// Outputs are the public inputs named with -output, and MaxRuns is how
	// many replacements to try with one witness, 0 for the library's number.
	Outputs []string
	MaxRuns int

	// Where the test leaves its result. It is written into the source rather
	// than passed in the environment because one go test runs the tests of
	// several packages, all with the same environment.
	ResultFile string
}

// The generated file lives in the package under test, so every name it
// declares can collide with one of the package's own. Its functions, its types
// and its imports have names no package would use. frontend is the exception
// and keeps its name, so that a -circuit expression can say frontend.Variable.
// The other packages an expression names are imported under the names it
// uses for them, which are names the package's own files import them under,
// or names given with -import; see expressionImports.
//
// Each expression is the body of a function of its own, at the top level of
// the file. Inside the test function its variables would be in scope, and an
// expression that says check.Size would find the test's check and not the
// package it means.
//
// The builder is passed straight to frontend.Compile because from gnark v0.13
// on it is a generic function, and that is the one place its type argument is
// inferred.
//
// What the allow file accepts is handed over by the name of the circuit, and
// matched to the circuits when the test runs: the names GnarkspectCircuits
// gives are not known before.
//
// With -mutate, a package that gives witnesses has each circuit that has one
// solved with it, by the library's MutateHints: once for every witness, after
// the report on the system is made. What the allow file accepts of those
// findings is matched over all the witnesses of a circuit, since a finding one
// witness has another may not.
//
// The test prints nothing. It writes what it found to a file, as JSON, and the
// command prints that as text or as a document of its own; see result.go.
var testTemplate = template.Must(template.New("test").Parse(`// Code generated by gnarkspect. DO NOT EDIT.

package {{.Package}}

import (
	gnarkspectJSON "encoding/json"
{{if .Mutate}}	gnarkspectErrors "errors"
{{end}}	gnarkspectFmt "fmt"
{{if .Mutate}}	gnarkspectBig "math/big"
{{end}}	gnarkspectOS "os"
	gnarkspectReflect "reflect"
{{if or .Listed .Mutate}}	gnarkspectSort "sort"
{{end}}	gnarkspectStrconv "strconv"
	gnarkspectStrings "strings"
	gnarkspectTesting "testing"
	gnarkspectUnicode "unicode"

	gnarkspectECC "github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/frontend"
	gnarkspectBuilder "github.com/consensys/gnark/frontend/cs/{{.Builder}}"
	gnarkspectLib "` + libModule + `"
{{if .Tested}}	gnarkspectTested {{printf "%q" .Tested}}
{{end}}{{if .Imports}}
{{range .Imports}}	{{.Name}} {{printf "%q" .Path}}
{{end}}{{end}})

// gnarkspectAllowed is a finding the allow file accepts, with the number of the
// entry it comes from.
type gnarkspectAllowed struct {
	id      int
	finding gnarkspectLib.Finding
}

// gnarkspectAllowedFree is a finding of -mutate the allow file accepts: the
// number of the entry it comes from, and the key the library has for it.
type gnarkspectAllowedFree struct {
	id  int
	key string
}

// gnarkspectCircuit is a circuit to check: the name it is reported under, what
// to say if it has an empty slice, and where it comes from.
type gnarkspectCircuit struct {
	label   string
	sizing  string
	circuit func() frontend.Circuit
}

// gnarkspectSkipped is a circuit the allow file leaves out: the number of the
// entry that says so, and the reason it gives.
type gnarkspectSkipped struct {
	id     int
	reason string
}

// What the test hands back. The command declares the same types, and says
// there what is in them: see packageResult in result.go.
type (
	gnarkspectResult struct {
		Errors   []string
		Circuits []*gnarkspectCircuitResult
		Stale    []gnarkspectStale
		Outputs  []string
		Given        []string
		GivenInTests, GivenInTested []string
		GivenGeneric []string
		GivenOf      []gnarkspectGivenType
		Asked        bool
		WitnessesFailed bool
	}
	gnarkspectGivenType     struct{ Package, Name string }
	gnarkspectCircuitResult struct {
		Label     string
		Skipped   bool
		Reason    string
		Errors    []string
		Stopped   string
		Report    *gnarkspectReport
		Mutations []*gnarkspectMutation
	}
	gnarkspectReport struct {
		Summary       string
		Lines         []string
		Gnark         string
		Shape         string
		Constraints   int
		Public        int
		Secret        int
		HintsChecked  bool
		HintOutputs   int
		UnusedInGnark int
		Findings      []gnarkspectFinding
	}
	gnarkspectFinding struct {
		Check, Kind, Name, Key string
		Wire, Output, Line     int
		Allowed, InGnark       bool
		Fields                 []gnarkspectField
	}
	gnarkspectField struct{ Pkg, Type, Field string }
	gnarkspectStale struct {
		Lacks string
		ID    int
	}
	gnarkspectMutation struct {
		Witness, Of                                     int
		Error                                           string
		Summary                                         string
		Lines                                           []string
		Calls, GnarkCalls, Unseen                       int
		GnarkHints                                      bool
		Outputs                                         []string
		Mutations, Tried, Accepted, Rejected, Undecided int
		PublicMutations, PublicTried, PublicUndecided   int
		FromConstraints                                 *gnarkspectFromConstraints
		Hints                                           []gnarkspectHint
		Findings                                        []gnarkspectFree
	}
	gnarkspectHint struct {
		Hint                                            string
		InGnark                                         bool
		Calls, Outputs, CallsTried, OutputsTried        int
		Mutations, Tried, Accepted, Rejected, Undecided int
		PublicMutations, PublicTried, PublicUndecided   int
		FromConstraints                                 *gnarkspectFromConstraints
		NotChecked                                      []gnarkspectNotChecked
	}
	gnarkspectFromConstraints struct{ Mutations, Tried, Refused int }
	gnarkspectNotChecked struct {
		Reason           string
		Calls, Mutations int
	}
	gnarkspectFree struct {
		Check, Hint, Key             string
		Outputs                      []int
		Inputs, From, To             []string
		Calls                        int
		Public, PublicFrom, PublicTo string
		Line                         int
		Allowed, InGnark             bool
	}
)

func {{if .External}}{{.External}}{{else}}` + testName + `{{end}}(t *gnarkspectTesting.T) {
	var result gnarkspectResult
	allowed := map[string][]gnarkspectAllowed{
{{range .Allowed}}		{{printf "%q" .Label}}: {
{{range .Findings}}			{ {{.ID}}, gnarkspectLib.Finding{Check: {{printf "%q" .Check}}, Name: {{printf "%q" .Name}}, Output: {{.Output}}} },
{{end}}		},
{{end}}	}
	allowedFree := map[string][]gnarkspectAllowedFree{
{{range .Allowed}}{{if .Free}}		{{printf "%q" .Label}}: {
{{range .Free}}			{ {{.ID}}, gnarkspectLib.FreeHintOutput{Check: {{printf "%q" .Check}}, Hint: {{printf "%q" .Hint}}, Outputs: []int{ {{range $i, $o := .Outputs}}{{if $i}}, {{end}}{{$o}}{{end}} }, Public: {{printf "%q" .Public}}}.Key() },
{{end}}		},
{{end}}{{end}}	}
	skipped := map[string]gnarkspectSkipped{
{{range .Skipped}}		{{printf "%q" .Label}}: { {{.ID}}, {{printf "%q" .Reason}} },
{{end}}	}
{{if .Mutate}}	// The witnesses the package gives, by the name of the circuit they are
	// for, and the names given with -output that one of those circuits has.
	moved := map[string]bool{}
	witnesses, err := gnarkspectWitnessed()
	if err != nil {
		result.Errors = append(result.Errors, err.Error())
		result.WitnessesFailed = true
		// Nothing is solved, which says nothing about the allow file.
		allowedFree = nil
	}
{{end}}	checked := map[string]bool{}
	check := func(label, sizing string, circuit func() frontend.Circuit) {
		res := &gnarkspectCircuitResult{Label: label}
		result.Circuits = append(result.Circuits, res)
		checked[label] = true
		// Left out by the allow file, and not compiled.
		if s, ok := skipped[label]; ok {
			res.Skipped, res.Reason = true, s.reason
			return
		}
		// stage is what the circuit is stopped at if what comes next fails. The
		// command reads it as the reason no check ran; see checks.go.
		stage := "` + reasonNoCircuit + `"
		// failed says why the circuit could not be checked.
		failed := func(format string, args ...interface{}) {
			res.Errors = append(res.Errors, gnarkspectFmt.Sprintf(format, args...))
			res.Stopped = stage
		}
		var c frontend.Circuit
		// unsized adds, for a circuit that did not compile, that it has an
		// empty slice. A Define that takes its slices to be sized fails on the
		// zero value, and what gnark says then does not name the slice.
		unsized := func() {
			res.Errors = append(res.Errors, gnarkspectEmptyErrors(c, "That may be why the compile failed. "+sizing)...)
		}
		defer func() {
			if r := recover(); r != nil {
				failed("%v", r)
				unsized()
			}
		}()
		c = circuit()
		if c == nil {
			failed("the circuit is nil")
			return
		}
		stage = "` + reasonCompile + `"
		// IgnoreUnconstrainedInputs is for a gnark that checks for unconstrained
		// inputs itself. There Compile would return that error and no system,
		// and the report is made from the system. On a gnark without the
		// check the option changes nothing.
		ccs, err := frontend.Compile(gnarkspectECC.{{.Curve}}.ScalarField(), gnarkspectBuilder.NewBuilder, c, frontend.IgnoreUnconstrainedInputs())
		if err != nil {
			// gnark ends the error of a Define that panicked with a line break.
			failed("compile: %s", gnarkspectStrings.TrimSpace(err.Error()))
			unsized()
			return
		}
		// Looked at after Compile, which is when gnark has sized the fields
		// it sizes itself.
		if empty := gnarkspectEmptyErrors(c, "gnark leaves an empty slice out of the circuit, so a report would not be about the circuit you run. "+sizing); len(empty) > 0 {
			res.Errors = append(res.Errors, empty...)
			res.Stopped = "` + reasonEmptySlice + `"
			return
		}
		stage = "` + reasonNotAnalyzed + `"
		report, err := gnarkspectLib.Analyze(ccs)
		if err != nil {
			failed("%v", err)
			return
		}
		// The library makes the keys, so the command never has to know how
		// one is spelled. An entry that matches nothing goes back by number.
		entries := allowed[label]
		keys := make([]string, len(entries))
		for i, a := range entries {
			keys[i] = a.finding.Key()
		}
		unmatched := map[string]bool{}
		for _, key := range report.Allow(keys...) {
			unmatched[key] = true
		}
		for i, a := range entries {
			if unmatched[keys[i]] {
				result.Stale = append(result.Stale, gnarkspectStale{"finding", a.id})
			}
		}
		res.Report = gnarkspectReportOf(report, c)

		// What the allow file accepts of the findings of -mutate is matched by
		// key as well, over all the witnesses of the circuit. A circuit that
		// is solved with none has no such finding.
		free := allowedFree[label]
		freeKeys := make([]string, len(free))
		for i, a := range free {
			freeKeys[i] = a.key
		}
		found, unusable := map[string]bool{}, false
{{if .Mutate}}		if assignments, given := witnesses[label]; given {
			// The report is made. What fails from here on is the solving.
			stage = "` + reasonWitnessError + `"
			res.Mutations, unusable = gnarkspectMutate(c, ccs, assignments, freeKeys, found, moved)
		}
{{end}}		// A witness that could not be used says nothing about the entries.
		for i, a := range free {
			if !unusable && !found[freeKeys[i]] {
				result.Stale = append(result.Stale, gnarkspectStale{"finding", a.id})
			}
		}
	}

	circuits := []gnarkspectCircuit{
{{range $i, $c := .Circuits}}		{ {{printf "%q" $c.Label}}, {{printf "%q" $.Sizing}}, gnarkspectExpr{{$i}} },
{{end}}	}
{{if .Listed}}
	// The package gives circuits itself, and each is checked under the name it
	// is given. The ones above are the types that were found, to be compiled
	// from their zero value. One of them is dropped when the package gives a
	// circuit of that type, which is then the one to check, or gives a circuit
	// that name, so that no name is reported twice.
	if listed, err := gnarkspectListed(); err != nil {
		result.Errors = append(result.Errors, err.Error())
		// Nothing was checked, which says nothing about the allow file.
		circuits, allowed, allowedFree, skipped = nil, nil, nil, nil
	} else {
		result.Asked = true
		given := map[gnarkspectReflect.Type]bool{}
		labels := make([]string, 0, len(listed))
		for label, c := range listed {
			labels = append(labels, label)
			given[gnarkspectTypeOf(c)] = true
		}
		// What the function accounts for, for the command to take off the
		// types it would say were passed over: the names it gives, the
		// types of this package with a Define in a test file that it gives a
		// circuit of, and the generic types it gives an instantiated circuit
		// of, by the name of the generic type and for another package with
		// its path.
		//
		// A type that a function declares has the name and the package of a
		// type declared outside it. A type that is not generic is therefore
		// taken by what it is and not by its name; an instantiated one has
		// only its name, with the type arguments in brackets after it.
		here := gnarkspectReflect.TypeOf(gnarkspectHere{}).PkgPath()
		for typ := range given {
			if typ == nil || typ.PkgPath() == "" {
				continue
			}
			name := typ.Name()
			i := gnarkspectStrings.IndexByte(name, '[')
			switch {
			case i < 0 && gnarkspectInTests[typ]:
				result.GivenInTests = append(result.GivenInTests, name)
{{if .Tested}}			case i < 0 && gnarkspectTested.` + exportedInTests + `[typ]:
				result.GivenInTested = append(result.GivenInTested, name)
{{end}}			case i >= 0 && typ.PkgPath() == here:
				result.GivenGeneric = append(result.GivenGeneric, name[:i])
			case i >= 0:
				result.GivenOf = append(result.GivenOf, gnarkspectGivenType{typ.PkgPath(), name[:i]})
			}
		}
		result.Given = append(result.Given, labels...)
		gnarkspectSort.Strings(result.Given)
		gnarkspectSort.Strings(result.GivenInTests)
{{if .Tested}}		gnarkspectSort.Strings(result.GivenInTested)
{{end}}		gnarkspectSort.Strings(result.GivenGeneric)
		gnarkspectSort.Slice(result.GivenOf, func(i, j int) bool {
			a, b := result.GivenOf[i], result.GivenOf[j]
			return a.Package < b.Package || (a.Package == b.Package && a.Name < b.Name)
		})
		kept := circuits[:0]
		for _, c := range circuits {
			if _, named := listed[c.label]; !named && !given[gnarkspectTypeOf(c.circuit())] {
				kept = append(kept, c)
			}
		}
		circuits = kept
		gnarkspectSort.Strings(labels)
		for _, label := range labels {
			// The report is read by the line, and so is the allow file.
			if label == "" || label != gnarkspectStrings.TrimSpace(label) || gnarkspectStrings.ContainsAny(label, "\r\n") {
				result.Errors = append(result.Errors, gnarkspectFmt.Sprintf("` + circuitsFunc + `: %q cannot be the name of a circuit: a name is one line, with no space at either end", label))
				continue
			}
			c := listed[label]
			circuits = append(circuits, gnarkspectCircuit{label, "` + sizeInListed + `", func() frontend.Circuit { return c }})
		}
		gnarkspectSort.Slice(circuits, func(i, j int) bool { return circuits[i].label < circuits[j].label })
	}
{{end}}
	for _, c := range circuits {
		check(c.label, c.sizing, c.circuit)
	}
	// An entry about a circuit that was not there goes back as well.
	for label, entries := range allowed {
		if !checked[label] {
			for _, a := range entries {
				result.Stale = append(result.Stale, gnarkspectStale{"circuit", a.id})
			}
		}
	}
	for label, entries := range allowedFree {
		if !checked[label] {
			for _, a := range entries {
				result.Stale = append(result.Stale, gnarkspectStale{"circuit", a.id})
			}
		}
	}
	for label, s := range skipped {
		if !checked[label] {
			result.Stale = append(result.Stale, gnarkspectStale{"circuit", s.id})
		}
	}
{{if .Mutate}}{{if not .Partial}}
	// A witness under a name no circuit has would go unused without a word,
	// and the circuit it was meant for would be reported as it is without one.
	var unknown []string
	for label := range witnesses {
		if !checked[label] {
			unknown = append(unknown, label)
		}
	}
	gnarkspectSort.Strings(unknown)
	for _, label := range unknown {
		result.Errors = append(result.Errors, gnarkspectFmt.Sprintf("` + witnessesFunc + `: %q is not the name of a circuit of the package; a key is the name a circuit is reported under, after \"== \"{{if .WitnessesOf}}. The package is {{.WitnessesOf}}_test: a witness for a circuit of package {{.WitnessesOf}} is given by a ` + witnessesFunc + ` declared in package {{.WitnessesOf}} itself{{end}}", label))
	}
{{end}}	for name := range moved {
		result.Outputs = append(result.Outputs, name)
	}
	gnarkspectSort.Strings(result.Outputs)
{{end}}
	// Written last, and in one piece: the file being there tells the command
	// that the test got this far.
	data, err := gnarkspectJSON.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	if err := gnarkspectOS.WriteFile({{printf "%q" .ResultFile}}, data, 0o644); err != nil {
		t.Fatal(err)
	}
}
{{range $i, $c := .Circuits}}
func gnarkspectExpr{{$i}}() frontend.Circuit { return gnarkspectCircuitOf({{$c.Expr}}) }
{{end}}
// gnarkspectReportOf turns a report into what the command is handed: the
// lines the library prints for it, its numbers, and its findings, the accepted
// ones among them.
func gnarkspectReportOf(report *gnarkspectLib.Report, c frontend.Circuit) *gnarkspectReport {
	r := &gnarkspectReport{
		Summary:      report.String(),
		Gnark:        report.Gnark,
		Shape:        report.Shape.String(),
		Constraints:  report.NbConstraints,
		Public:       report.NbPublic,
		Secret:       report.NbSecret,
		HintsChecked: report.HintsChecked,
		HintOutputs:  report.NbHintOutputs,
	}
	// The summary is the first line of what the library prints.
	if i := gnarkspectStrings.IndexByte(r.Summary, '\n'); i >= 0 {
		r.Summary = r.Summary[:i]
	}
	// The lines under it, and which of them a finding is on. A finding is
	// known by its wire.
	lineOf := map[int]int{}
	// The note the library has for a sparse system is a line as well, one no
	// finding is on. It goes where the library prints it: after the inputs,
	// which come first, and so in front of the first line about a hint.
	note := report.Note()
	addNote := func() {
		if note != "" {
			r.Lines, note = append(r.Lines, note), ""
		}
	}
{{if .Each}}	// Every finding has the line it is reported as alone, and the lines are
	// in the order the library has the findings in.
	for _, f := range report.Findings {
		if f.Check == gnarkspectLib.CheckUnusedHintOutput {
			addNote()
		}
{{if not .GnarkHints}}		// The findings about gnark's own hints are listed on request alone.
		if f.InGnark() {
			continue
		}
{{end}}		lineOf[f.Wire] = len(r.Lines)
		r.Lines = append(r.Lines, f.String())
	}
{{else}}	for _, line := range report.Lines() {
		if line.Findings[0].Check == gnarkspectLib.CheckUnusedHintOutput {
			addNote()
		}
{{if not .GnarkHints}}		// The lines about gnark's own hints are listed on request alone.
		if line.Findings[0].InGnark() {
			continue
		}
{{end}}		for _, f := range line.Findings {
			lineOf[f.Wire] = len(r.Lines)
		}
		r.Lines = append(r.Lines, line.Text)
	}
{{end}}	addNote()
	inputs := map[string]bool{}
	add := func(findings []gnarkspectLib.Finding, allowed bool) {
		for _, f := range findings {
			if f.InGnark() {
				if !allowed {
					r.UnusedInGnark++
				}
{{if not .GnarkHints}}				// Counted, and handed over on request alone: a circuit can have
				// them by the thousand.
				continue
{{end}}			}
			// An accepted finding is on no line.
			line, listed := lineOf[f.Wire]
			if !listed || allowed {
				line = -1
			}
			found := gnarkspectFinding{
				Check:   f.Check,
				Kind:    f.Kind.String(),
				Name:    f.Name,
				Key:     f.Key(),
				Wire:    f.Wire,
				Output:  f.Output,
				Line:    line,
				Allowed: allowed,
				InGnark: f.InGnark(),
			}
			if f.Check == gnarkspectLib.CheckUnconstrainedInput && f.Name != "" {
				inputs[f.Name] = true
			}
			r.Findings = append(r.Findings, found)
		}
	}
	add(report.Findings, false)
	add(report.Allowed, true)
	if len(inputs) > 0 {
		fields := gnarkspectFieldsOf(c, inputs)
		for i, f := range r.Findings {
			if f.Check == gnarkspectLib.CheckUnconstrainedInput {
				r.Findings[i].Fields = fields[f.Name]
			}
		}
	}
	return r
}

// gnarkspectFieldsOf returns, for each of the inputs named, the struct fields
// that lead from the circuit to it, which is what the command needs to say
// where the input is declared. An input is left out when the walk does not
// come by its name, or comes by it twice.
//
// It is called after Compile, like gnarkspectEmptySlices and for the same
// reason. Where an input is declared is an extra, so nothing that goes wrong
// here is an error: the finding is then reported without it.
func gnarkspectFieldsOf(c frontend.Circuit, inputs map[string]bool) (found map[string][]gnarkspectField) {
	defer func() {
		if recover() != nil {
			found = nil
		}
	}()
	w := &gnarkspectFieldWalk{
		variable: gnarkspectReflect.TypeOf((*frontend.Variable)(nil)).Elem(),
		inputs:   inputs,
		found:    map[string][]gnarkspectField{},
		twice:    map[string]bool{},
	}
	w.walk(gnarkspectReflect.ValueOf(c), 0)
	for name := range w.twice {
		delete(w.found, name)
	}
	return w.found
}

// gnarkspectFieldWalk goes through a circuit the way gnark's frontend/schema
// does when it names the inputs, and that code has not changed since v0.9.0:
//
//   - The name of an input is the names of the struct fields on the way to it,
//     and the indexes of the arrays and slices, joined with underscores.
//   - A field has the name in its gnark tag, if the tag has one that is made
//     of letters, digits and some punctuation, and its own name otherwise. A
//     field tagged "-" is passed over.
//   - An embedded struct adds no name, and its tag is not read.
//   - Pointers and interfaces are followed, maps are not.
//
// names is the name so far, and fields the struct fields so far.
type gnarkspectFieldWalk struct {
	variable gnarkspectReflect.Type
	inputs   map[string]bool
	found    map[string][]gnarkspectField
	twice    map[string]bool
	names    []string
	fields   []gnarkspectField
}

func (w *gnarkspectFieldWalk) walk(v gnarkspectReflect.Value, depth int) {
	// The bound is for a circuit that Define has tied into a loop.
	if depth > 100 || !v.IsValid() {
		return
	}
	switch v.Kind() {
	case gnarkspectReflect.Interface, gnarkspectReflect.Ptr:
		if v.Type() != w.variable {
			w.walk(v.Elem(), depth+1)
			return
		}
		name := gnarkspectStrings.Join(w.names, "_")
		if !w.inputs[name] {
			return
		}
		if _, ok := w.found[name]; ok {
			w.twice[name] = true
			return
		}
		w.found[name] = append([]gnarkspectField(nil), w.fields...)
	case gnarkspectReflect.Struct:
		t := v.Type()
		// A generic type has its type arguments in its name.
		typeName := t.Name()
		if i := gnarkspectStrings.IndexByte(typeName, '['); i >= 0 {
			typeName = typeName[:i]
		}
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			w.fields = append(w.fields, gnarkspectField{t.PkgPath(), typeName, f.Name})
			if f.Anonymous {
				w.walk(v.Field(i), depth+1)
			} else if tag, tagged := f.Tag.Lookup("gnark"); !tagged || tag != "-" {
				name := f.Name
				if i := gnarkspectStrings.IndexByte(tag, ','); i >= 0 {
					tag = tag[:i]
				}
				if gnarkspectValidName(tag) {
					name = tag
				}
				w.names = append(w.names, name)
				w.walk(v.Field(i), depth+1)
				w.names = w.names[:len(w.names)-1]
			}
			w.fields = w.fields[:len(w.fields)-1]
		}
	case gnarkspectReflect.Slice, gnarkspectReflect.Array:
		for i := 0; i < v.Len(); i++ {
			w.names = append(w.names, gnarkspectStrconv.Itoa(i))
			w.walk(v.Index(i), depth+1)
			w.names = w.names[:len(w.names)-1]
		}
	}
}

// gnarkspectValidName reports whether gnark takes the name in a tag.
func gnarkspectValidName(name string) bool {
	for _, c := range name {
		if !gnarkspectStrings.ContainsRune("!#$%&()*+-./:<=>?@[]^_{|}~ ", c) && !gnarkspectUnicode.IsLetter(c) && !gnarkspectUnicode.IsDigit(c) {
			return false
		}
	}
	return name != ""
}
{{if .Export}}
` + exportTemplate + `{{end}}{{if .Listed}}
// gnarkspectHere is a type of this package, for the path the package's types
// have in this binary.
type gnarkspectHere struct{}

// gnarkspectInTests are the types of this package that have their Define in
// a test file and are not generic. They are written here and not inside the
// test, where a variable of the test would stand in front of a type that has
// its name.
var gnarkspectInTests = map[gnarkspectReflect.Type]bool{
{{range .InTests}}	gnarkspectReflect.TypeOf((*{{.}})(nil)).Elem(): true,
{{end}}}

// gnarkspectListed calls the function the package gives its circuits with. It
// is the package's own code, and can panic like any other.
func gnarkspectListed() (listed map[string]frontend.Circuit, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = gnarkspectFmt.Errorf("` + circuitsFunc + `: panic: %v", r)
		}
	}()
	return ` + circuitsFunc + `(), nil
}
{{end}}{{if or .Listed .Mutate}}
// gnarkspectTypeOf returns the type of a circuit, without the pointer it is
// handed over by.
func gnarkspectTypeOf(c frontend.Circuit) gnarkspectReflect.Type {
	t := gnarkspectReflect.TypeOf(c)
	for t != nil && t.Kind() == gnarkspectReflect.Ptr {
		t = t.Elem()
	}
	return t
}
{{end}}{{if .Mutate}}
// gnarkspectWitnessed calls the function the package gives its witnesses
// with. It is the package's own code, and can panic like any other.
func gnarkspectWitnessed() (witnesses map[string][]frontend.Circuit, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = gnarkspectFmt.Errorf("` + witnessesFunc + `: panic: %v", r)
		}
	}()
	return ` + witnessesFunc + `(), nil
}

// gnarkspectSystem is a compiled system as the library reads it and as the
// library solves it. What frontend.Compile returns is both.
type gnarkspectSystem interface {
	gnarkspectLib.System
	gnarkspectLib.Solvable
}

// gnarkspectMutate solves a circuit with each of the witnesses the package
// gives for it, and with every replacement the library has for what the hints
// return. keys are the findings the allow file accepts, and found is told
// which of them a witness had. moved is told which of the names given with
// -output the circuit has. failed says that a witness could not be used.
func gnarkspectMutate(c frontend.Circuit, ccs gnarkspectSystem, assignments []frontend.Circuit, keys []string, found, moved map[string]bool) (results []*gnarkspectMutation, failed bool) {
	// A name given with -output goes for the circuits that have a public
	// input of that name. The command says so if none has.
	public := map[string]bool{}
	for _, name := range gnarkspectLib.PublicInputs(ccs) {
		public[name] = true
	}
	var outputs []string
	for _, name := range []string{ {{range .Outputs}}{{printf "%q" .}}, {{end}} } {
		if public[name] {
			outputs = append(outputs, name)
			moved[name] = true
		}
	}
	if len(assignments) == 0 {
		return []*gnarkspectMutation{ {Error: "` + witnessesFunc + ` has the name of the circuit and no witness under it"} }, true
	}
	for i, assignment := range assignments {
		m := &gnarkspectMutation{Witness: i + 1, Of: len(assignments)}
		results = append(results, m)
		report, err := gnarkspectSolved(c, ccs, assignment, outputs)
		if err != nil {
			m.Error, failed = err.Error(), true
			continue
		}
		unmatched := map[string]bool{}
		for _, key := range report.Allow(keys...) {
			unmatched[key] = true
		}
		for _, key := range keys {
			if !unmatched[key] {
				found[key] = true
			}
		}
		gnarkspectMutationOf(m, report)
	}
	return results, failed
}

// gnarkspectSolved makes a witness of the values the package gives for a
// circuit, and has the library solve the system with it and with every
// replacement. The values are the package's own, and gnark panics on some of
// those it cannot use.
func gnarkspectSolved(c frontend.Circuit, ccs gnarkspectSystem, assignment frontend.Circuit, outputs []string) (report *gnarkspectLib.MutationReport, err error) {
	defer func() {
		if r := recover(); r != nil {
			report, err = nil, gnarkspectFmt.Errorf("panic: %v", r)
		}
	}()
	if assignment == nil {
		return nil, gnarkspectErrors.New("the witness is nil")
	}
	// Values that fit a circuit of another type by their number alone would
	// be solved as if they were this circuit's.
	if got, want := gnarkspectTypeOf(assignment), gnarkspectTypeOf(c); got != want {
		return nil, gnarkspectFmt.Errorf("the witness is a %s, and the circuit is a %s", got, want)
	}
	w, err := frontend.NewWitness(assignment, gnarkspectECC.{{.Curve}}.ScalarField())
	if err != nil {
		return nil, gnarkspectFmt.Errorf("the values do not make a witness: %s", gnarkspectStrings.TrimSpace(err.Error()))
	}
	report, err = gnarkspectLib.MutateHints(ccs, w, gnarkspectLib.MutateOptions{GnarkHints: {{.GnarkHints}}, MaxRuns: {{.MaxRuns}}, Outputs: outputs})
	var missing *gnarkspectLib.MissingHintError
	switch {
	case gnarkspectErrors.As(err, &missing):
		// The library says how its caller gives it the function. Here the
		// caller is this test, and the package gives it another way.
		names := make([]string, len(missing.Hints))
		for i, name := range missing.Hints {
			names[i] = gnarkspectStrconv.Quote(name)
		}
		return nil, gnarkspectFmt.Errorf("the solver has no function for hint %s. Register it for the tests of the package, in a _test.go file: func init() { solver.RegisterHint(...) }", gnarkspectStrings.Join(names, ", "))
	case err != nil:
		return nil, gnarkspectErrors.New(gnarkspectStrings.TrimSpace(gnarkspectStrings.TrimPrefix(err.Error(), "gnarkspect: ")))
	}
	return report, nil
}

// gnarkspectFromConstraintsOf returns the numbers of the replacements made
// from the constraints that a report of the library, or what it has of a hint,
// has. It returns nil for a release of the library, given with -lib, that makes
// none and has no such numbers: such a release is run with what it knows.
func gnarkspectFromConstraintsOf(v interface{}) *gnarkspectFromConstraints {
	var n [3]int
	for i, name := range []string{"NbFromConstraints", "NbFromConstraintsTried", "NbConstraintsRefused"} {
		f := gnarkspectReflect.ValueOf(v).FieldByName(name)
		if !f.IsValid() {
			return nil
		}
		n[i] = int(f.Int())
	}
	return &gnarkspectFromConstraints{Mutations: n[0], Tried: n[1], Refused: n[2]}
}

// gnarkspectMutationOf turns what the library found with one witness into
// what the command is handed: the lines the library prints for it, its
// numbers, and its findings, the accepted ones among them.
func gnarkspectMutationOf(m *gnarkspectMutation, report *gnarkspectLib.MutationReport) {
	// The summary is the first line of what the library prints. It starts
	// with the gnark release, which the line above it in the report of the
	// circuit has already; in its place goes which witness this is.
	summary := report.String()
	if i := gnarkspectStrings.IndexByte(summary, '\n'); i >= 0 {
		summary = summary[:i]
	}
	version := report.Gnark
	if version == "" {
		version = "(unknown version)"
	}
	m.Summary = gnarkspectFmt.Sprintf("gnarkspect: witness %d of %d: %s", m.Witness, m.Of, gnarkspectStrings.TrimPrefix(summary, "gnarkspect: gnark "+version+", "))
	m.Calls, m.GnarkCalls, m.Unseen = report.NbCalls, report.NbGnarkCalls, report.NbUnseen
	m.GnarkHints, m.Outputs = report.GnarkHints, report.Outputs
	m.Mutations, m.Tried = report.NbMutations, report.NbTried
	m.Accepted, m.Rejected, m.Undecided = report.NbAccepted, report.NbRejected, report.NbUndecided
	m.PublicMutations, m.PublicTried, m.PublicUndecided = report.NbPublicMutations, report.NbPublicTried, report.NbPublicUndecided
	m.FromConstraints = gnarkspectFromConstraintsOf(*report)
	for _, h := range report.Hints {
		hint := gnarkspectHint{
			Hint:            h.Hint,
			InGnark:         h.InGnark(),
			Calls:           h.NbCalls,
			Outputs:         h.NbOutputs,
			CallsTried:      h.NbCallsTried,
			OutputsTried:    h.NbOutputsTried,
			Mutations:       h.NbMutations,
			Tried:           h.NbTried,
			Accepted:        h.NbAccepted,
			Rejected:        h.NbRejected,
			Undecided:       h.NbUndecided,
			PublicMutations: h.NbPublicMutations,
			PublicTried:     h.NbPublicTried,
			PublicUndecided: h.NbPublicUndecided,
			FromConstraints: gnarkspectFromConstraintsOf(h),
		}
		for _, n := range h.NotChecked {
			hint.NotChecked = append(hint.NotChecked, gnarkspectNotChecked{Reason: n.Reason, Calls: n.NbCalls, Mutations: n.NbMutations})
		}
		m.Hints = append(m.Hints, hint)
	}

	decimal := func(values []*gnarkspectBig.Int) []string {
		out := make([]string, len(values))
		for i, v := range values {
			out[i] = v.String()
		}
		return out
	}
	// line is the line the finding is on, and -1 for an accepted finding,
	// which is on none.
	add := func(f gnarkspectLib.FreeHintOutput, line int) {
		found := gnarkspectFree{
			Check:   f.Check,
			Hint:    f.Hint,
			Key:     f.Key(),
			Outputs: f.Outputs,
			Inputs:  decimal(f.Inputs),
			From:    decimal(f.From),
			To:      decimal(f.To),
			Calls:   f.Calls,
			Public:  f.Public,
			Line:    line,
			Allowed: line < 0,
			InGnark: f.InGnark(),
		}
		if f.Public != "" {
			found.PublicFrom, found.PublicTo = f.PublicFrom.String(), f.PublicTo.String()
		}
		m.Findings = append(m.Findings, found)
	}
	// The hints of gnark's own are replaced on request alone, so a finding
	// about one of them is one that was asked for, and is listed.
{{if .Each}}	for _, f := range report.Findings {
		add(f, len(m.Lines))
		m.Lines = append(m.Lines, f.String())
	}
{{else}}	for _, line := range report.Lines() {
		for _, f := range line.Findings {
			add(f, len(m.Lines))
		}
		m.Lines = append(m.Lines, line.Text)
	}
{{end}}	for _, f := range report.Allowed {
		add(f, -1)
	}
}
{{end}}
// gnarkspectCircuitOf makes a circuit of what the expression for one gives.
// That is a frontend.Circuit, or the circuit itself where it is a pointer to
// it that has the Define: a Transfer, not a *Transfer, which is then checked
// through a pointer to a copy. Either may come with an error, the way a
// function that sets a circuit up returns it.
//
// An error that is not nil is a panic, and so is anything else the
// expression gives. The caller reports a panic as the reason the circuit
// could not be checked.
func gnarkspectCircuitOf(values ...interface{}) frontend.Circuit {
	if len(values) == 2 {
		switch err := values[1].(type) {
		case nil:
		case error:
			panic(gnarkspectFmt.Sprintf("the expression gives an error: %v", err))
		default:
			panic(gnarkspectFmt.Sprintf("the expression gives two values, and the second is of type %T, not an error", err))
		}
		values = values[:1]
	}
	if len(values) != 1 {
		panic(gnarkspectFmt.Sprintf("the expression gives %d values, not a circuit", len(values)))
	}
	if values[0] == nil {
		return nil
	}
	if v := gnarkspectReflect.ValueOf(values[0]); v.Kind() != gnarkspectReflect.Ptr {
		p := gnarkspectReflect.New(v.Type())
		p.Elem().Set(v)
		if c, ok := p.Interface().(frontend.Circuit); ok {
			return c
		}
	}
	if c, ok := values[0].(frontend.Circuit); ok {
		return c
	}
	panic(gnarkspectFmt.Sprintf("the expression gives a value of type %T, which is not a frontend.Circuit", values[0]))
}

// gnarkspectEmptySlice is a slice of a circuit that nobody sized: where it is
// in the circuit, and its type.
type gnarkspectEmptySlice struct{ path, typ string }

// gnarkspectEmptyErrors is what the report says about the empty slices of a
// circuit: one line for each type of slice, with where the slices of that
// type are, and then what the caller has to add.
func gnarkspectEmptyErrors(c frontend.Circuit, then string) (lines []string) {
	var empty []gnarkspectEmptySlice
	gnarkspectEmptySlices(gnarkspectReflect.ValueOf(c), "", 0, &empty)
	var types []string
	paths := map[string][]string{}
	for _, e := range empty {
		if _, seen := paths[e.typ]; !seen {
			types = append(types, e.typ)
		}
		paths[e.typ] = append(paths[e.typ], e.path)
	}
	for _, typ := range types {
		lines = append(lines, gnarkspectFmt.Sprintf("%s: empty %s. %s", gnarkspectStrings.Join(paths[typ], ", "), typ, then))
	}
	return lines
}

// gnarkspectEmptySlices collects the slices of a circuit that nobody sized and
// that would hold inputs if somebody had: a []frontend.Variable, and a slice
// of anything that has a variable in it, a []Leaf or a
// [][]frontend.Variable. gnark compiles such a circuit without complaint and
// declares no input for the slice.
//
// Nobody sized a slice that is nil, which is what the zero value of a circuit
// has there. A slice that was made with no element is taken to be meant:
// gnark's placeholders for a proof and for a verifying key make their slices
// that way when the circuit that is proved has no commitment.
//
// A field tagged gnark:"-" is passed over, as gnark passes over it: nothing
// under it is an input, and gnark sizes nothing there. A circuit holds a
// verifying key it is built around that way, and the limbs of the key's
// elements are still empty after Compile.
func gnarkspectEmptySlices(v gnarkspectReflect.Value, path string, depth int, found *[]gnarkspectEmptySlice) {
	if depth > 32 {
		return
	}
	switch v.Kind() {
	case gnarkspectReflect.Ptr:
		if !v.IsNil() {
			gnarkspectEmptySlices(v.Elem(), path, depth+1, found)
		}
	case gnarkspectReflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			f := v.Type().Field(i)
			if f.PkgPath != "" {
				continue // unexported: gnark does not look at it either
			}
			if f.Tag.Get("gnark") == "-" {
				continue // left out of the circuit
			}
			name := f.Name
			if path != "" {
				name = path + "." + name
			}
			gnarkspectEmptySlices(v.Field(i), name, depth+1, found)
		}
	case gnarkspectReflect.Slice, gnarkspectReflect.Array:
		if v.Kind() == gnarkspectReflect.Slice && v.IsNil() {
			if gnarkspectHoldsVariable(v.Type().Elem(), map[gnarkspectReflect.Type]bool{}) {
				*found = append(*found, gnarkspectEmptySlice{path, v.Type().String()})
			}
			return
		}
		// Nothing is looked for in an interface, and a slice of variables
		// can be a long one.
		if v.Type().Elem().Kind() == gnarkspectReflect.Interface {
			return
		}
		for i := 0; i < v.Len(); i++ {
			gnarkspectEmptySlices(v.Index(i), gnarkspectFmt.Sprintf("%s[%d]", path, i), depth+1, found)
		}
	}
}

// gnarkspectHoldsVariable reports whether a value of the type can have a
// frontend.Variable in it where gnark looks for one: in an exported field
// that is not tagged gnark:"-", in an element, or behind a pointer. What an
// interface other than frontend.Variable holds does not show in its type, and
// it is taken to hold none.
//
// seen is the types that were looked at, for a type that leads back to itself.
func gnarkspectHoldsVariable(t gnarkspectReflect.Type, seen map[gnarkspectReflect.Type]bool) bool {
	if t == gnarkspectReflect.TypeOf([]frontend.Variable(nil)).Elem() {
		return true
	}
	if seen[t] {
		return false
	}
	seen[t] = true
	switch t.Kind() {
	case gnarkspectReflect.Ptr, gnarkspectReflect.Slice:
		return gnarkspectHoldsVariable(t.Elem(), seen)
	case gnarkspectReflect.Array:
		return t.Len() > 0 && gnarkspectHoldsVariable(t.Elem(), seen)
	case gnarkspectReflect.Struct:
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			if f.PkgPath == "" && f.Tag.Get("gnark") != "-" && gnarkspectHoldsVariable(f.Type, seen) {
				return true
			}
		}
	}
	return false
}
`))

// renderExport makes the file of a package that has no generated test of its
// own in the run and whose external test package gives circuits: it says
// which types of the package have their Define in a test file.
func renderExport(d testData) ([]byte, error) {
	var buf bytes.Buffer
	if err := exportFile.Execute(&buf, d); err != nil {
		return nil, err
	}
	src, err := format.Source(buf.Bytes())
	if err != nil {
		return nil, fmt.Errorf("generated file does not parse: %v", err)
	}
	return src, nil
}

func renderTest(d testData) ([]byte, error) {
	var buf bytes.Buffer
	if err := testTemplate.Execute(&buf, d); err != nil {
		return nil, err
	}
	src, err := format.Source(buf.Bytes())
	if err != nil {
		return nil, fmt.Errorf("generated test does not parse: %v", err)
	}
	return src, nil
}

// prepareModfile copies the module's go.mod and go.sum into dir, adds
// gnarkspect to the copy and returns the copy's path.
func prepareModfile(g *goTool, dir, gomod, lib string) (string, error) {
	modfile := filepath.Join(dir, "go.mod")
	if err := copyFile(gomod, modfile); err != nil {
		return "", err
	}
	// The go command takes the name of the go.sum that goes with -modfile
	// from the name of the modfile.
	sum := strings.TrimSuffix(gomod, ".mod") + ".sum"
	if err := copyFile(sum, filepath.Join(dir, "go.sum")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}

	libDir, libVersion := locateLib(lib)
	switch {
	case libDir != "":
		if out, err := g.run(nil, "mod", "edit",
			"-require="+libModule+"@"+placeholderVersion,
			"-replace="+libModule+"="+libDir,
			modfile); err != nil {
			return "", fmt.Errorf("go mod edit: %v\n%s", err, out.all())
		}
	case libVersion != "":
		if out, err := g.run(nil, "get", "-modfile="+modfile, libModule+"@"+libVersion); err != nil {
			return "", fmt.Errorf("go get %s@%s: %v\n%s", libModule, libVersion, err, out.all())
		}
	default:
		return "", errors.New("cannot tell which gnarkspect this command was built from; pass -lib with a directory or a version")
	}
	return modfile, nil
}

// olderGnark reports whether version, as gnarkVersion returns it, is a gnark
// before minGnark: an earlier release, a commit before it, or a release
// candidate of it. It says no when it cannot tell. A gnark that is replaced,
// by a fork or by a directory, is whatever the replacement makes it, and that
// is left for the go command to settle.
func olderGnark(version string) bool {
	got, pre, ok := releaseOf(version)
	if !ok {
		return false
	}
	oldest, _, _ := releaseOf(minGnark)
	for i := range got {
		if got[i] != oldest[i] {
			return got[i] < oldest[i]
		}
	}
	return pre
}

// releaseOf takes a module version apart: the three numbers of vX.Y.Z, and
// whether anything follows them after a hyphen, which makes it a version
// before that release.
func releaseOf(version string) (numbers [3]int, pre, ok bool) {
	if !strings.HasPrefix(version, "v") || strings.Contains(version, " ") {
		return numbers, false, false
	}
	rest := version[1:]
	if i := strings.IndexAny(rest, "-+"); i >= 0 {
		pre = rest[i] == '-'
		rest = rest[:i]
	}
	parts := strings.Split(rest, ".")
	if len(parts) != 3 {
		return numbers, false, false
	}
	for i, part := range parts {
		n, err := strconv.Atoi(part)
		if err != nil || n < 0 {
			return numbers, false, false
		}
		numbers[i] = n
	}
	return numbers, pre, true
}

// gnarkVersion returns the gnark the module resolves to, with what it is
// replaced by if it is. An empty modfile means the module's own go.mod.
func gnarkVersion(g *goTool, modfile string) (string, error) {
	args := []string{"list", "-m", "-f", "{{.Version}}{{with .Replace}} => {{.Path}} {{.Version}}{{end}}"}
	if modfile != "" {
		args = append(args, "-modfile="+modfile, "-mod=mod")
	}
	out, err := g.run(nil, append(args, gnarkModule)...)
	if err != nil {
		return "", fmt.Errorf("go list -m %s: %v\n%s", gnarkModule, err, out.all())
	}
	return strings.TrimSpace(out.stdout), nil
}

// locateLib says where the gnarkspect library is to come from: a directory,
// or failing that a version to download.
//
// The default is the source this command was built from, which is on disk
// both in a checkout and in the module cache, where `go run pkg@version` and
// `go install pkg@version` build from. Using it means the library and the
// command are the same code, and nothing is downloaded. A binary built with
// -trimpath does not know where its source was, and falls back to its version.
func locateLib(flagValue string) (dir, version string) {
	if flagValue != "" {
		if abs, err := filepath.Abs(flagValue); err == nil && isLibModule(abs) {
			return abs, ""
		}
		return "", flagValue
	}
	if _, file, _, ok := runtime.Caller(0); ok {
		// file is <module root>/cmd/gnarkspect/main.go
		root := filepath.Dir(filepath.Dir(filepath.Dir(file)))
		if isLibModule(root) {
			return root, ""
		}
	}
	if info, ok := debug.ReadBuildInfo(); ok {
		v := info.Main.Version
		// "(devel)" and versions marked +dirty name nothing that can be fetched.
		if info.Main.Path == libModule && strings.HasPrefix(v, "v") && !strings.Contains(v, "+") {
			return "", v
		}
	}
	return "", ""
}

func isLibModule(dir string) bool {
	data, err := os.ReadFile(filepath.Join(dir, "go.mod"))
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] == "module" {
			return fields[1] == libModule
		}
	}
	return false
}

func copyFile(from, to string) error {
	data, err := os.ReadFile(from)
	if err != nil {
		return err
	}
	return os.WriteFile(to, data, 0o644)
}

// goTool runs the go command in the current directory, which is inside the
// module being checked, so the toolchain that module asks for is the one used.
type goTool struct {
	stderr  io.Writer
	verbose bool
}

// output is what a go command printed. The two streams are kept apart because
// the go command reports its downloads on stderr, in the middle of anything.
type output struct {
	stdout, stderr string
}

// all is for showing to a person.
func (o output) all() string { return o.stdout + o.stderr }

func (g *goTool) run(env []string, args ...string) (output, error) {
	return g.runIn("", env, args...)
}

// runIn runs the go command in dir, or in the current directory when dir is
// empty.
func (g *goTool) runIn(dir string, env []string, args ...string) (output, error) {
	if g.verbose {
		fmt.Fprintf(g.stderr, "%s go %s\n", strings.Join(env, " "), strings.Join(args, " "))
	}
	cmd := exec.Command("go", args...)
	cmd.Dir = dir
	// -modfile cannot be combined with a workspace. A module that only builds
	// inside its workspace will fail here, with the go command's own message.
	cmd.Env = append(append(os.Environ(), "GOWORK=off"), env...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	return output{stdout.String(), stderr.String()}, err
}

// listedPackage is the part of `go list -json` this command reads.
type listedPackage struct {
	Dir          string
	ImportPath   string
	Name         string
	GoFiles      []string
	CgoFiles     []string // the ones that import "C"
	TestGoFiles  []string // of the package itself
	XTestGoFiles []string // of its external test package
	// The files the go command could not read or whose package clause or
	// imports it refuses. One that it could read is among the other files
	// as well.
	InvalidGoFiles []string
	Module         *struct {
		Path  string
		Main  bool
		GoMod string
	}

	// What the go command says of a package it could not load: Incomplete
	// that the package or one it imports has an error, and the other two
	// which errors.
	Incomplete bool
	Error      *loadError
	DepsErrors []*loadError

	// unparsed says that passedOver could not parse a file of the package
	// itself, and unparsedExternal one of its external test package, so the
	// types it found there are not all that one may have.
	unparsed, unparsedExternal bool

	// notLoaded is the line the report has for a package that the run does
	// not check, because the go command could not load it. It is empty for
	// every package of a listing that did not fail; see listPackages.
	notLoaded string

	// tests is set in the external test package of a package, as
	// externalTest makes it, and is the package it tests.
	tests *listedPackage

	// external is what externalTest made of this package, kept so that the
	// run has one of it.
	external *listedPackage
}

// externalTest returns the external test package of p, the files of p's
// directory that say "package name_test", as a package of its own, or nil
// when p has no such file.
//
// The go command compiles those files as another package, which sees p from
// outside. Its types have p's import path with _test after it in the test
// binary, and that is also the path a directory of that name has, whose
// package is another one. The run therefore names it the way the go command
// does where it has to tell the two apart (go list -test, the head of a
// compiler error): "path_test [path.test]"; see externalPath. That is no
// import path, so no package the go command lists has it, and it is the
// name the package has in the report, in an allow file and in a document.
//
// Every file of it is a test file, so what goes for the test files of a
// package goes for all of it: its types are passed over until its own
// GnarkspectCircuits accounts for them or -external-circuit names one.
func externalTest(p *listedPackage) *listedPackage {
	if p.external == nil && len(p.XTestGoFiles) > 0 && p.tests == nil {
		p.external = &listedPackage{
			Dir:         p.Dir,
			ImportPath:  externalPath(p.ImportPath),
			Name:        p.Name + "_test",
			TestGoFiles: p.XTestGoFiles,
			Module:      p.Module,
			tests:       p,
		}
	}
	return p.external
}

// externalPath is the name a run has for the external test package of the
// package at an import path.
func externalPath(path string) string {
	return path + "_test [" + path + ".test]"
}

// loadError is an error of the go command about a package: where, when it
// has a place, and what.
type loadError struct{ Pos, Err string }

// listPackages resolves the patterns to packages, which all have to be in the
// module the command is run in: its go.mod is the one that gets copied.
//
// When the go command fails the listing, it is asked again for every package
// with the errors it has (-e). A package counts as loaded when the go command
// found no error in it or in a package it imports: a circuit is not checked
// against half a build. Each of the others gets the line a report has for it
// (notLoaded), and the run goes on with the ones that loaded. The go
// command's own errors are printed here and now. The listing is an error,
// with those errors, when there is nothing to go on with: the go command
// fails again, no package of the module loaded, or it blames no package.
func (g *goTool) listPackages(patterns []string) ([]*listedPackage, error) {
	named := strings.Join(patterns, " ")
	out, err := g.run(nil, append([]string{"list", "-json"}, patterns...)...)
	if err != nil {
		// Why a package did not load is on the go command's standard error.
		// Its standard output is the JSON of the packages it did list,
		// hundreds of lines for each, and is not shown.
		stopped := fmt.Errorf("go list %s: %v\n%s", named, err, out.stderr)
		again, err := g.run(nil, append([]string{"list", "-e", "-json"}, patterns...)...)
		if err != nil {
			return nil, stopped
		}
		listed, err := decodeListing(again.stdout)
		if err != nil {
			return nil, stopped
		}
		loaded, broken := 0, 0
		for _, p := range listed {
			switch {
			case p.Incomplete:
				p.notLoaded = "not checked: the go command could not load the package or one it imports: " + p.loadErrors()
				broken++
			case p.Module != nil && p.Module.Main:
				loaded++
			}
		}
		if loaded == 0 || broken == 0 {
			return nil, stopped
		}
		fmt.Fprintf(g.stderr, "gnarkspect: %s\n", strings.TrimSuffix(stopped.Error(), "\n"))
		return inModule(listed)
	}
	listed, err := decodeListing(out.stdout)
	if err != nil {
		return nil, fmt.Errorf("go list %s: %v", named, err)
	}
	if listed, err = inModule(listed); err != nil {
		return nil, err
	}
	if len(listed) == 0 {
		return nil, fmt.Errorf("%s matches no packages\n%s", named, out.stderr)
	}
	return listed, nil
}

// decodeListing reads what `go list -json` printed.
func decodeListing(listing string) ([]*listedPackage, error) {
	var listed []*listedPackage
	dec := json.NewDecoder(strings.NewReader(listing))
	for {
		p := &listedPackage{}
		if err := dec.Decode(p); err == io.EOF {
			return listed, nil
		} else if err != nil {
			return nil, err
		}
		listed = append(listed, p)
	}
}

// inModule returns the packages as they are, or the error that one of those
// to check is not of the module the command is run in.
func inModule(listed []*listedPackage) ([]*listedPackage, error) {
	for _, p := range listed {
		if p.notLoaded == "" && (p.Module == nil || !p.Module.Main || p.Module.GoMod == "") {
			return nil, fmt.Errorf("%s is not in the module of the current directory", p.ImportPath)
		}
	}
	return listed, nil
}

// loadErrors is the go command's reason for not loading the package, on one
// line: the first of its errors and how many others there are. The error of
// the package itself comes before those of what it imports, which are taken
// in the order of their text: the go command gives them in an order that
// changes from run to run.
func (p *listedPackage) loadErrors() string {
	text := func(e *loadError) string {
		reason := e.Err
		if e.Pos != "" {
			reason = e.Pos + ": " + reason
		}
		// An error of the go command can be of several lines, and a line of
		// a report that is none of its kinds is not one an allow file reads.
		return strings.Join(strings.Fields(reason), " ")
	}
	var reasons []string
	for _, e := range p.DepsErrors {
		reasons = append(reasons, text(e))
	}
	sort.Strings(reasons)
	if p.Error != nil {
		reasons = append([]string{text(p.Error)}, reasons...)
	}
	var distinct []string
	seen := map[string]bool{}
	for _, reason := range reasons {
		if !seen[reason] {
			seen[reason] = true
			distinct = append(distinct, reason)
		}
	}
	switch len(distinct) {
	case 0:
		return "it gave no reason"
	case 1:
		return distinct[0]
	}
	return fmt.Sprintf("%s (and %d more)", distinct[0], len(distinct)-1)
}

// notLoadedLine is the last line of standard error in a run that did not
// check every package it was given: how many the go command could not load,
// and which. named is the patterns of the run.
func notLoadedLine(listed []*listedPackage, named string) string {
	var paths []string
	for _, p := range listed {
		if p.notLoaded != "" {
			paths = append(paths, p.ImportPath)
		}
	}
	if len(paths) == 0 {
		return ""
	}
	return fmt.Sprintf("not checked: %d of the %d packages matching %s did not load: %s", len(paths), len(listed), named, strings.Join(paths, " "))
}

// namedPackage is what the go command says about an import path: the name of
// the package there, or why the module cannot import it as it is.
type namedPackage struct {
	name, err string
}

// packageNames asks the go command about the packages at the import paths,
// in the module as it is: its go.mod is the one read, and nothing is added
// to it. A path the go command says nothing about is not in the result.
func (g *goTool) packageNames(paths []string) (map[string]namedPackage, error) {
	named := map[string]namedPackage{}
	if len(paths) == 0 {
		return named, nil
	}
	// -find leaves out what the packages import in their turn, and -e has a
	// package that cannot be loaded listed with its error, which is quoted
	// here because it can be of several lines.
	const format = "{{.ImportPath}}\t{{.Name}}\t{{with .Error}}{{printf \"%q\" .Err}}{{end}}"
	out, err := g.run(nil, append([]string{"list", "-e", "-find", "-f", format}, paths...)...)
	if err != nil {
		return nil, fmt.Errorf("go list %s: %v\n%s", strings.Join(paths, " "), err, out.all())
	}
	for _, line := range strings.Split(out.stdout, "\n") {
		fields := strings.SplitN(line, "\t", 3)
		if len(fields) != 3 {
			continue
		}
		p := namedPackage{name: fields[1]}
		if reason, err := strconv.Unquote(fields[2]); err == nil {
			p.name, p.err = "", reason
		}
		named[fields[0]] = p
	}
	return named, nil
}
