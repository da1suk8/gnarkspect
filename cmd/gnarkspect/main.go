// Command gnarkspect checks the circuits of Go packages and leaves the module
// they are in untouched.
//
// Run it from inside the module that defines the circuits:
//
//	gnarkspect [flags] [packages]
//
// The packages default to ./..., every package below the current directory.
// In each, every type that has a Define(frontend.API) error method is compiled
// from its zero value and checked; a package without such a type is passed
// over. -circuit names the circuits of one package instead, each by its type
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
// they are, and of circuits to leave out; see allow.go.
//
// A report of more than one circuit ends with a line that counts them. The
// line of an unconstrained input starts with the file and the line the input
// is declared at, where that could be found; see position.go. Findings that
// belong together share a line: the inputs whose names differ only in an
// index, and the calls of a hint that leave the same outputs unused. -each
// prints every finding on a line of its own. The report of a sparse system
// with an unconstrained public input has one line more, which starts with
// "note: " and says what that finding means under PLONK. -json prints one JSON
// document in place of the report; see result.go.
//
// The exit status is 0 when no input is unconstrained, 1 when one is, and 2
// when a circuit could not be checked or the allow file has an entry that
// matches nothing.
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
	imports  []importFlag // what a name stands for in the -circuit expressions
	builder  string
	curve    string
	lib      string
	verbose  bool
	patterns []string

	allow      string // file of accepted findings
	gnarkHints bool   // list the unused outputs of gnark's own hints
	each       bool   // print every finding on a line of its own
	json       bool   // print one JSON document, not the report
}

func parseFlags(args []string, stderr io.Writer) (*options, error) {
	o := &options{}
	fs := flag.NewFlagSet("gnarkspect", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprint(stderr, "usage: gnarkspect [flags] [packages]\n\n"+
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
		"Default: every type with a Define(frontend.API) error method, and what\n"+
		circuitsFunc+" returns.",
		func(s string) error {
			o.circuits = append(o.circuits, s)
			return nil
		})
	var imports []string
	fs.Func("import", "package a -circuit expression names, as `[name=]path`: the name stands for\n"+
		"the package at that import path, and is the package's own when none is\n"+
		"given. For a name that no file of the package imports a package under, or\n"+
		"that its files import more than one under. The package has to be one the\n"+
		"module can import as it is. May be repeated.",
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
		"An entry that matches nothing is an error.")
	fs.BoolVar(&o.gnarkHints, "gnark-hints", false, "list the unused outputs of gnark's own hints as well. By default they are\n"+
		"only counted: nothing in the circuit can be changed about them.")
	fs.BoolVar(&o.each, "each", false, "print every finding on a line of its own. By default the inputs whose names\n"+
		"differ only in an index share a line, and so do the calls of a hint that\n"+
		"leave the same outputs unused.")
	fs.BoolVar(&o.json, "json", false, "print one JSON document in place of the report: every package and circuit,\n"+
		"with the numbers of its summary line, its findings and the exit status.")
	fs.StringVar(&o.lib, "lib", "", "gnarkspect to check with: a directory or a version.\nDefault: the one this command was built from.")
	fs.BoolVar(&o.verbose, "x", false, "print the go commands as they are run")
	if err := fs.Parse(args); err != nil {
		return nil, err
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
	if len(o.imports) > 0 && len(o.circuits) == 0 {
		return nil, fmt.Errorf("-import %s says what a name stands for in a -circuit expression, and there is no -circuit", o.imports[0].arg)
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

	// imports holds the packages the -circuit expressions name, for the
	// generated test to import under the names the expressions use.
	imports []importSpec

	// allowed holds the findings the allow file accepts in this package, by
	// the name of the circuit they are about.
	allowed map[string][]allowedFinding

	// skipped holds the circuits the allow file leaves out of this package,
	// by name.
	skipped map[string]skippedCircuit

	testFile   string // the generated test, in the temporary directory
	shownAs    string // the name the go command sees it under, in the package
	resultFile string // what the test writes for the command to print
}

// tally counts the circuits of a run, for the line that ends a report of more
// than one. A circuit that could not be checked is one the report has an
// "error: " line for, and so is a circuit a package's GnarkspectCircuits
// failed to give.
type tally struct {
	packages int
	circuits int // named in the report, the skipped ones included
	inputs   int // with an unconstrained input
	hints    int // with an unused output of a hint that is not gnark's own
	errors   int // could not be checked
	skipped  int
}

// add counts the circuits of one more package.
func (n *tally) add(pkg tally) {
	n.circuits += pkg.circuits
	n.inputs += pkg.inputs
	n.hints += pkg.hints
	n.errors += pkg.errors
	n.skipped += pkg.skipped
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
	return s
}

const generatedName = "gnarkspect_generated_test.go"

// check does the work of one invocation. An error means the run did not get
// as far as a report for every package; otherwise the returned exit status
// says what the reports contain.
func check(o *options, stdout, stderr io.Writer) (int, error) {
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

	pkgs, err := g.listPackages(o.patterns)
	if err != nil {
		return 0, err
	}
	targets, err := chooseTargets(pkgs, o)
	if err != nil {
		return 0, err
	}
	if len(o.circuits) > 0 {
		// The circuits are those of one package, as chooseTargets has seen to.
		if targets[0].imports, err = expressionImports(g, targets[0], o.imports); err != nil {
			return 0, err
		}
	}
	assignAllowed(allowed, pkgs, targets)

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
	for i, t := range targets {
		dir := filepath.Join(tmp, fmt.Sprintf("pkg%d", i))
		if err := os.Mkdir(dir, 0o755); err != nil {
			return 0, err
		}
		t.testFile = filepath.Join(dir, generatedName)
		t.resultFile = filepath.Join(dir, "result.json")
		t.shownAs = filepath.Join(t.pkg.Dir, generatedName)
		if _, err := os.Stat(t.shownAs); err == nil {
			return 0, fmt.Errorf("%s exists; gnarkspect needs that name for the test it generates", t.shownAs)
		}
		sizing := sizeInFunc
		if len(o.circuits) > 0 {
			sizing = sizeInFlag
		}
		src, err := renderTest(testData{
			Package:    t.pkg.Name,
			Curve:      curve,
			Builder:    o.builder,
			Circuits:   t.circuits,
			Imports:    t.imports,
			Sizing:     sizing,
			Listed:     t.listed,
			Allowed:    t.sortedAllowed(),
			Skipped:    t.sortedSkipped(),
			GnarkHints: o.gnarkHints,
			Each:       o.each,
			ResultFile: t.resultFile,
		})
		if err != nil {
			return 0, err
		}
		if err := os.WriteFile(t.testFile, src, 0o644); err != nil {
			return 0, err
		}
		replace[t.shownAs] = t.testFile
		importPaths = append(importPaths, t.pkg.ImportPath)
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
	out, testErr := g.run(nil, concat([]string{"test"}, goFlags,
		[]string{"-vet=off", "-count=1", "-timeout=0", "-run=^" + testName + "$"}, importPaths)...)

	src := newSources(pkgs)
	code := exitClean
	total := tally{packages: len(targets)}
	doc := &jsonReport{Packages: []jsonPackage{}}
	var notRun []string
	for _, t := range targets {
		res, err := readResult(t.resultFile)
		switch {
		case errors.Is(err, os.ErrNotExist):
			// The test never got to its last line: it did not build, or it died.
			res = &packageResult{Errors: []string{"the generated test did not run"}}
			notRun = append(notRun, t.pkg.ImportPath)
		case err != nil:
			return 0, fmt.Errorf("the generated test of %s left a result that cannot be read: %v", t.pkg.ImportPath, err)
		}
		res.locate(src)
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
			case len(o.circuits) == 0:
				// With -circuit the run is of a part of the package, and the
				// circuits it does not name are not missed.
				e.stale = fmt.Sprintf("%s has no circuit %s", e.pkg, e.circuit)
			}
		}
		n := res.tally()
		total.add(n)
		switch {
		case n.errors > 0:
			code = exitError
		case n.inputs > 0 && code == exitClean:
			code = exitFindings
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
		if len(o.circuits) > 0 {
			hint = "\nA -circuit expression is compiled inside the package and has to give a frontend.Circuit there."
		} else if strings.Contains(shown, circuitsFunc) {
			hint = "\n" + circuitsFunc + " has to be declared as " + circuitsDecl + "."
		}
		return 0, fmt.Errorf("go test: %v, in %s%s", testErr, strings.Join(notRun, ", "), hint)
	}
	// One circuit needs no counting. The line starts like the summary of a
	// circuit, so a report that is saved as an allow file still reads as one.
	if total.circuits > 1 && !o.json {
		fmt.Fprintln(stdout, total)
	}
	// An entry that stands for nothing is an error and not a note: left in
	// the file, it would hide the finding the day it comes back.
	for _, e := range allowed {
		if e.stale != "" {
			message := e.stale + "; delete the line"
			fmt.Fprintf(stderr, "%s:%d: %s\n", o.allow, e.line, message)
			doc.Stale = append(doc.Stale, jsonStale{File: o.allow, Line: e.line, Message: message})
			code = exitError
		}
	}
	return code, finish(code)
}

// chooseTargets decides what to check in which package. With -circuit it is
// those circuits, in the one package named. Without, it is every circuit type
// of every package that has one, and the circuits of every package that gives
// its own; the others are passed over, so that ./... can be pointed at a whole
// module.
func chooseTargets(pkgs []*listedPackage, o *options) ([]*target, error) {
	if len(o.circuits) > 0 {
		if len(pkgs) != 1 {
			return nil, fmt.Errorf("-circuit names circuits of one package, and %s matches %d", strings.Join(o.patterns, " "), len(pkgs))
		}
		t := &target{pkg: pkgs[0]}
		for _, s := range o.circuits {
			c, err := newCircuit(s)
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
		if len(names) == 0 && !listed {
			continue
		}
		t := &target{pkg: p, listed: listed}
		for _, name := range names {
			c, err := newCircuit(name)
			if err != nil {
				return nil, err
			}
			t.circuits = append(t.circuits, c)
		}
		targets = append(targets, t)
	}
	if len(targets) == 0 {
		where := pkgs[0].ImportPath
		if len(pkgs) > 1 {
			where = fmt.Sprintf("the %d packages matching %s", len(pkgs), strings.Join(o.patterns, " "))
		}
		return nil, fmt.Errorf("no type in %s has a Define(frontend.API) error method; a circuit defined in a _test.go file has to be returned by %s or named with -circuit", where, circuitsFunc)
	}
	return targets, nil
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

// allowedCircuit holds the findings the allow file accepts for the circuit
// reported under Label.
type allowedCircuit struct {
	Label    string
	Findings []allowedFinding
}

// sortedAllowed returns the accepted findings of the package in the order of
// the circuits' names, so that the same run generates the same test.
func (t *target) sortedAllowed() []allowedCircuit {
	all := make([]allowedCircuit, 0, len(t.allowed))
	for label, findings := range t.allowed {
		all = append(all, allowedCircuit{label, findings})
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

	sizeInFunc   = "Declare " + circuitsDecl + " in a _test.go file of the package, and return the circuit from it with the slice sized."
	sizeInFlag   = "Give -circuit an expression that sizes it."
	sizeInListed = circuitsFunc + " has to size it."
)

var identifier = regexp.MustCompile(`^[\pL_][\pL\pN_]*$`)

func newCircuit(s string) (circuit, error) {
	s = strings.TrimSpace(s)
	if identifier.MatchString(s) {
		return circuit{Label: s, Expr: "&" + s + "{}"}, nil
	}
	if _, err := parser.ParseExpr(s); err != nil {
		return circuit{}, fmt.Errorf("-circuit %q is not a Go expression: %v", s, err)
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
}

// fileImport is one import of one file. The name is empty when the file gives
// none, and the package is then known by its own.
type fileImport struct {
	name, path, file string
}

func readNames(p *listedPackage) (*sourceNames, error) {
	names := &sourceNames{declared: map[string]bool{}}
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
					if spec.Name.Name == "_" || spec.Name.Name == "." {
						continue
					}
					imp.name = spec.Name.Name
				}
				names.imports = append(names.imports, imp)
			}
			for _, decl := range f.Decls {
				switch d := decl.(type) {
				case *ast.FuncDecl:
					if d.Recv == nil {
						names.declared[d.Name.Name] = true
					}
				case *ast.GenDecl:
					for _, spec := range d.Specs {
						switch s := spec.(type) {
						case *ast.TypeSpec:
							names.declared[s.Name.Name] = true
						case *ast.ValueSpec:
							for _, id := range s.Names {
								names.declared[id.Name] = true
							}
						}
					}
				}
			}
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
func expressionImports(g *goTool, t *target, flags []importFlag) ([]importSpec, error) {
	p := t.pkg
	// The names to look up, each with the expression it was first seen in.
	var used []string
	usedIn := map[string]string{}
	for _, c := range t.circuits {
		names, err := qualifiers(c.Expr)
		if err != nil {
			return nil, fmt.Errorf("-circuit %q: %v", c.Label, err)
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
		where := fmt.Sprintf("-circuit %q", usedIn[name])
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
			return nil, fmt.Errorf("-import %s: no -circuit expression names a package %s", f.arg, f.name)
		}
	}
	// In the order of the names, so that the same run generates the same test.
	sort.Slice(specs, func(i, j int) bool { return specs[i].Name < specs[j].Name })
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
// that gives its circuits. That is looked for in the test files as well, which
// is where it belongs: the generated test is one more test file of the
// package, and calls it.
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
		declared, err := declaresCircuits(fset, f)
		if err != nil {
			return nil, false, err
		}
		listed = listed || declared
	}
	for name := range seen {
		names = append(names, name)
	}
	sort.Strings(names)

	// A test file is parsed only if it has the name in it: the others are not
	// this command's to complain about.
	inTests := func(files []string) (bool, error) {
		found := false
		for _, name := range files {
			path := filepath.Join(p.Dir, name)
			src, err := os.ReadFile(path)
			if err != nil {
				return false, err
			}
			if !bytes.Contains(src, []byte(circuitsFunc)) {
				continue
			}
			f, err := parser.ParseFile(fset, path, src, parser.SkipObjectResolution)
			if err != nil {
				return false, err
			}
			declared, err := declaresCircuits(fset, f)
			if err != nil {
				return false, err
			}
			found = found || declared
		}
		return found, nil
	}
	declared, err := inTests(p.TestGoFiles)
	if err != nil {
		return nil, false, err
	}
	listed = listed || declared
	// Declared in the external test package, the function would be out of the
	// generated test's reach, and the package would be checked without it.
	if declared, err = inTests(p.XTestGoFiles); err != nil {
		return nil, false, err
	} else if declared {
		return nil, false, fmt.Errorf("%s: %s is declared in package %s_test; it has to be in package %s itself, in a _test.go file", p.ImportPath, circuitsFunc, p.Name, p.Name)
	}
	return names, listed, nil
}

// declaresCircuits reports whether the file declares GnarkspectCircuits. Its
// shape is checked as far as the syntax shows it, for the sake of a message
// that says what is wanted; the compiler checks the result type.
func declaresCircuits(fset *token.FileSet, f *ast.File) (bool, error) {
	for _, decl := range f.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Recv != nil || fn.Name.Name != circuitsFunc {
			continue
		}
		if fn.Type.TypeParams != nil || fn.Type.Params.NumFields() != 0 || fn.Type.Results.NumFields() != 1 {
			return false, fmt.Errorf("%s: %s has to be declared as %s", fset.Position(fn.Pos()), circuitsFunc, circuitsDecl)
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

const testName = "TestGnarkspectGenerated"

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

	// Allowed holds the findings the allow file accepts in the package.
	Allowed []allowedCircuit

	// Skipped holds the circuits the allow file leaves out of the package.
	Skipped []skippedCircuit

	// GnarkHints has the report list the unused outputs of gnark's own hints.
	GnarkHints bool

	// Each has the report print every finding on a line of its own.
	Each bool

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
// The test prints nothing. It writes what it found to a file, as JSON, and the
// command prints that as text or as a document of its own; see result.go.
var testTemplate = template.Must(template.New("test").Parse(`// Code generated by gnarkspect. DO NOT EDIT.

package {{.Package}}

import (
	gnarkspectJSON "encoding/json"
	gnarkspectFmt "fmt"
	gnarkspectOS "os"
	gnarkspectReflect "reflect"
{{if .Listed}}	gnarkspectSort "sort"
{{end}}	gnarkspectStrconv "strconv"
	gnarkspectStrings "strings"
	gnarkspectTesting "testing"
	gnarkspectUnicode "unicode"

	gnarkspectECC "github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/frontend"
	gnarkspectBuilder "github.com/consensys/gnark/frontend/cs/{{.Builder}}"
	gnarkspectLib "` + libModule + `"
{{if .Imports}}
{{range .Imports}}	{{.Name}} {{printf "%q" .Path}}
{{end}}{{end}})

// gnarkspectAllowed is a finding the allow file accepts, with the number of the
// entry it comes from.
type gnarkspectAllowed struct {
	id      int
	finding gnarkspectLib.Finding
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
	}
	gnarkspectCircuitResult struct {
		Label   string
		Skipped bool
		Reason  string
		Errors  []string
		Report  *gnarkspectReport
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
)

func ` + testName + `(t *gnarkspectTesting.T) {
	var result gnarkspectResult
	allowed := map[string][]gnarkspectAllowed{
{{range .Allowed}}		{{printf "%q" .Label}}: {
{{range .Findings}}			{ {{.ID}}, gnarkspectLib.Finding{Check: {{printf "%q" .Check}}, Name: {{printf "%q" .Name}}, Output: {{.Output}}} },
{{end}}		},
{{end}}	}
	skipped := map[string]gnarkspectSkipped{
{{range .Skipped}}		{{printf "%q" .Label}}: { {{.ID}}, {{printf "%q" .Reason}} },
{{end}}	}
	checked := map[string]bool{}
	check := func(label, sizing string, circuit func() frontend.Circuit) {
		res := &gnarkspectCircuitResult{Label: label}
		result.Circuits = append(result.Circuits, res)
		checked[label] = true
		// Left out by the allow file, and not compiled.
		if s, ok := skipped[label]; ok {
			res.Skipped, res.Reason = true, s.reason
			return
		}
		// failed says why the circuit could not be checked.
		failed := func(format string, args ...interface{}) {
			res.Errors = append(res.Errors, gnarkspectFmt.Sprintf(format, args...))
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
			return
		}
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
		circuits, allowed, skipped = nil, nil, nil
	} else {
		given := map[gnarkspectReflect.Type]bool{}
		labels := make([]string, 0, len(listed))
		for label, c := range listed {
			labels = append(labels, label)
			given[gnarkspectTypeOf(c)] = true
		}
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
	for label, s := range skipped {
		if !checked[label] {
			result.Stale = append(result.Stale, gnarkspectStale{"circuit", s.id})
		}
	}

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
{{if .Listed}}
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

// gnarkspectTypeOf returns the type of a circuit, without the pointer it is
// handed over by.
func gnarkspectTypeOf(c frontend.Circuit) gnarkspectReflect.Type {
	t := gnarkspectReflect.TypeOf(c)
	for t != nil && t.Kind() == gnarkspectReflect.Ptr {
		t = t.Elem()
	}
	return t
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
	if g.verbose {
		fmt.Fprintf(g.stderr, "%s go %s\n", strings.Join(env, " "), strings.Join(args, " "))
	}
	cmd := exec.Command("go", args...)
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
	Module       *struct {
		Path  string
		Main  bool
		GoMod string
	}
}

// listPackages resolves the patterns to packages, which all have to be in the
// module the command is run in: its go.mod is the one that gets copied.
func (g *goTool) listPackages(patterns []string) ([]*listedPackage, error) {
	named := strings.Join(patterns, " ")
	out, err := g.run(nil, append([]string{"list", "-json"}, patterns...)...)
	if err != nil {
		return nil, fmt.Errorf("go list %s: %v\n%s", named, err, out.all())
	}
	var pkgs []*listedPackage
	dec := json.NewDecoder(strings.NewReader(out.stdout))
	for {
		p := &listedPackage{}
		if err := dec.Decode(p); err == io.EOF {
			break
		} else if err != nil {
			return nil, fmt.Errorf("go list %s: %v", named, err)
		}
		if p.Module == nil || !p.Module.Main || p.Module.GoMod == "" {
			return nil, fmt.Errorf("%s is not in the module of the current directory", p.ImportPath)
		}
		pkgs = append(pkgs, p)
	}
	if len(pkgs) == 0 {
		return nil, fmt.Errorf("%s matches no packages\n%s", named, out.stderr)
	}
	return pkgs, nil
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
