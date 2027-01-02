package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"sort"
	"strings"
)

// A run without -circuit makes a circuit of every type that has a Define
// method in a non-test file of a package, from its zero value. The types
// below have the method as well and are passed over: the command has no
// circuit of them to compile. Left unsaid, a report with nothing about such
// a type reads as a report on every circuit of the module.
//
// Why a type is passed over, as the JSON document gives it.
const (
	// The Define is written in a _test.go file of the package. The package
	// can return a circuit of the type from GnarkspectCircuits, and
	// -circuit can name it.
	passedTestFile = "test-file"

	// The type has type parameters, in a test file or not, and the command
	// has no arguments to give them. The package can return an instantiated
	// circuit, and so can a -circuit expression.
	passedGeneric = "generic"

	// The Define is written in the external test package, name_test, generic
	// or not. That package's own GnarkspectCircuits can return a circuit of
	// the type, and -external-circuit can name it; the function of the
	// package itself and -circuit cannot.
	passedExternalTest = "external-test-package"
)

// passedType is a type with a Define method that the run passes over.
type passedType struct {
	// Package is the import path of the package the type belongs to; for a
	// type of an external test package, the package that one tests.
	Package string
	// PackageName is the name of that package, as its files declare it.
	PackageName string
	Name        string
	Reason      string

	// generic says the type has type parameters, whatever the reason.
	generic bool

	// Where the type is declared, or its Define when the declaration is not
	// in the files that were read.
	file         string
	line, column int

	// allowed says an entry of the allow file names the type as one that is
	// passed over on purpose. The report then has no line about it.
	allowed bool
}

// passedOver returns the types of a package that have a Define method and
// that a run without -circuit does not compile, in the order of their places
// in the source.
//
// Like discover, it goes by the syntax. A file that does not parse has none:
// a test file that is broken is not this command's to complain about, and
// discover has already answered for the others. The package is marked as
// one with such a file, or its external test package is, since the types
// found there are then not all it may have.
func passedOver(p *listedPackage) []passedType {
	fset := token.NewFileSet()
	parse := func(names []string, failed *bool) []*ast.File {
		var files []*ast.File
		for _, name := range names {
			f, err := parser.ParseFile(fset, filepath.Join(p.Dir, name), nil, parser.SkipObjectResolution)
			if err != nil {
				*failed = true
				continue
			}
			files = append(files, f)
		}
		return files
	}
	own, tests := parse(p.GoFiles, &p.unparsed), parse(p.TestGoFiles, &p.unparsed)
	external := parse(p.XTestGoFiles, &p.unparsedExternal)
	return passedOverIn(p, fset, own, tests, external)
}

// passedOverIn is passedOver for files that are already parsed, with fset:
// the non-test files of the package, its test files and those of its
// external test package.
func passedOverIn(p *listedPackage, fset *token.FileSet, own, tests, external []*ast.File) []passedType {
	var passed []passedType
	// scan looks through files for the Define methods. scope is the files
	// that can declare the receiver's type and a name for frontend.API.
	scan := func(files, scope []*ast.File, reason func(generic bool) string) {
		api := apiAliases(scope)
		declared := map[string]token.Pos{}
		// A method written on an alias (type helper = real) is a method of
		// the type the alias stands for, and that is the name a circuit of
		// it is reported and given under.
		alias := map[string]string{}
		for _, f := range scope {
			for _, decl := range f.Decls {
				gen, ok := decl.(*ast.GenDecl)
				if !ok || gen.Tok != token.TYPE {
					continue
				}
				for _, spec := range gen.Specs {
					ts, ok := spec.(*ast.TypeSpec)
					if !ok {
						continue
					}
					declared[ts.Name.Name] = ts.Name.Pos()
					if ts.Assign.IsValid() {
						if target, _ := receiverName(ts.Type); target != "" {
							alias[ts.Name.Name] = target
						}
					}
				}
			}
		}
		for _, f := range files {
			for _, decl := range f.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Recv == nil || len(fn.Recv.List) != 1 || fn.Name.Name != "Define" {
					continue
				}
				if !isDefineSignature(fn.Type, api) {
					continue
				}
				name, generic := receiverName(fn.Recv.List[0].Type)
				if name == "" {
					continue
				}
				for i := 0; i < len(alias); i++ {
					target, ok := alias[name]
					if !ok {
						break
					}
					name = target
				}
				why := reason(generic)
				if why == "" {
					continue
				}
				at, ok := declared[name]
				if !ok {
					at = fn.Name.Pos()
				}
				pos := fset.Position(at)
				passed = append(passed, passedType{
					Package: p.ImportPath, PackageName: p.Name, Name: name, Reason: why, generic: generic,
					file: pos.Filename, line: pos.Line, column: pos.Column,
				})
			}
		}
	}
	all := append(append([]*ast.File{}, own...), tests...)
	scan(own, own, func(generic bool) string {
		if generic {
			return passedGeneric
		}
		return "" // compiled from its zero value
	})
	scan(tests, all, func(generic bool) string {
		if generic {
			return passedGeneric
		}
		return passedTestFile
	})
	scan(external, external, func(bool) string { return passedExternalTest })

	sort.SliceStable(passed, func(i, j int) bool {
		a, b := passed[i], passed[j]
		if a.file != b.file {
			return a.file < b.file
		}
		return a.line < b.line
	})
	return passed
}

// receiverName returns the name of the type a method is declared on, and
// whether the receiver is written with type parameters, as in (c *Outer[T]).
// Brackets around the type or around what a star points at, which gofmt
// leaves alone, are looked through. The name is empty for a receiver of
// another shape.
func receiverName(expr ast.Expr) (name string, generic bool) {
unwrap:
	for {
		switch x := expr.(type) {
		case *ast.ParenExpr:
			expr = x.X
		case *ast.StarExpr:
			expr = x.X
		default:
			break unwrap
		}
	}
	switch x := expr.(type) {
	case *ast.Ident:
		return x.Name, false
	case *ast.IndexExpr:
		if id, ok := x.X.(*ast.Ident); ok {
			return id.Name, true
		}
	case *ast.IndexListExpr:
		if id, ok := x.X.(*ast.Ident); ok {
			return id.Name, true
		}
	}
	return "", false
}

// accounted is what the GnarkspectCircuits functions of a run account for,
// each set by the import path of the package the names are of. labels are
// the names a function gives its circuits, which stand for a type of its own
// package with that name. inTests are the types with a Define in a test file
// that a function returned a circuit of, as the function of their package
// says it. generic are the generic types some function, of any
// package, returned an instantiated circuit of.
//
// An external test package is a package of its own in all three, under the
// name the run has for it (externalPath), which is no import path: its
// function accounts for its types, and the function of the package it tests
// does not. Its function can also return a circuit of a type of the package
// it tests, which it sees from outside like any other package, and what it
// says of those types is kept under that package's path.
type accounted struct {
	labels, inTests, generic map[string]map[string]bool
}

func newAccounted() accounted {
	return accounted{map[string]map[string]bool{}, map[string]map[string]bool{}, map[string]map[string]bool{}}
}

// add takes what the generated test of pkg said its function accounts for.
func (a accounted) add(pkg string, res *packageResult) {
	put := func(set map[string]map[string]bool, pkg, name string) {
		if set[pkg] == nil {
			set[pkg] = map[string]bool{}
		}
		set[pkg][name] = true
	}
	for _, name := range res.Given {
		put(a.labels, pkg, name)
	}
	for _, name := range res.GivenInTests {
		put(a.inTests, pkg, name)
	}
	for _, name := range res.GivenGeneric {
		put(a.generic, pkg, name)
	}
	for _, g := range res.GivenOf {
		put(a.generic, g.Package, g.Name)
	}
}

// addTested takes what the generated test of an external test package said
// its function accounts for in the package it tests, which is tested: the
// types with a Define in a test file that it returned a circuit of.
func (a accounted) addTested(tested string, res *packageResult) {
	for _, name := range res.GivenInTested {
		if a.inTests[tested] == nil {
			a.inTests[tested] = map[string]bool{}
		}
		a.inTests[tested][name] = true
	}
}

// has says whether a function accounted for t: by giving a circuit the
// type's name, which is the rule a type compiled from its zero value is
// dropped by, or by returning a circuit of the type. A type that is not
// generic was told by what it is; a generic one by its name.
func (a accounted) has(t passedType) bool {
	pkg := t.declaredIn()
	if a.labels[pkg][t.Name] {
		return true
	}
	if t.Reason == passedGeneric || (t.Reason == passedExternalTest && t.generic) {
		return a.generic[pkg][t.Name]
	}
	return a.inTests[pkg][t.Name]
}

// declaredIn is the package that declares the type, by the name the run has
// for it: the import path the type is named under, or the name of that
// package's external test package.
func (t passedType) declaredIn() string {
	if t.Reason == passedExternalTest {
		return externalPath(t.Package)
	}
	return t.Package
}

// notGiven returns the passed-over types that are still to be said: the
// others a GnarkspectCircuits accounted for. unknown has the packages whose
// function did not say, because it failed or because the generated test that
// calls it did not run: what it returns is not known, so none of the types
// it could return is said to be missing. That goes for the types of its own
// package, and for the generic types that any package of the run declares in
// a non-test file, which the function of another package can return a
// circuit of. A type of an external test package is one of that package:
// its own function accounts for it, and the function of the package it
// tests is not asked about it. The other way around it is: the function of
// an external test package can return a circuit of a type of the package it
// tests, so where that function did not say, none of those types is said
// to be missing either.
func notGiven(passed []passedType, given accounted, unknown map[string]bool) []passedType {
	someUnknown := false
	for _, is := range unknown {
		someUnknown = someUnknown || is
	}
	var left []passedType
	for _, t := range passed {
		elsewhere := t.Reason == passedGeneric && !strings.HasSuffix(t.file, "_test.go")
		if given.has(t) || unknown[t.declaredIn()] || unknown[externalPath(t.Package)] || (elsewhere && someUnknown) {
			continue
		}
		left = append(left, t)
	}
	return left
}

// allowPassed takes the entries of the allow file that say a type is passed
// over on purpose. all are the types passedOver found in the packages of the
// run, and left the ones of them that notGiven kept, which the report would
// name: each that an entry names is marked as allowed. An entry stands for
// every type of its package with that name, the one of the external test
// package included. An entry under the name the report has for the external
// test package itself (externalPath) stands for the type of that one alone,
// in a run that checks that package: listed are the packages whose sections
// of the allow file the run looks at (allowSections).
//
// An entry that names no type of left is stale, like an entry about a finding
// that is not there: the type is gone, or the run makes a circuit of it now,
// from its zero value or because a GnarkspectCircuits accounts for it. Left
// in the file, the entry would keep the run silent the day a type of that
// name is passed over again. Three entries are not judged: one about a
// package the run does not check, like any other entry; one about a type
// that notGiven dropped because a function did not say what it returns,
// since the run does not know whether the type is still passed over; and one
// whose type may be in a file that did not parse. That is a file of the
// package itself when the run found no type of that name there, and one of
// the external test package when it found none there: the two declare their
// types apart, and a name is declared once in each, so a type the run found
// in one is not in a file of the same one that it could not read.
//
// A "skipped" entry that is stale and whose circuit has the name of a type
// of left is told what the line for such a type is, unless the file has
// that line already.
func allowPassed(entries []*allowEntry, listed []*listedPackage, all, left []passedType, given accounted) {
	inRun := map[string]*listedPackage{}
	for _, p := range listed {
		inRun[p.ImportPath] = p
	}
	// about returns the package of the run an entry is under, and whether
	// the entry is under the name of that package's external test package:
	// it is then about the types of that one alone. listed has an external
	// test package only when the run checks it (allowSections), so an entry
	// under the name of one that gives the run nothing is under no package
	// of the run.
	about := func(e *allowEntry) (p *listedPackage, external bool) {
		if p = inRun[e.pkg]; p != nil && p.tests != nil {
			return p.tests, true
		}
		return p, false
	}
	names := func(t passedType, p *listedPackage, external bool, name string) bool {
		return t.Package == p.ImportPath && t.Name == name && (!external || t.Reason == passedExternalTest)
	}
	for _, e := range entries {
		p, outside := about(e)
		if p == nil || !e.passed {
			continue
		}
		found, unknown := false, false
		for i := range left {
			if names(left[i], p, outside, e.name) {
				left[i].allowed, found = true, true
			}
		}
		if found {
			continue
		}
		// own and external: the run found a type of that name in the package
		// itself, in its external test package.
		own, external := false, false
		for _, t := range all {
			if !names(t, p, outside, e.name) {
				continue
			}
			if t.Reason == passedExternalTest {
				external = true
			} else {
				own = true
			}
			if !given.has(t) {
				unknown = true
			}
		}
		if p.unparsed && !own && !outside || p.unparsedExternal && !external {
			continue
		}
		if !unknown {
			e.stale = fmt.Sprintf("%s has no type %s that the run passes over", e.pkg, e.name)
		}
	}
	// After the entries about the types, which say whether the file has the
	// line already.
	for _, e := range entries {
		p, outside := about(e)
		if p == nil || !e.skip || e.stale == "" {
			continue
		}
		for _, t := range left {
			if names(t, p, outside, e.circuit) && !t.allowed {
				e.advice = fmt.Sprintf(`. %s is a type the run passes over, and not a circuit of the report: the line that says it is not there to be checked is "%s: %s", under the "# " line of its package`, t.Name, passedWord, t.Name)
				break
			}
		}
	}
}

// notAllowed returns the types the report names: the ones that no entry of
// the allow file accepts.
func notAllowed(passed []passedType) []passedType {
	var named []passedType
	for _, t := range passed {
		if !t.allowed {
			named = append(named, t)
		}
	}
	return named
}

// passedLines is what the report says about the types that were passed
// over: one line that says how many there are and what to do about one, then
// one line for each package and reason, with the types and where each is
// declared. shown names a file the way the rest of the report does.
//
// What the first line says to do works for a type of the package itself. A
// type of the external test package has its own way on its own line, and
// when there is no other type the first line says how many and no more.
//
// Every line starts with "note: ", so a report that is saved as an allow
// file still reads as one.
func passedLines(passed []passedType, shown func(string) string) []string {
	if len(passed) == 0 {
		return nil
	}
	head := fmt.Sprintf("note: %d types that have a Define method were passed over, and no line of the report is about them.", len(passed))
	todo := " To have one checked, return a circuit of it from " + circuitsFunc + ", in a _test.go file of its package, or give -circuit an expression for it."
	if len(passed) == 1 {
		head = "note: 1 type that has a Define method was passed over, and no line of the report is about it."
		todo = " To have it checked, return a circuit of it from " + circuitsFunc + ", in a _test.go file of its package, or give -circuit an expression for it."
	}
	for _, t := range passed {
		if t.Reason != passedExternalTest {
			head += todo
			break
		}
	}
	lines := []string{head}

	// One line for each package and reason, in the order the packages were
	// listed in and the reasons are declared in.
	type group struct{ pkg, reason string }
	var order []group
	types := map[group][]string{}
	names := map[string]string{}
	for _, t := range passed {
		g := group{t.Package, t.Reason}
		if _, seen := types[g]; !seen {
			order = append(order, g)
		}
		types[g] = append(types[g], fmt.Sprintf("%s (%s:%d)", t.Name, shown(t.file), t.line))
		names[t.Package] = t.PackageName
	}
	rank := map[string]int{passedTestFile: 0, passedGeneric: 1, passedExternalTest: 2}
	pkgAt := map[string]int{}
	for i, g := range order {
		if _, seen := pkgAt[g.pkg]; !seen {
			pkgAt[g.pkg] = i
		}
	}
	sort.SliceStable(order, func(i, j int) bool {
		if order[i].pkg != order[j].pkg {
			return pkgAt[order[i].pkg] < pkgAt[order[j].pkg]
		}
		return rank[order[i].reason] < rank[order[j].reason]
	})
	for _, g := range order {
		var why string
		switch g.reason {
		case passedTestFile:
			why = "Define is in a _test.go file"
		case passedGeneric:
			why = "generic, so a circuit of it needs type arguments"
		case passedExternalTest:
			why = fmt.Sprintf("declared in package %s_test; to have one checked, return a circuit of it from a %s declared in that package, or give -external-circuit an expression for it", names[g.pkg], circuitsFunc)
		}
		lines = append(lines, fmt.Sprintf("note: %s: %s: %s", g.pkg, why, strings.Join(types[g], ", ")))
	}
	return lines
}

// jsonPassed is a type that was passed over, as the JSON document has it.
// Allowed says an entry of the allow file accepts that it is: the text report
// then has no line about the type, and the document still lists it.
type jsonPassed struct {
	Package  string       `json:"package"`
	Type     string       `json:"type"`
	Reason   string       `json:"reason"`
	Allowed  bool         `json:"allowed"`
	Position jsonPosition `json:"position"`
}

func passedJSON(passed []passedType, shown func(string) string) []jsonPassed {
	var all []jsonPassed
	for _, t := range passed {
		all = append(all, jsonPassed{
			Package:  t.Package,
			Type:     t.Name,
			Reason:   t.Reason,
			Allowed:  t.allowed,
			Position: jsonPosition{File: shown(t.file), Line: t.line, Column: t.column},
		})
	}
	return all
}
