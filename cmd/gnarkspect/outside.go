package main

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/parser"
	"go/scanner"
	"go/token"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// A run is of the packages it was given. The module may have others, and a
// report that says nothing of them reads as one about every circuit of the
// module. So a run that was given packages by a pattern names the types with
// a Define method that are declared in the other packages of the module. The
// JSON document has them in a list that is empty when there are none and
// missing when the run did not look. The text report has lines about them
// that count every type and name the first few (outsideLines), no line when
// there are none, and one line that says so when the run did not look.
//
// The other packages are the ones the go command lists for ./... in the
// directory of the module's go.mod and that the patterns of the run did not
// match. None of them is loaded or compiled: the go command is asked for
// their files alone (-find), and the files are read the way those of a
// package of the run are, by their syntax.
//
// What is read of one of these packages has a bound, outsideRead, and only
// regular files are opened: a run does not end otherwise, or take memory
// without end, for a file of a package it was not given.

// outsideRead is the most bytes that are read of the files of one package
// the run was not given. It is above the size of the Go files of packages as
// they are written, and not higher because what is read is parsed: 16 MiB of
// empty statements take the parser more than 1 GB.
const outsideRead = 16 << 20

// outsidePackage is a package of the module that the run was not given and
// that has something to say: a type with a Define method, or a file that
// could not be read for one.
type outsidePackage struct {
	Package string
	Types   []outsideType
	// Unparsed are the files of the package that could not be read for what
	// they declare: one that cannot be read, one that is not a regular file,
	// one that would take what is read of the package past outsideRead, and
	// in a package where some file has the word Define or is one of those,
	// one that does not parse. The types found are then not all the package
	// may have, since such a file may hold the Define, the type or the name
	// the package has for API.
	Unparsed []string
}

// outsideType is a type with a Define method in such a package.
type outsideType struct {
	Name string
	// Where the type is declared, or its Define when the declaration is not
	// in the files that were read.
	file         string
	line, column int
}

// outside returns the packages of the module that the run was not given and
// that have a type with a Define method, in the order the go command lists
// them in. listed are the packages the run was given, and gomod is the go.mod
// of the module. A package is one the run was given when it has the import
// path or the directory of one: a run can be given a package through a
// symbolic link to its directory, under the path of the link.
//
// given is what the GnarkspectCircuits functions of the run account for. A
// type they account for is left out, by the rule a passed-over type of a
// package of the run is left out by (accounted.has): the run has a circuit
// of it, and a run that was given its package as well would have no line
// more about it. That is a generic type a function of the run returned an
// instantiated circuit of. A type that is not generic stays when a function
// returned a circuit of it, since a run given its package compiles it from
// its zero value as well.
//
// An error says that the go command did not list every package, so that
// what is returned would not be all there is: the command failed, or it
// says of the pattern itself that it could not follow it, as it does for a
// directory it cannot read.
func (g *goTool) outside(listed []*listedPackage, gomod string, given accounted) ([]outsidePackage, error) {
	// -find lists the packages without what they import, and -e lists one
	// that has an error as well: neither is built here.
	out, err := g.runIn(filepath.Dir(gomod), nil, "list", "-e", "-find", "-json", "./...")
	if err != nil {
		return nil, fmt.Errorf("go list ./...: %v\n%s", err, out.stderr)
	}
	all, err := decodeListing(out.stdout)
	if err != nil {
		return nil, fmt.Errorf("go list ./...: %v", err)
	}
	// The directory a package is in, with the symbolic links followed.
	resolved := func(p *listedPackage) string {
		if dir, err := filepath.EvalSymlinks(p.Dir); err == nil {
			return dir
		}
		return p.Dir
	}
	inRun, dirs := map[string]bool{}, map[string]bool{}
	for _, p := range listed {
		inRun[p.ImportPath] = true
		if p.Dir != "" {
			dirs[resolved(p)] = true
		}
	}
	for _, p := range all {
		if p.Module == nil && p.Error != nil {
			return nil, fmt.Errorf("go list ./...: %s", p.Error.Err)
		}
	}
	var found []outsidePackage
	for _, p := range all {
		if inRun[p.ImportPath] || p.Module == nil || !p.Module.Main || dirs[resolved(p)] {
			continue
		}
		if o := definedOutside(p, given); len(o.Types) > 0 || len(o.Unparsed) > 0 {
			found = append(found, o)
		}
	}
	return found, nil
}

// definedOutside returns the types of a package that have a Define method:
// the ones a run that was given the package would compile from their zero
// value (discover), and the ones it would name as passed over (passedOver).
// Of the latter, the ones given accounts for are left out. A package all of
// whose files were read and none of whose files has the word Define has
// none, and is not parsed. A file that was not read is named whatever the
// others have, and the others are then parsed: it may have the word.
//
// Each file is opened once, by readUpTo, and what is read of the files
// together is outsideRead at most, in the order the go command lists them
// in: a file that would take it past that is named as one that was not read.
func definedOutside(p *listedPackage, given accounted) outsidePackage {
	o := outsidePackage{Package: p.ImportPath}
	fset := token.NewFileSet()
	var own []*ast.File
	word := false
	left := int64(outsideRead)
	sources := map[string][]byte{}
	names := concat(p.GoFiles, p.TestGoFiles, p.XTestGoFiles)
	listed := map[string]bool{}
	for _, name := range names {
		listed[name] = true
	}
	for _, name := range p.InvalidGoFiles {
		if !listed[name] {
			names = append(names, name)
		}
	}
	for _, name := range names {
		src, ok := readUpTo(filepath.Join(p.Dir, name), left)
		if !ok {
			o.Unparsed = append(o.Unparsed, filepath.Join(p.Dir, name))
			continue
		}
		left -= int64(len(src))
		sources[name] = src
		word = word || bytes.Contains(src, []byte("Define"))
	}
	// A file that was not read may be the one that has the word.
	if !word && len(o.Unparsed) == 0 {
		return o
	}
	parsed := map[string]*ast.File{}
	for _, name := range names {
		src, ok := sources[name]
		if !ok {
			continue
		}
		path := filepath.Join(p.Dir, name)
		// The parser keeps every error of the scanner, two for each byte
		// of a file of zero bytes, so a file the scanner has an error for
		// is not handed to it: it does not parse.
		if !scans(src) {
			o.Unparsed = append(o.Unparsed, path)
			continue
		}
		f, err := parser.ParseFile(fset, path, src, parser.SkipObjectResolution)
		if err != nil {
			o.Unparsed = append(o.Unparsed, path)
			continue
		}
		parsed[name] = f
		if !strings.HasSuffix(name, "_test.go") {
			own = append(own, f)
		}
	}
	// The files of a list that parsed, for passedOverIn.
	of := func(names []string) []*ast.File {
		var files []*ast.File
		for _, name := range names {
			if f := parsed[name]; f != nil {
				files = append(files, f)
			}
		}
		return files
	}

	// The types of the non-test files that are not generic, as discover
	// finds them.
	api := apiAliases(own)
	declared := map[string]token.Pos{}
	for _, f := range own {
		for _, decl := range f.Decls {
			gen, ok := decl.(*ast.GenDecl)
			if !ok || gen.Tok != token.TYPE {
				continue
			}
			for _, spec := range gen.Specs {
				if ts, ok := spec.(*ast.TypeSpec); ok {
					declared[ts.Name.Name] = ts.Name.Pos()
				}
			}
		}
	}
	seen := map[string]bool{}
	for _, f := range own {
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
			id, ok := recv.(*ast.Ident)
			if !ok || seen[id.Name] {
				continue
			}
			seen[id.Name] = true
			at, ok := declared[id.Name]
			if !ok {
				at = fn.Name.Pos()
			}
			pos := fset.Position(at)
			o.Types = append(o.Types, outsideType{Name: id.Name, file: pos.Filename, line: pos.Line, column: pos.Column})
		}
	}
	// The others: in a test file, generic, or of the external test package.
	for _, t := range passedOverIn(p, fset, of(p.GoFiles), of(p.TestGoFiles), of(p.XTestGoFiles)) {
		if given.has(t) {
			continue
		}
		o.Types = append(o.Types, outsideType{Name: t.Name, file: t.file, line: t.line, column: t.column})
	}
	sort.SliceStable(o.Types, func(i, j int) bool {
		a, b := o.Types[i], o.Types[j]
		if a.file != b.file {
			return a.file < b.file
		}
		return a.line < b.line
	})
	sort.Strings(o.Unparsed)
	return o
}

// readUpTo returns what the file at path holds, when it is a regular file
// of most bytes or fewer. A file that is not regular is not opened: a device
// may never end and a pipe may never answer. No more than one byte past most
// is read, whatever size the file has by then.
func readUpTo(path string, most int64) ([]byte, bool) {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > most {
		return nil, false
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	return readAtMost(f, most)
}

// readAtMost returns what r gives, when that is most bytes or fewer.
func readAtMost(r io.Reader, most int64) ([]byte, bool) {
	src, err := io.ReadAll(io.LimitReader(r, most+1))
	if err != nil || int64(len(src)) > most {
		return nil, false
	}
	return src, true
}

// scans says whether the Go scanner reads src to its end without an error.
// The parser returns an error for a file it does not.
func scans(src []byte) bool {
	fset := token.NewFileSet()
	var s scanner.Scanner
	failed := false
	s.Init(fset.AddFile("", fset.Base(), len(src)), src, func(token.Position, string) { failed = true }, 0)
	for !failed {
		if _, tok, _ := s.Scan(); tok == token.EOF {
			break
		}
	}
	return !failed
}

// jsonOutside is a package the run was not given, as the JSON document has
// it: its types that have a Define method, which may be none when a file of
// it could not be read, and those files.
type jsonOutside struct {
	Package string            `json:"package"`
	Types   []jsonOutsideType `json:"types"`
	NotRead []string          `json:"not_read,omitempty"`
}

type jsonOutsideType struct {
	Type     string       `json:"type"`
	Position jsonPosition `json:"position"`
}

func outsideJSON(found []outsidePackage, shown func(string) string) []jsonOutside {
	all := []jsonOutside{}
	for _, p := range found {
		j := jsonOutside{Package: p.Package, Types: []jsonOutsideType{}}
		for _, t := range p.Types {
			j.Types = append(j.Types, jsonOutsideType{Type: t.Name, Position: jsonPosition{File: shown(t.file), Line: t.line, Column: t.column}})
		}
		for _, f := range p.Unparsed {
			j.NotRead = append(j.NotRead, shown(f))
		}
		all = append(all, j)
	}
	return all
}

// How much of the packages the run was not given the text report names: the
// module of a run on one package may have hundreds of types, and the lines
// about them are not what the run was asked for. What is past a bound is
// counted, and the JSON document has all of it.
const (
	outsidePackagesNamed = 5
	outsideTypesNamed    = 5
	outsideFilesNamed    = 5
)

// What the text report says in place of those lines when the run did not
// look: in a run of the circuits it names, and when the go command did not
// list every package of the module.
const (
	outsideNamedRun  = "note: the run is of the circuits that -circuit or -external-circuit names: the other types that have a Define method, in the package and in the other packages of the module, were not looked for."
	outsideNotListed = "note: the packages of the module that the run was not given could not be listed, so the types that have a Define method in them are not known; standard error says why."
)

// outsideLines is what the text report says about the packages of the module
// that the run was not given: nothing when found is empty, and otherwise
//
//   - one line that counts the types with a Define method, those of non-test
//     files apart from those of _test.go files, and the packages they are in,
//     and says how a run gets to look at them;
//   - when a file was not read for what it declares (Unparsed), one line
//     that counts such files and their packages and names the first
//     outsideFilesNamed: the types of their packages are not all known,
//     which is not the same as none;
//   - a line for each of the first outsidePackagesNamed packages that have a
//     type, with the first outsideTypesNamed types and where each is
//     declared, and the number of the others. The packages that have a type
//     in a non-test file come before the others, and in a line the types of
//     non-test files before those of test files: a type of a non-test file
//     is one that a run given the package compiles from its zero value or
//     passes over as generic, and a type of a test file is more often one a
//     test wraps a gadget in;
//   - one line that counts the packages without a line, and their types.
//
// The lines say where the types are declared and that the run was not given
// their packages, and no more than that: the run may have a circuit of such
// a type all the same, returned by a GnarkspectCircuits of a package it was
// given (see outside).
//
// Every line starts with "note: ", so a report that is saved as an allow
// file still reads as one. shown names a file the way the rest of the report
// does, and every name goes through outsideName, so that no name ends a line
// or reads as another entry of it.
func outsideLines(found []outsidePackage, shown func(string) string) []string {
	inTest := func(t outsideType) bool { return strings.HasSuffix(t.file, "_test.go") }
	// count is a number with its noun: "1 package", "3 packages".
	count := func(n int, noun string) string {
		if n == 1 {
			return "1 " + noun
		}
		return fmt.Sprintf("%d %ss", n, noun)
	}
	// split counts the types of non-test files and those of test files.
	split := func(types []outsideType) (own, tests int) {
		for _, t := range types {
			if inTest(t) {
				tests++
			} else {
				own++
			}
		}
		return own, tests
	}

	// The packages that have a type, those with one in a non-test file first,
	// each group in the order the go command listed it in.
	var first, rest []outsidePackage
	var unread []string
	own, tests, unreadPackages := 0, 0, 0
	for _, p := range found {
		if len(p.Unparsed) > 0 {
			unreadPackages++
			unread = append(unread, p.Unparsed...)
		}
		if len(p.Types) == 0 {
			continue
		}
		o, t := split(p.Types)
		own, tests = own+o, tests+t
		if o > 0 {
			first = append(first, p)
		} else {
			rest = append(rest, p)
		}
	}
	with := append(first, rest...)

	var lines []string
	if n := own + tests; n > 0 {
		head := fmt.Sprintf("note: %d types that have a Define method are declared in %s", n, count(len(with), "package"))
		if n == 1 {
			head = "note: 1 type that has a Define method is declared in 1 package"
		}
		lines = append(lines, head+fmt.Sprintf(" of the module that the run was not given: %d in non-test files and %d in _test.go files. -json lists every such type, under not_in_run. To have a run look at a package, give it to the run; a run on ./... in the directory of go.mod is given every package that is counted here.", own, tests))
	}
	if len(unread) > 0 {
		were := "were not read for what they declare"
		if len(unread) == 1 {
			were = "was not read for what it declares"
		}
		line := fmt.Sprintf("note: %s of %s of the module that the run was not given %s, and the types declared there are not known: ", count(len(unread), "file"), count(unreadPackages, "package"), were)
		named := unread
		if len(named) > outsideFilesNamed {
			named = named[:outsideFilesNamed]
		}
		for i, f := range named {
			if i > 0 {
				line += ", "
			}
			line += outsideName(shown(f))
		}
		if more := len(unread) - len(named); more > 0 {
			line += fmt.Sprintf(", and %d more, which -json lists under not_read", more)
		}
		lines = append(lines, line)
	}
	for i, p := range with {
		if i == outsidePackagesNamed {
			o, t := 0, 0
			for _, q := range with[i:] {
				qo, qt := split(q.Types)
				o, t = o+qo, t+qt
			}
			have := "have"
			if len(with)-i == 1 {
				have = "has"
			}
			lines = append(lines, fmt.Sprintf("note: and %s that the run was not given, which %s %d of those types in non-test files and %d in _test.go files", count(len(with)-i, "more package"), have, o, t))
			break
		}
		// The types of non-test files first; each group stays in the order
		// of the list, which is by file and line.
		var named []outsideType
		for _, t := range p.Types {
			if !inTest(t) {
				named = append(named, t)
			}
		}
		for _, t := range p.Types {
			if inTest(t) {
				named = append(named, t)
			}
		}
		more := 0
		if len(named) > outsideTypesNamed {
			named, more = named[:outsideTypesNamed], len(named)-outsideTypesNamed
		}
		var types []string
		for _, t := range named {
			types = append(types, fmt.Sprintf("%s (%s:%d)", outsideName(t.Name), outsideName(shown(t.file)), t.line))
		}
		line := fmt.Sprintf("note: %s: not given to the run: %s", outsideName(p.Package), strings.Join(types, ", "))
		if more > 0 {
			line += fmt.Sprintf(", and %d more", more)
		}
		lines = append(lines, line)
	}
	return lines
}

// outsideName returns a name of a file, a package or a type as a line about
// the packages the run was not given has it. The names are those of files
// the run was not asked to look at, and a file name can hold any character
// but a slash: a line break in one would end the line and start another,
// which a reader, and an allow file, would take for a line of the report. A
// name that has a character that is not printable, a space, a comma, a
// bracket or a double quote is written as a Go string in double quotes,
// with its line breaks as \n. Any other name is written as it is.
func outsideName(name string) string {
	for _, r := range name {
		if !unicode.IsPrint(r) || r == utf8.RuneError || strings.ContainsRune(` ,()"`, r) {
			return strconv.Quote(name)
		}
	}
	return name
}
