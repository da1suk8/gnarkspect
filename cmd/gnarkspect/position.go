package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// Where an input is declared.
//
// A compiled system knows an input by the name gnark recorded for it, and has
// no place in the source to give. The place is found in two steps, by the two
// sides that each have half of what it takes:
//
//   - The generated test has the circuit. It walks it the way gnark does when
//     it names the inputs, and reports the struct fields that lead to an
//     input; see gnarkspectFieldWalk in the test template.
//   - The command has the source. It looks those fields up in the files of
//     the packages it was pointed at, which is what this file does.
//
// A hint has no such place: a compiled system does not record where a hint
// was called from. What it has is the name of the hint function, and the
// source says where a function of that name is handed to a NewHint; see
// hintCalls below. Which of those calls a finding is about is not known, and
// it may be none of them.

// fieldStep is one struct field on the way from a circuit to an input: the
// struct type the field is declared in, by the import path of its package and
// its name, and the name of the field. A struct type that has no name leaves
// Pkg and Type empty; it is written out inside the field before it. An
// embedded field has the name of its type.
type fieldStep struct {
	Pkg, Type, Field string
}

// position is a place in a source file, with the file named as it is to be
// printed.
type position struct {
	File   string
	Line   int
	Column int
}

// sources finds declarations in the packages a run was pointed at. A package
// is parsed the first time something in it is asked for.
type sources struct {
	wd    string
	pkgs  map[string]*listedPackage
	fset  *token.FileSet
	types map[string]map[string]*ast.TypeSpec // by import path, then by name
	names map[string]string                   // of the files, as they are printed
	files map[string]*ast.File                // by path; nil for one that does not parse
	calls map[funcName][]token.Pos            // see hintCalls; nil until asked for

	// external is set while the findings of an external test package are
	// located; see in.
	external *listedPackage
}

// in says which package's findings are located next, and returns s.
//
// A finding names a type or a hint by the import path it has in the test
// binary. For those of an external test package that is the path of the
// package it tests with _test after it, which a directory of that name has
// as well. While p is an external test package (externalTest), that path
// stands for p; for any other package it stands for the directory.
func (s *sources) in(p *listedPackage) *sources {
	s.external = nil
	if p.tests != nil {
		s.external = p
	}
	return s
}

// own says whether an import path of the test binary stands for the
// external test package whose findings are being located.
func (s *sources) own(importPath string) bool {
	return s.external != nil && importPath == s.external.tests.ImportPath+"_test"
}

// funcName names a function declared at the top level of a package: the
// import path of the package and the name of the function.
type funcName struct {
	Pkg, Name string
}

func newSources(pkgs []*listedPackage) *sources {
	s := &sources{
		pkgs:  map[string]*listedPackage{},
		fset:  token.NewFileSet(),
		types: map[string]map[string]*ast.TypeSpec{},
		names: map[string]string{},
		files: map[string]*ast.File{},
	}
	for _, p := range pkgs {
		s.pkgs[p.ImportPath] = p
	}
	// The go command names directories with their links resolved, and the
	// file names are made relative to this one.
	if wd, err := os.Getwd(); err == nil {
		if resolved, err := filepath.EvalSymlinks(wd); err == nil {
			wd = resolved
		}
		s.wd = wd
	}
	return s
}

// position returns where the last of the fields is declared. That field may
// be declared where the sources do not reach: in a package of another module,
// or one the run was not pointed at. The answer is then the field before it,
// and so on up, which ends at a field of the circuit's own struct. ok is false
// when none of them is found.
func (s *sources) position(steps []fieldStep) (pos position, ok bool) {
	for n := len(steps); n > 0; n-- {
		if at, ok := s.declared(steps[:n]); ok {
			p := s.fset.Position(at)
			return position{File: s.shown(p.Filename), Line: p.Line, Column: p.Column}, true
		}
	}
	return position{}, false
}

// declared returns where the last of the fields is declared, looking for
// nothing else.
func (s *sources) declared(steps []fieldStep) (token.Pos, bool) {
	// The way in is the nearest struct type that has a name. From there on
	// the struct types have none, and each is the type of the field before.
	from := len(steps) - 1
	for from >= 0 && steps[from].Type == "" {
		from--
	}
	if from < 0 {
		return token.NoPos, false
	}
	pkg := steps[from].Pkg
	if s.own(pkg) {
		pkg = s.external.ImportPath
	}
	types := s.typesOf(pkg)
	spec := types[steps[from].Type]
	if spec == nil {
		return token.NoPos, false
	}
	at, typ := token.NoPos, spec.Type
	for _, step := range steps[from:] {
		at, typ = structField(structType(types, typ), step.Field)
		if at == token.NoPos {
			return token.NoPos, false
		}
	}
	return at, true
}

// structType returns the struct type an expression comes down to, as far as
// the syntax of one package shows it: behind pointers, arrays and slices, the
// type arguments of a generic type, and the names of types declared in the
// same package. nil means it is no struct type, or one declared elsewhere.
func structType(types map[string]*ast.TypeSpec, expr ast.Expr) *ast.StructType {
	// The bound is for declarations that go in a circle, which do not
	// compile and may still be parsed.
	for i := 0; i < 32; i++ {
		switch t := expr.(type) {
		case *ast.StructType:
			return t
		case *ast.ParenExpr:
			expr = t.X
		case *ast.StarExpr:
			expr = t.X
		case *ast.ArrayType:
			expr = t.Elt
		case *ast.IndexExpr:
			expr = t.X
		case *ast.IndexListExpr:
			expr = t.X
		case *ast.Ident:
			spec := types[t.Name]
			if spec == nil {
				return nil
			}
			expr = spec.Type
		default:
			return nil
		}
	}
	return nil
}

// structField returns where the field of that name is declared in the struct
// type, and the type it is declared with. For an embedded field the place is
// that of its type, which is all there is of it.
func structField(st *ast.StructType, name string) (token.Pos, ast.Expr) {
	if st == nil || st.Fields == nil {
		return token.NoPos, nil
	}
	for _, f := range st.Fields.List {
		for _, id := range f.Names {
			if id.Name == name {
				return id.Pos(), f.Type
			}
		}
		if len(f.Names) == 0 && embeddedName(f.Type) == name {
			return f.Type.Pos(), f.Type
		}
	}
	return token.NoPos, nil
}

// embeddedName returns the name of an embedded field, which is the name of
// its type without the package, the pointer and the type arguments.
func embeddedName(expr ast.Expr) string {
	for {
		switch t := expr.(type) {
		case *ast.ParenExpr:
			expr = t.X
		case *ast.StarExpr:
			expr = t.X
		case *ast.IndexExpr:
			expr = t.X
		case *ast.IndexListExpr:
			expr = t.X
		case *ast.Ident:
			return t.Name
		case *ast.SelectorExpr:
			return t.Sel.Name
		default:
			return ""
		}
	}
}

// typesOf returns the types a package declares at the top level, by name. The
// package's own test files are read as well: a circuit may be defined in one.
// A package the run was not pointed at has none, and a file that does not
// parse is passed over; either way the answer is a place less, not an error.
// The external test package whose findings are being located is asked for
// by the name the run has for it, and its files are all test files.
func (s *sources) typesOf(importPath string) map[string]*ast.TypeSpec {
	if types, ok := s.types[importPath]; ok {
		return types
	}
	types := map[string]*ast.TypeSpec{}
	s.types[importPath] = types
	p := s.pkgs[importPath]
	if p == nil && s.external != nil && s.external.ImportPath == importPath {
		p = s.external
	}
	if p == nil {
		return types
	}
	for _, name := range concat(p.GoFiles, p.TestGoFiles) {
		f := s.file(filepath.Join(p.Dir, name))
		if f == nil {
			continue
		}
		for _, decl := range f.Decls {
			gen, ok := decl.(*ast.GenDecl)
			if !ok || gen.Tok != token.TYPE {
				continue
			}
			for _, spec := range gen.Specs {
				if ts, ok := spec.(*ast.TypeSpec); ok {
					types[ts.Name.Name] = ts
				}
			}
		}
	}
	return types
}

// file returns the syntax of a source file, or nil for one that does not
// parse. A file is parsed once.
func (s *sources) file(path string) *ast.File {
	if f, ok := s.files[path]; ok {
		return f
	}
	f, err := parser.ParseFile(s.fset, path, nil, parser.SkipObjectResolution)
	if err != nil {
		f = nil
	}
	s.files[path] = f
	return f
}

// hintCalls returns where the packages of the run call a hint, given the name
// a report has for it, in the order of the packages and their files.
//
// The name is the one the Go runtime has for the hint function, which is how
// gnark names a hint: the import path of its package, a dot and the name. A
// call is found by that name and by nothing else. It is a call of a function
// or method whose own name starts with "NewHint" (api.Compiler().NewHint, the
// NewHint methods of emulated.Field and the like) that has the function among
// its arguments, written as its name or, from another package, as the name
// after that of the import. A name the function around the call has declared
// by then is not the hint's, whatever it holds: a parameter, a variable.
//
// No types are checked, and the list is of the calls the source shows, not of
// the calls there are. What reaches a NewHint another way is not on it: a
// hint that is a method, a function literal or a generic function, one kept
// in a variable, one that a function of the module's own takes and hands on,
// and a call in a package the run is not pointed at, which is where gnark
// calls its own hints. So a finding may be about a call that is not listed,
// also when one is, and the list is where to look and nothing more.
func (s *sources) hintCalls(hint string) []position {
	fn, ok := hintFunc(hint)
	if !ok {
		return nil
	}
	if s.calls == nil {
		s.calls = map[funcName][]token.Pos{}
		paths := make([]string, 0, len(s.pkgs))
		for path := range s.pkgs {
			paths = append(paths, path)
		}
		sort.Strings(paths)
		for _, path := range paths {
			p := s.pkgs[path]
			s.callsIn(path, p.Dir, concat(p.GoFiles, p.CgoFiles, p.TestGoFiles))
			// The files of the external test package are a package of their
			// own, named after this one.
			s.callsIn(path+"_test", p.Dir, p.XTestGoFiles)
		}
	}
	// The calls of a hint of the external test package are in its files, and
	// not in those of a directory that has the same path.
	var files map[string]bool
	if s.own(fn.Pkg) {
		files = map[string]bool{}
		for _, name := range s.external.TestGoFiles {
			files[filepath.Join(s.external.Dir, name)] = true
		}
	}
	var at []position
	for _, pos := range s.calls[fn] {
		p := s.fset.Position(pos)
		if files != nil && !files[p.Filename] {
			continue
		}
		at = append(at, position{File: s.shown(p.Filename), Line: p.Line, Column: p.Column})
	}
	return at
}

// hintFunc splits the name of a hint into the package and the function. ok is
// false for a name that is not of a function declared at the top level: that
// of a method ("pkg.(*T).Hint-fm"), of a function literal ("pkg.Define.func1")
// or of a generic function ("pkg.Hint[...]"), and a name given with
// solver.RegisterNamedHint, which can be anything.
func hintFunc(hint string) (fn funcName, ok bool) {
	// The import path can have dots in it up to its last element. A dot in
	// the last element is written "%2e" by the linker.
	slash := strings.LastIndexByte(hint, '/')
	dot := strings.IndexByte(hint[slash+1:], '.')
	if dot < 0 {
		return funcName{}, false
	}
	dot += slash + 1
	fn = funcName{Pkg: strings.ReplaceAll(hint[:dot], "%2e", "."), Name: hint[dot+1:]}
	if fn.Pkg == "" || !token.IsIdentifier(fn.Name) {
		return funcName{}, false
	}
	return fn, true
}

// callsIn records the calls of NewHint functions in the files of one package,
// under each function that is among the arguments.
func (s *sources) callsIn(importPath, dir string, files []string) {
	for _, name := range files {
		f := s.file(filepath.Join(dir, name))
		if f == nil {
			continue
		}
		imports, dots := s.importNames(f)
		// in records the calls inside one function, whose own names are not
		// those of the package or of an import.
		in := func(fn ast.Node) {
			local := declaredIn(fn)
			ast.Inspect(fn, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				callee := calleeName(call.Fun)
				if callee == nil || !strings.HasPrefix(callee.Name, "NewHint") {
					return true
				}
				for _, arg := range call.Args {
					for {
						paren, ok := arg.(*ast.ParenExpr)
						if !ok {
							break
						}
						arg = paren.X
					}
					switch a := arg.(type) {
					case *ast.Ident:
						if local.has(a) {
							continue
						}
						// The name is of the package, or of one the file
						// imports with a dot. Which is not looked up: a
						// function is declared in one of them at most.
						for _, pkg := range append([]string{importPath}, dots...) {
							fn := funcName{Pkg: pkg, Name: a.Name}
							s.calls[fn] = append(s.calls[fn], callee.Pos())
						}
					case *ast.SelectorExpr:
						x, ok := a.X.(*ast.Ident)
						if !ok || local.has(x) || imports[x.Name] == "" {
							continue
						}
						fn := funcName{Pkg: imports[x.Name], Name: a.Sel.Name}
						s.calls[fn] = append(s.calls[fn], callee.Pos())
					}
				}
				return true
			})
		}
		for _, decl := range f.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok {
				in(fn)
				continue
			}
			// A function literal outside every function: the value of a
			// variable of the package.
			ast.Inspect(decl, func(n ast.Node) bool {
				if lit, ok := n.(*ast.FuncLit); ok {
					in(lit)
					return false
				}
				return true
			})
		}
	}
}

// declared holds the names a function declares, each with the place its
// first declaration is in force from.
type declared map[string]token.Pos

// has reports whether the function has declared the name where id uses it.
func (d declared) has(id *ast.Ident) bool {
	from, ok := d[id.Name]
	return ok && id.Pos() >= from
}

// declaredIn returns the names a function declares, the function literals
// inside it included: its receiver, parameters and results, and the
// variables, constants and types of its body. A name is in force from where
// Go puts the start of its scope, which for a variable is after the statement
// that declares it: in
//
//	out, err := api.Compiler().NewHint(out, 1, x)
//
// the out that is passed is the one from outside. Where a scope ends is not
// looked at: a name stays in force to the end of the function, which leaves a
// call out sooner than it takes a variable for a hint.
func declaredIn(fn ast.Node) declared {
	names := declared{}
	add := func(id *ast.Ident, from token.Pos) {
		if id == nil || id.Name == "_" {
			return
		}
		if at, ok := names[id.Name]; !ok || from < at {
			names[id.Name] = from
		}
	}
	fields := func(lists ...*ast.FieldList) {
		for _, list := range lists {
			if list == nil {
				continue
			}
			for _, f := range list.List {
				for _, id := range f.Names {
					add(id, id.Pos())
				}
			}
		}
	}
	idents := func(from token.Pos, exprs ...ast.Expr) {
		for _, e := range exprs {
			if id, ok := e.(*ast.Ident); ok {
				add(id, from)
			}
		}
	}
	ast.Inspect(fn, func(n ast.Node) bool {
		switch d := n.(type) {
		case *ast.FuncDecl:
			fields(d.Recv)
		case *ast.FuncType:
			fields(d.TypeParams, d.Params, d.Results)
		case *ast.AssignStmt:
			if d.Tok == token.DEFINE {
				idents(d.End(), d.Lhs...)
			}
		case *ast.RangeStmt:
			if d.Tok == token.DEFINE {
				idents(d.Body.Pos(), d.Key, d.Value)
			}
		case *ast.ValueSpec:
			for _, id := range d.Names {
				add(id, d.End())
			}
		case *ast.TypeSpec:
			add(d.Name, d.Name.Pos())
		}
		return true
	})
	return names
}

// calleeName returns the name a call is made by: the function's, or the
// method's without what it is called on. The type arguments of a generic
// function are passed over.
func calleeName(fun ast.Expr) *ast.Ident {
	for {
		switch f := fun.(type) {
		case *ast.ParenExpr:
			fun = f.X
		case *ast.IndexExpr:
			fun = f.X
		case *ast.IndexListExpr:
			fun = f.X
		case *ast.Ident:
			return f
		case *ast.SelectorExpr:
			return f.Sel
		default:
			return nil
		}
	}
}

// importNames returns the import paths of a file by the names the file uses
// them under, and the paths it imports with a dot, whose names it uses as its
// own. An import without a name of its own goes by the name of its package:
// the one the go command gave for a package of the run, and for any other the
// last element of the path, or the one before a version ("v2"). That is what
// nearly every package is named, and where it is not the calls of its hints
// are not found.
func (s *sources) importNames(f *ast.File) (names map[string]string, dots []string) {
	names = map[string]string{}
	for _, im := range f.Imports {
		path, err := strconv.Unquote(im.Path.Value)
		if err != nil {
			continue
		}
		var name string
		switch {
		case im.Name != nil:
			name = im.Name.Name
		case s.pkgs[path] != nil && s.pkgs[path].Name != "":
			name = s.pkgs[path].Name
		default:
			elems := strings.Split(path, "/")
			name = elems[len(elems)-1]
			if len(elems) > 1 && len(name) > 1 && name[0] == 'v' && strings.Trim(name[1:], "0123456789") == "" {
				name = elems[len(elems)-2]
			}
		}
		switch name {
		case "_":
		case ".":
			dots = append(dots, path)
		default:
			names[name] = path
		}
	}
	return names, dots
}

// shown names a file the way a compiler does: relative to the current
// directory, where that can be done.
func (s *sources) shown(file string) string {
	if name, ok := s.names[file]; ok {
		return name
	}
	name := file
	if s.wd != "" {
		resolved, err := filepath.EvalSymlinks(file)
		if err != nil {
			resolved = file
		}
		if rel, err := filepath.Rel(s.wd, resolved); err == nil {
			name = rel
		}
	}
	s.names[file] = name
	return name
}
