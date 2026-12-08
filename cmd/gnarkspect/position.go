package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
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
// was called from.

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
}

func newSources(pkgs []*listedPackage) *sources {
	s := &sources{
		pkgs:  map[string]*listedPackage{},
		fset:  token.NewFileSet(),
		types: map[string]map[string]*ast.TypeSpec{},
		names: map[string]string{},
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
	types := s.typesOf(steps[from].Pkg)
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
func (s *sources) typesOf(importPath string) map[string]*ast.TypeSpec {
	if types, ok := s.types[importPath]; ok {
		return types
	}
	types := map[string]*ast.TypeSpec{}
	s.types[importPath] = types
	p := s.pkgs[importPath]
	if p == nil {
		return types
	}
	for _, name := range concat(p.GoFiles, p.TestGoFiles) {
		f, err := parser.ParseFile(s.fset, filepath.Join(p.Dir, name), nil, parser.SkipObjectResolution)
		if err != nil {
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
