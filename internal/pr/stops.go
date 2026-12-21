package pr

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"regexp"
	"strconv"
	"strings"
)

// MarkStops sets Stops on each file of Go that is not a test, judges no
// change and is not what tests run on, when a line it adds is in code that
// runs before the tests or can end them: an init function, the value of a
// variable of the package that calls a function, or a use of os.Exit,
// syscall.Exit or runtime.Goexit under whatever name the file imports its
// package by. A file that does not parse is marked too. This points the
// verifier at the file and does not say what the code does: code can stop
// the tests in other ways, which the verifier reads.
func MarkStops(dir, base, head string, files []File) error {
	for i, f := range files {
		if !strings.HasSuffix(strings.ToLower(f.Path), ".go") || TestInput(f.Path) || Judge(f.Path) || f.Status != 'A' && f.Status != 'M' {
			continue
		}
		hunks, err := Hunks(dir, base, head, f.Path)
		if err != nil {
			return err
		}
		added, err := addedLines(hunks)
		if err != nil {
			return fmt.Errorf("%s: %v", f.Path, err)
		}
		if len(added) == 0 {
			continue
		}
		src, err := Git(dir, "cat-file", "blob", head+":"+f.Path)
		if err != nil {
			return err
		}
		files[i].Stops = stops(src, added)
	}
	return nil
}

var hunkStart = regexp.MustCompile(`^@@ -[0-9]+(?:,[0-9]+)? \+([0-9]+)`)

// addedLines are the numbers, in the file at head, of the lines the hunks add.
func addedLines(hunks []Hunk) (map[int]bool, error) {
	added := map[int]bool{}
	for _, h := range hunks {
		m := hunkStart.FindStringSubmatch(h.Lines[0])
		if m == nil {
			return nil, fmt.Errorf("a hunk that starts with %q", h.Lines[0])
		}
		n, _ := strconv.Atoi(m[1])
		for _, line := range h.Lines[1:] {
			switch {
			case strings.HasPrefix(line, "+"):
				added[n] = true
				n++
			case strings.HasPrefix(line, " "):
				n++
			}
		}
	}
	return added, nil
}

// ending are the functions that end the process or the goroutine of a test,
// by the package whose path the file imports.
var ending = map[string]map[string]bool{
	"os":      {"Exit": true},
	"syscall": {"Exit": true},
	"runtime": {"Goexit": true},
}

// stops says whether a line of src that added holds is in an init function,
// in the value of a variable of the package that calls a function, or names
// one of ending; and whether src does not parse.
func stops(src string, added map[int]bool) bool {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "", src, parser.SkipObjectResolution)
	if err != nil {
		return true
	}
	names := map[string]map[string]bool{} // the name a package is used by, and its functions in ending
	dot := map[string]bool{}              // the functions of ending that a dot import makes bare names
	for _, imp := range file.Imports {
		path, _ := strconv.Unquote(imp.Path.Value)
		funcs := ending[path]
		if funcs == nil {
			continue
		}
		name := path
		if imp.Name != nil {
			name = imp.Name.Name
		}
		if name == "." {
			for f := range funcs {
				dot[f] = true
			}
			continue
		}
		names[name] = funcs
	}
	touches := func(n ast.Node) bool {
		for l := fset.Position(n.Pos()).Line; l <= fset.Position(n.End()).Line; l++ {
			if added[l] {
				return true
			}
		}
		return false
	}
	found := false
	for _, decl := range file.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			found = found || d.Recv == nil && d.Name.Name == "init" && touches(d)
		case *ast.GenDecl:
			for _, spec := range d.Specs {
				if v, ok := spec.(*ast.ValueSpec); ok && d.Tok == token.VAR && calls(v) && touches(v) {
					found = true
				}
			}
		}
	}
	ast.Inspect(file, func(n ast.Node) bool {
		switch n := n.(type) {
		case nil:
			return false
		case *ast.SelectorExpr:
			if x, ok := n.X.(*ast.Ident); ok && names[x.Name][n.Sel.Name] && touches(n) {
				found = true
			}
		case *ast.Ident:
			found = found || dot[n.Name] && touches(n)
		}
		return !found
	})
	return found
}

// calls says whether a value of v calls a function. A conversion looks the
// same, and counts.
func calls(v *ast.ValueSpec) bool {
	call := false
	for _, value := range v.Values {
		ast.Inspect(value, func(n ast.Node) bool {
			_, ok := n.(*ast.CallExpr)
			call = call || ok
			return !call
		})
	}
	return call
}
