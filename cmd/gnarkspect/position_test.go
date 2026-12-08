package main

import (
	"path/filepath"
	"strings"
	"testing"
)

// TestPosition: the fields the generated test reports are found in the source,
// and where the last one is out of reach the one before it is given.
func TestPosition(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	// Each "// <name>" comment marks the line a case expects.
	files := map[string]string{
		"zk/circuit.go": `package zk

import (
	"github.com/consensys/gnark/frontend"

	"example.org/target/gadget"
	"example.org/elsewhere/lib"
)

type Transfer struct {
	Amount frontend.Variable ` + "`gnark:\",public\"`" + ` // Amount
	From, To frontend.Variable // FromTo
	Proof  Proof // Proof
	Sig    gadget.Signature // Sig
	Far    lib.Point // Far
	Shape  struct {
		Sides frontend.Variable // Sides
		Corner [4]*struct {
			X frontend.Variable // CornerX
		}
	}
	lib.Base // Base
	*Local // Local
	Both   Pair[Proof, lib.Point] // Both
	Other  Renamed // Other
	Loose  Bare // Loose
}

type Proof struct {
	Root frontend.Variable
	Path [8]frontend.Variable // Path
}

type Local struct {
	Seed frontend.Variable // Seed
}

type Pair[L, R any] struct {
	Left  L // Left
	Right R // Right
}

// Renamed is a Proof under another name, and Bare a struct type that has none.
type Renamed Proof

type Bare = struct {
	Leaf frontend.Variable // Leaf
}
`,
		"zk/circuit_test.go": `package zk

import "github.com/consensys/gnark/frontend"

type onlyInTests struct {
	In frontend.Variable // In
}
`,
		// Not Go, and no reason to give no place for the rest of the package.
		"zk/broken_test.go": "package zk\n\nfunc {\n",
		"gadget/signature.go": `package gadget

import "github.com/consensys/gnark/frontend"

type Signature struct {
	R, S frontend.Variable // RS
}
`,
	}
	for name, content := range files {
		write(t, filepath.Join(dir, name), content)
	}
	// line returns where the comment marks a line of the file.
	line := func(file, mark string) int {
		for i, l := range strings.Split(files[file], "\n") {
			if strings.HasSuffix(l, "// "+mark) {
				return i + 1
			}
		}
		t.Fatalf("%s has no line marked %q", file, mark)
		return 0
	}

	const zk, gadget, lib = "example.org/target/zk", "example.org/target/gadget", "example.org/elsewhere/lib"
	s := newSources([]*listedPackage{
		{Dir: filepath.Join(dir, "zk"), ImportPath: zk, GoFiles: []string{"circuit.go"}, TestGoFiles: []string{"circuit_test.go", "broken_test.go"}},
		{Dir: filepath.Join(dir, "gadget"), ImportPath: gadget, GoFiles: []string{"signature.go"}},
	})
	s.wd = dir

	for _, tc := range []struct {
		name   string
		steps  []fieldStep
		file   string
		mark   string
		column int
	}{
		{"a field of the circuit", []fieldStep{{zk, "Transfer", "Amount"}}, "zk/circuit.go", "Amount", 2},
		{"the second name of a line", []fieldStep{{zk, "Transfer", "To"}}, "zk/circuit.go", "FromTo", 8},
		{"a field of a struct in the package", []fieldStep{{zk, "Transfer", "Proof"}, {zk, "Proof", "Path"}}, "zk/circuit.go", "Path", 2},
		{"a field of a struct in another package of the run", []fieldStep{{zk, "Transfer", "Sig"}, {gadget, "Signature", "S"}}, "gadget/signature.go", "RS", 5},
		// The module of lib is not this one: the place is the field that holds it.
		{"a field of a struct out of reach", []fieldStep{{zk, "Transfer", "Far"}, {lib, "Point", "X"}}, "zk/circuit.go", "Far", 2},
		{"a field of a struct without a name", []fieldStep{{zk, "Transfer", "Shape"}, {"", "", "Sides"}}, "zk/circuit.go", "Sides", 3},
		{"two such structs deep, behind an array and a pointer", []fieldStep{{zk, "Transfer", "Shape"}, {"", "", "Corner"}, {"", "", "X"}}, "zk/circuit.go", "CornerX", 4},
		{"a field of an embedded struct out of reach", []fieldStep{{zk, "Transfer", "Base"}, {lib, "Base", "Seed"}}, "zk/circuit.go", "Base", 2},
		{"a field of an embedded pointer", []fieldStep{{zk, "Transfer", "Local"}, {zk, "Local", "Seed"}}, "zk/circuit.go", "Seed", 2},
		{"the embedded field itself", []fieldStep{{zk, "Transfer", "Local"}}, "zk/circuit.go", "Local", 2},
		{"through a generic struct", []fieldStep{{zk, "Transfer", "Both"}, {zk, "Pair", "Left"}, {zk, "Proof", "Path"}}, "zk/circuit.go", "Path", 2},
		{"a field of a generic struct, its type out of reach", []fieldStep{{zk, "Transfer", "Both"}, {zk, "Pair", "Right"}, {lib, "Point", "X"}}, "zk/circuit.go", "Right", 2},
		{"a type declared as another", []fieldStep{{zk, "Transfer", "Other"}, {zk, "Renamed", "Path"}}, "zk/circuit.go", "Path", 2},
		{"a name for a struct without one", []fieldStep{{zk, "Transfer", "Loose"}, {"", "", "Leaf"}}, "zk/circuit.go", "Leaf", 2},
		{"a struct declared in a test file", []fieldStep{{zk, "onlyInTests", "In"}}, "zk/circuit_test.go", "In", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := s.position(tc.steps)
			want := position{File: filepath.FromSlash(tc.file), Line: line(tc.file, tc.mark), Column: tc.column}
			if !ok || got != want {
				t.Errorf("position = %+v, %v; want %+v", got, ok, want)
			}
		})
	}

	for _, steps := range [][]fieldStep{
		nil,
		{{zk, "Transfer", "Missing"}},
		{{zk, "Missing", "Amount"}},
		{{lib, "Point", "X"}},
		{{"example.org/target/unknown", "T", "X"}},
		// A struct without a name has to be inside one that has.
		{{"", "", "Sides"}},
	} {
		if got, ok := s.position(steps); ok {
			t.Errorf("position(%v) = %+v, want none", steps, got)
		}
	}

	// A field the source does not have, which is one more way of being out
	// of reach: the field before it is given.
	if got, ok := s.position([]fieldStep{{zk, "Transfer", "Proof"}, {zk, "Proof", "Gone"}}); !ok || got.Line != line("zk/circuit.go", "Proof") {
		t.Errorf("position = %+v, %v; want the line of Proof", got, ok)
	}

	// Outside the current directory a file keeps a name that leads to it.
	s.wd, s.names = filepath.Join(dir, "gadget"), map[string]string{}
	if got, _ := s.position([]fieldStep{{zk, "Transfer", "Amount"}}); got.File != filepath.Join("..", "zk", "circuit.go") {
		t.Errorf("from another directory the file is %q", got.File)
	}
	if got, _ := s.position([]fieldStep{{gadget, "Signature", "R"}}); got.File != "signature.go" {
		t.Errorf("from its own directory the file is %q", got.File)
	}
}
