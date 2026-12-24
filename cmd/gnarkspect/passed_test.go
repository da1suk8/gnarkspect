package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// The sources of TestPassedOver's package, kept apart so that the lines the
// test expects are counted in them and not written down.
const (
	passedOwn = `package p

import "github.com/consensys/gnark/frontend"

// Compiled from its zero value: not passed over.
type Plain struct{ X frontend.Variable }

func (c *Plain) Define(api frontend.API) error { return nil }

type Outer[T any] struct{ X frontend.Variable }

func (c *Outer[T]) Define(api frontend.API) error { return nil }

type Pair[K comparable, V any] struct{ X frontend.Variable }

func (c Pair[K, V]) Define(api frontend.API) error { return nil }

// Declared here, with its Define in a test file.
type Split struct{ X frontend.Variable }

type API = frontend.API
`
	passedTests = `package p

import "github.com/consensys/gnark/frontend"

type helper struct{ X frontend.Variable }

func (c *helper) Define(api frontend.API) error { return nil }

// Found by the name the package has for frontend.API.
type named struct{}

func (named) Define(api API) error { return nil }

func (c *Split) Define(api frontend.API) error { return nil }

type genericHelper[T any] struct{}

func (c *genericHelper[T]) Define(api frontend.API) error { return nil }

// A method written on an alias is a method of the type it stands for.
type aliased struct{}

type viaAlias = aliased

func (c *viaAlias) Define(api frontend.API) error { return nil }

// Brackets in a receiver, which gofmt leaves as they are.
type bracketed struct{}

func (c *(bracketed)) Define(api frontend.API) error { return nil }

type bracketedGeneric[T any] struct{}

func (c (*bracketedGeneric[T])) Define(api frontend.API) error { return nil }

// Not circuits: another signature, and a function.
type other struct{}

func (other) Define(name string) error { return nil }

func Define(api frontend.API) error { return nil }
`
	passedExternal = `package p_test

import "github.com/consensys/gnark/frontend"

type outside struct{ X frontend.Variable }

func (c *outside) Define(api frontend.API) error { return nil }

type outsideGeneric[T any] struct{}

func (c *outsideGeneric[T]) Define(api frontend.API) error { return nil }
`
)

// TestPassedOver: the types with a Define method that a run makes no circuit
// of are found with the reason for each and the place the type is declared
// at. A type that is compiled from its zero value is not among them, and
// neither is a method of another shape.
func TestPassedOver(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "a.go"), passedOwn)
	write(t, filepath.Join(dir, "a_test.go"), passedTests)
	write(t, filepath.Join(dir, "x_test.go"), passedExternal)
	// A test file that does not parse is not this command's to complain
	// about, and takes nothing away from the others.
	write(t, filepath.Join(dir, "broken_test.go"), "package p\n\nfunc (\n")

	p := &listedPackage{
		Dir: dir, ImportPath: "example.org/p", Name: "p",
		GoFiles:      []string{"a.go"},
		TestGoFiles:  []string{"a_test.go", "broken_test.go"},
		XTestGoFiles: []string{"x_test.go"},
	}
	type found struct {
		Name, Reason, File string
		Line               int
	}
	var got []found
	for _, pt := range passedOver(p) {
		if pt.Package != "example.org/p" || pt.PackageName != "p" {
			t.Errorf("%s: package %q named %q, want example.org/p named p", pt.Name, pt.Package, pt.PackageName)
		}
		got = append(got, found{pt.Name, pt.Reason, filepath.Base(pt.file), pt.line})
	}
	want := []found{
		{"Outer", passedGeneric, "a.go", lineOf(t, passedOwn, "type Outer[")},
		{"Pair", passedGeneric, "a.go", lineOf(t, passedOwn, "type Pair[")},
		// At the declaration of the type, which is not where its Define is.
		{"Split", passedTestFile, "a.go", lineOf(t, passedOwn, "type Split ")},
		{"helper", passedTestFile, "a_test.go", lineOf(t, passedTests, "type helper ")},
		{"named", passedTestFile, "a_test.go", lineOf(t, passedTests, "type named ")},
		{"genericHelper", passedGeneric, "a_test.go", lineOf(t, passedTests, "type genericHelper[")},
		{"aliased", passedTestFile, "a_test.go", lineOf(t, passedTests, "type aliased ")},
		{"bracketed", passedTestFile, "a_test.go", lineOf(t, passedTests, "type bracketed ")},
		{"bracketedGeneric", passedGeneric, "a_test.go", lineOf(t, passedTests, "type bracketedGeneric[")},
		{"outside", passedExternalTest, "x_test.go", lineOf(t, passedExternal, "type outside ")},
		{"outsideGeneric", passedExternalTest, "x_test.go", lineOf(t, passedExternal, "type outsideGeneric[")},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("passedOver =\n%v\nwant\n%v", got, want)
	}

	// What discover finds is what is compiled from the zero value, and the
	// two do not overlap.
	names, _, err := discover(p)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(names, []string{"Plain"}) {
		t.Errorf("discover = %v, want [Plain]", names)
	}

	if got := passedOver(&listedPackage{Dir: dir, ImportPath: "example.org/p", Name: "p", GoFiles: []string{"missing.go"}}); len(got) != 0 {
		t.Errorf("passedOver of a package whose file is not there = %v, want none", got)
	}
}

// TestNotGiven: a type the package's GnarkspectCircuits accounts for is no
// longer said to be passed over, and neither is a type of a package whose
// function could not be asked. One of the external test package stays,
// whatever name the function gives and whether it was asked or not.
func TestNotGiven(t *testing.T) {
	passed := []passedType{
		{Package: "a", Name: "helper", Reason: passedTestFile},
		{Package: "a", Name: "Outer", Reason: passedGeneric},
		{Package: "a", Name: "outside", Reason: passedExternalTest},
		{Package: "b", Name: "helper", Reason: passedTestFile},
	}
	names := func(left []passedType) []string {
		var got []string
		for _, pt := range left {
			got = append(got, pt.Package+"."+pt.Name)
		}
		return got
	}
	// By the names the function gives its circuits.
	given := newAccounted()
	given.add("a", &packageResult{Given: []string{"helper", "Outer", "outside"}})
	if got, want := names(notGiven(passed, given, nil)), []string{"a.outside", "b.helper"}; !reflect.DeepEqual(got, want) {
		t.Errorf("notGiven = %v, want %v", got, want)
	}
	// By the circuits it returns: of a type of its test files, of a generic
	// type of its own, and of a generic type of another package.
	given = newAccounted()
	given.add("a", &packageResult{GivenInTests: []string{"helper"}, GivenGeneric: []string{"Outer"}})
	if got, want := names(notGiven(passed, given, nil)), []string{"a.outside", "b.helper"}; !reflect.DeepEqual(got, want) {
		t.Errorf("notGiven = %v, want %v", got, want)
	}
	given = newAccounted()
	given.add("b", &packageResult{GivenOf: []givenType{{"a", "Outer"}, {"a", "helper"}}})
	if got, want := names(notGiven(passed, given, nil)), []string{"a.helper", "a.outside", "b.helper"}; !reflect.DeepEqual(got, want) {
		t.Errorf("notGiven, a circuit from another package = %v, want %v", got, want)
	}
	// An instantiated type has the name of a type that is not generic when
	// a function declares it, and is not that type.
	given = newAccounted()
	given.add("a", &packageResult{GivenGeneric: []string{"helper"}, GivenInTests: []string{"Outer"}})
	if got := notGiven(passed, given, nil); len(got) != len(passed) {
		t.Errorf("notGiven, names of the other kind = %v, want all %d", names(got), len(passed))
	}
	if got := notGiven(passed, newAccounted(), nil); len(got) != len(passed) {
		t.Errorf("notGiven with nothing given = %d types, want all %d", len(got), len(passed))
	}

	// The function of a was not called: what it returns is not known.
	var got []string
	for _, pt := range notGiven(passed, newAccounted(), map[string]bool{"a": true, "b": false}) {
		got = append(got, pt.Package+"."+pt.Name)
	}
	if want := []string{"a.outside", "b.helper"}; !reflect.DeepEqual(got, want) {
		t.Errorf("notGiven, the function of a not called = %v, want %v", got, want)
	}

	// It may be the one that returns a circuit of a generic type another
	// package declares in a non-test file. One declared in a test file it
	// cannot reach.
	elsewhere := []passedType{
		{Package: "b", Name: "Shared", Reason: passedGeneric, file: "b.go"},
		{Package: "b", Name: "inTests", Reason: passedGeneric, file: "b_test.go"},
		{Package: "b", Name: "helper", Reason: passedTestFile, file: "b_test.go"},
	}
	got = nil
	for _, pt := range notGiven(elsewhere, newAccounted(), map[string]bool{"a": true}) {
		got = append(got, pt.Package+"."+pt.Name)
	}
	if want := []string{"b.inTests", "b.helper"}; !reflect.DeepEqual(got, want) {
		t.Errorf("notGiven, a generic type and the function of another package not called = %v, want %v", got, want)
	}
	if got := notGiven(elsewhere, newAccounted(), map[string]bool{"a": false}); len(got) != len(elsewhere) {
		t.Errorf("notGiven, every function called = %d types, want all %d", len(got), len(elsewhere))
	}
}

// TestPassedLines: the lines of the report, in full.
func TestPassedLines(t *testing.T) {
	shown := func(file string) string { return "src/" + file }
	if got := passedLines(nil, shown); got != nil {
		t.Errorf("passedLines of nothing = %q, want no line", got)
	}

	one := []passedType{{Package: "example.org/zk/merkle", PackageName: "merkle", Name: "pathCircuit", Reason: passedTestFile, file: "path_test.go", line: 14}}
	want := []string{
		"note: 1 type that has a Define method was passed over, and no line of the report is about it. To have it checked, return a circuit of it from GnarkspectCircuits, in a _test.go file of its package, or give -circuit an expression for it.",
		"note: example.org/zk/merkle: Define is in a _test.go file: pathCircuit (src/path_test.go:14)",
	}
	if got := passedLines(one, shown); !reflect.DeepEqual(got, want) {
		t.Errorf("passedLines =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	// What the first line says to do does not work for a type of the
	// external test package. With no other type it is not said.
	outside := []passedType{
		{Package: "example.org/zk/rec", PackageName: "rec", Name: "wrapper", Reason: passedExternalTest, file: "ext_test.go", line: 9},
		{Package: "example.org/zk/rec", PackageName: "rec", Name: "second", Reason: passedExternalTest, file: "ext_test.go", line: 20},
	}
	want = []string{
		"note: 2 types that have a Define method were passed over, and no line of the report is about them.",
		"note: example.org/zk/rec: declared in package rec_test; to have one checked, return a circuit of it from a GnarkspectCircuits declared in that package, or give -external-circuit an expression for it: wrapper (src/ext_test.go:9), second (src/ext_test.go:20)",
	}
	if got := passedLines(outside, shown); !reflect.DeepEqual(got, want) {
		t.Errorf("passedLines =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	want = []string{
		"note: 1 type that has a Define method was passed over, and no line of the report is about it.",
		"note: example.org/zk/rec: declared in package rec_test; to have one checked, return a circuit of it from a GnarkspectCircuits declared in that package, or give -external-circuit an expression for it: wrapper (src/ext_test.go:9)",
	}
	if got := passedLines(outside[:1], shown); !reflect.DeepEqual(got, want) {
		t.Errorf("passedLines =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	// One line for each package and reason: the packages in the order they
	// came in, and the reasons of a package in one order whatever the order
	// of its types.
	several := []passedType{
		{Package: "example.org/zk/rec", PackageName: "rec", Name: "wrapper", Reason: passedExternalTest, file: "ext_test.go", line: 9},
		{Package: "example.org/zk/rec", PackageName: "rec", Name: "Outer", Reason: passedGeneric, file: "outer.go", line: 21},
		{Package: "example.org/zk/rec", PackageName: "rec", Name: "inner", Reason: passedTestFile, file: "outer_test.go", line: 5},
		{Package: "example.org/zk/rec", PackageName: "rec", Name: "Inner", Reason: passedGeneric, file: "outer.go", line: 40},
		{Package: "example.org/zk/merkle", PackageName: "merkle", Name: "pathCircuit", Reason: passedTestFile, file: "path_test.go", line: 14},
		{Package: "example.org/zk/merkle", PackageName: "merkle", Name: "rootCircuit", Reason: passedTestFile, file: "root_test.go", line: 40},
	}
	want = []string{
		"note: 6 types that have a Define method were passed over, and no line of the report is about them. To have one checked, return a circuit of it from GnarkspectCircuits, in a _test.go file of its package, or give -circuit an expression for it.",
		"note: example.org/zk/rec: Define is in a _test.go file: inner (src/outer_test.go:5)",
		"note: example.org/zk/rec: generic, so a circuit of it needs type arguments: Outer (src/outer.go:21), Inner (src/outer.go:40)",
		"note: example.org/zk/rec: declared in package rec_test; to have one checked, return a circuit of it from a GnarkspectCircuits declared in that package, or give -external-circuit an expression for it: wrapper (src/ext_test.go:9)",
		"note: example.org/zk/merkle: Define is in a _test.go file: pathCircuit (src/path_test.go:14), rootCircuit (src/root_test.go:40)",
	}
	got := passedLines(several, shown)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("passedLines =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	// A report is saved as an allow file as it is, and the allow file passes
	// over the lines that start this way.
	for _, line := range got {
		if !strings.HasPrefix(line, "note: ") || strings.Contains(line, "\n") {
			t.Errorf("%q is not one line that starts with \"note: \"", line)
		}
	}
}

// The module of TestRunPassedOver.
const (
	passedMix = `package mix

import "github.com/consensys/gnark/frontend"

// Plain forgets its nonce, and is compiled from its zero value.
type Plain struct {
	X, Y  frontend.Variable
	Nonce frontend.Variable ` + "`gnark:\",public\"`" + `
}

func (c *Plain) Define(api frontend.API) error {
	api.AssertIsEqual(c.X, c.Y)
	return nil
}

// Outer needs a type argument.
type Outer[T any] struct {
	X, Y frontend.Variable
	Tag  T ` + "`gnark:\"-\"`" + `
}

func (c *Outer[T]) Define(api frontend.API) error {
	api.AssertIsEqual(c.X, c.Y)
	return nil
}
`
	passedMixTest = `package mix

import "github.com/consensys/gnark/frontend"

type inTest struct{ X, Y frontend.Variable }

func (c *inTest) Define(api frontend.API) error {
	api.AssertIsEqual(c.X, c.Y)
	return nil
}
`
	passedMixExternal = `package mix_test

import "github.com/consensys/gnark/frontend"

type ext struct{ X, Y frontend.Variable }

func (c *ext) Define(api frontend.API) error {
	api.AssertIsEqual(c.X, c.Y)
	return nil
}
`
	passedOnly = `package only

// Twice is not a circuit. The package has one in its tests alone.
func Twice(n int) int { return 2 * n }
`
	passedOnlyTest = `package only

import "github.com/consensys/gnark/frontend"

type Helper struct{ X, Y frontend.Variable }

func (c *Helper) Define(api frontend.API) error {
	api.AssertIsEqual(c.X, c.Y)
	return nil
}
`
	passedOutside = `package outside

// Half is not a circuit. The package has one in its external tests alone.
func Half(n int) int { return n / 2 }
`
	passedOutsideTest = `package outside_test

import "github.com/consensys/gnark/frontend"

type Ext struct{ X, Y frontend.Variable }

func (c *Ext) Define(api frontend.API) error {
	api.AssertIsEqual(c.X, c.Y)
	return nil
}
`
	// The test file of asked does not compile, so its GnarkspectCircuits is
	// never called.
	passedAskedTest = `package asked

import "github.com/consensys/gnark/frontend"

type returned struct{ X, Y frontend.Variable }

func (c *returned) Define(api frontend.API) error {
	api.AssertIsEqual(c.X, c.Y)
	return nil
}

func GnarkspectCircuits() map[string]frontend.Circuit {
	return map[string]frontend.Circuit{"returned": &returned{}}
}

var _ int = "does not compile"
`
	// The test file of unasked does not compile either, and the package has
	// no GnarkspectCircuits that could have returned a circuit of helper.
	passedUnasked = `package unasked

import "github.com/consensys/gnark/frontend"

type Plain struct{ X, Y frontend.Variable }

func (c *Plain) Define(api frontend.API) error {
	api.AssertIsEqual(c.X, c.Y)
	return nil
}
`
	passedUnaskedTest = `package unasked

import "github.com/consensys/gnark/frontend"

type helper struct{ X, Y frontend.Variable }

func (c *helper) Define(api frontend.API) error {
	api.AssertIsEqual(c.X, c.Y)
	return nil
}

var _ int = "does not compile"
`
	// The function of failed panics before it returns the circuit.
	passedFailedTest = `package failed

import "github.com/consensys/gnark/frontend"

type returned struct{ X, Y frontend.Variable }

func (c *returned) Define(api frontend.API) error {
	api.AssertIsEqual(c.X, c.Y)
	return nil
}

func GnarkspectCircuits() map[string]frontend.Circuit {
	var sizes map[string]int
	sizes["returned"] = 3
	return map[string]frontend.Circuit{"returned": &returned{}}
}
`
	// A generic type of one package, and the package that gives a circuit
	// of it.
	passedLib = `package lib

import "github.com/consensys/gnark/frontend"

type Shared[T any] struct {
	X, Y frontend.Variable
	Tag  T ` + "`gnark:\"-\"`" + `
}

func (c *Shared[T]) Define(api frontend.API) error {
	api.AssertIsEqual(c.X, c.Y)
	return nil
}
`
	passedApp = `package app

import "github.com/consensys/gnark/frontend"

type Plain struct{ X, Y frontend.Variable }

func (c *Plain) Define(api frontend.API) error {
	api.AssertIsEqual(c.X, c.Y)
	return nil
}
`
	passedAppTest = `package app

import (
	"example.org/target/lib"
	"github.com/consensys/gnark/frontend"
)

func GnarkspectCircuits() map[string]frontend.Circuit {
	return map[string]frontend.Circuit{"Shared/int": &lib.Shared[int]{}}
}
`
	// The function of local returns a circuit of a type it declares itself
	// under the name of a type of the test file. No circuit of that one is
	// in the run.
	passedLocal = `package local

import "github.com/consensys/gnark/frontend"

type Plain struct{ X, Y frontend.Variable }

func (c *Plain) Define(api frontend.API) error {
	api.AssertIsEqual(c.X, c.Y)
	return nil
}
`
	passedLocalTest = `package local

import "github.com/consensys/gnark/frontend"

type helper struct{ X, Y, Forgotten frontend.Variable }

func (c *helper) Define(api frontend.API) error {
	api.AssertIsEqual(c.X, c.Y)
	return nil
}

func GnarkspectCircuits() map[string]frontend.Circuit {
	type helper struct{ Plain }
	return map[string]frontend.Circuit{"sized": &helper{}}
}
`
	// The types of the test file of shadow have the names of variables of
	// the generated test.
	passedShadow = `package shadow

import "github.com/consensys/gnark/frontend"

type Plain struct{ X, Y frontend.Variable }

func (c *Plain) Define(api frontend.API) error {
	api.AssertIsEqual(c.X, c.Y)
	return nil
}
`
	passedShadowTest = `package shadow

import "github.com/consensys/gnark/frontend"

type result struct{ X, Y frontend.Variable }

func (c *result) Define(api frontend.API) error { api.AssertIsEqual(c.X, c.Y); return nil }

type circuits struct{ X, Y frontend.Variable }

func (c *circuits) Define(api frontend.API) error { api.AssertIsEqual(c.X, c.Y); return nil }

type err struct{ X, Y frontend.Variable }

func (c *err) Define(api frontend.API) error { api.AssertIsEqual(c.X, c.Y); return nil }

type t struct{ X, Y frontend.Variable }

func (c *t) Define(api frontend.API) error { api.AssertIsEqual(c.X, c.Y); return nil }

type listed struct{ X, Y frontend.Variable }

func (c *listed) Define(api frontend.API) error { api.AssertIsEqual(c.X, c.Y); return nil }

type given struct{ X, Y frontend.Variable }

func (c *given) Define(api frontend.API) error { api.AssertIsEqual(c.X, c.Y); return nil }

type labels struct{ X, Y frontend.Variable }

func (c *labels) Define(api frontend.API) error { api.AssertIsEqual(c.X, c.Y); return nil }

type allowed struct{ X, Y frontend.Variable }

func (c *allowed) Define(api frontend.API) error { api.AssertIsEqual(c.X, c.Y); return nil }

type skipped struct{ X, Y frontend.Variable }

func (c *skipped) Define(api frontend.API) error { api.AssertIsEqual(c.X, c.Y); return nil }

type checked struct{ X, Y frontend.Variable }

func (c *checked) Define(api frontend.API) error { api.AssertIsEqual(c.X, c.Y); return nil }

type moved struct{ X, Y frontend.Variable }

func (c *moved) Define(api frontend.API) error { api.AssertIsEqual(c.X, c.Y); return nil }

type witnesses struct{ X, Y frontend.Variable }

func (c *witnesses) Define(api frontend.API) error { api.AssertIsEqual(c.X, c.Y); return nil }

func GnarkspectCircuits() map[string]frontend.Circuit {
	return map[string]frontend.Circuit{"sized": &result{}}
}
`
	// The function of localgen returns an instantiated circuit of a generic
	// type it declares itself under the name of a type of the test file
	// that is not generic.
	passedLocalGen = `package localgen

import "github.com/consensys/gnark/frontend"

type Plain struct{ X, Y frontend.Variable }

func (c *Plain) Define(api frontend.API) error {
	api.AssertIsEqual(c.X, c.Y)
	return nil
}
`
	passedLocalGenTest = `package localgen

import "github.com/consensys/gnark/frontend"

type helper struct{ X, Y, Forgotten frontend.Variable }

func (c *helper) Define(api frontend.API) error {
	api.AssertIsEqual(c.X, c.Y)
	return nil
}

func GnarkspectCircuits() map[string]frontend.Circuit {
	type helper[T any] struct {
		Plain
		Tag T ` + "`gnark:\"-\"`" + `
	}
	return map[string]frontend.Circuit{"sized": &helper[int]{}}
}
`
	// A function of maker declares a type under the name of a type of
	// maker's test file, and another package returns a circuit of it.
	passedMaker = `package maker

import "github.com/consensys/gnark/frontend"

type Plain struct{ X, Y frontend.Variable }

func (c *Plain) Define(api frontend.API) error {
	api.AssertIsEqual(c.X, c.Y)
	return nil
}

func New() frontend.Circuit {
	type helper struct{ Plain }
	return &helper{}
}
`
	passedMakerTest = `package maker

import "github.com/consensys/gnark/frontend"

type helper struct{ X, Y, Forgotten frontend.Variable }

func (c *helper) Define(api frontend.API) error {
	api.AssertIsEqual(c.X, c.Y)
	return nil
}
`
	passedTaker = `package taker

import "github.com/consensys/gnark/frontend"

type Plain struct{ X, Y frontend.Variable }

func (c *Plain) Define(api frontend.API) error {
	api.AssertIsEqual(c.X, c.Y)
	return nil
}
`
	passedTakerTest = `package taker

import (
	"example.org/target/maker"
	"github.com/consensys/gnark/frontend"
)

func GnarkspectCircuits() map[string]frontend.Circuit {
	return map[string]frontend.Circuit{"made": maker.New()}
}
`
	passedGiven = `package given

import "github.com/consensys/gnark/frontend"

type Base struct{ X, Y frontend.Variable }

func (c *Base) Define(api frontend.API) error {
	api.AssertIsEqual(c.X, c.Y)
	return nil
}

type Gen[T any] struct {
	X, Y frontend.Variable
	Tag  T ` + "`gnark:\"-\"`" + `
}

func (c *Gen[T]) Define(api frontend.API) error {
	api.AssertIsEqual(c.X, c.Y)
	return nil
}
`
	passedGivenTest = `package given

import "github.com/consensys/gnark/frontend"

type Wrapped struct{ X, Y frontend.Variable }

func (c *Wrapped) Define(api frontend.API) error {
	api.AssertIsEqual(c.X, c.Y)
	return nil
}

type ByName struct{ X, Y frontend.Variable }

func (c *ByName) Define(api frontend.API) error {
	api.AssertIsEqual(c.X, c.Y)
	return nil
}

// Every type of the package that is not compiled from its zero value is
// accounted for: two by a circuit of the type, one by its name alone.
func GnarkspectCircuits() map[string]frontend.Circuit {
	return map[string]frontend.Circuit{
		"Wrapped": &Wrapped{},
		"Gen/int": &Gen[int]{},
		"ByName":  &Wrapped{},
	}
}
`
)

// TestRunPassedOver: a run names the types with a Define method that it made
// no circuit of, after the packages and before the line that counts the
// circuits, and in the JSON document. They change neither the exit status
// nor what the report says about the circuits that were checked.
func TestRunPassedOver(t *testing.T) {
	if v := os.Getenv("GNARKSPECT_WANT_GNARK"); v != "" {
		t.Skipf("scripts/test-gnark-versions.sh runs the command on gnark %s itself", v)
	}
	dir := targetModule(t)
	write(t, filepath.Join(dir, "mix", "mix.go"), passedMix)
	write(t, filepath.Join(dir, "mix", "mix_test.go"), passedMixTest)
	write(t, filepath.Join(dir, "mix", "ext_test.go"), passedMixExternal)
	write(t, filepath.Join(dir, "only", "only.go"), passedOnly)
	write(t, filepath.Join(dir, "only", "only_test.go"), passedOnlyTest)
	write(t, filepath.Join(dir, "given", "given.go"), passedGiven)
	write(t, filepath.Join(dir, "given", "given_test.go"), passedGivenTest)
	enter(t, dir)

	at := func(file, source, declared string) string {
		return fmt.Sprintf("%s:%d", filepath.FromSlash(file), lineOf(t, source, declared))
	}
	const todo = " To have one checked, return a circuit of it from GnarkspectCircuits, in a _test.go file of its package, or give -circuit an expression for it.\n"
	mixLines := "note: example.org/target/mix: Define is in a _test.go file: inTest (" + at("mix/mix_test.go", passedMixTest, "type inTest ") + ")\n" +
		"note: example.org/target/mix: generic, so a circuit of it needs type arguments: Outer (" + at("mix/mix.go", passedMix, "type Outer[") + ")\n" +
		"note: example.org/target/mix: declared in package mix_test; to have one checked, return a circuit of it from a GnarkspectCircuits declared in that package, or give -external-circuit an expression for it: ext (" + at("mix/ext_test.go", passedMixExternal, "type ext ") + ")\n"
	onlyLine := "note: example.org/target/only: Define is in a _test.go file: Helper (" + at("only/only_test.go", passedOnlyTest, "type Helper ") + ")\n"
	whole := "note: 4 types that have a Define method were passed over, and no line of the report is about them." + todo + mixLines + onlyLine

	// The report of the first case, to be read back as an allow file.
	saved := filepath.Join(t.TempDir(), "saved.txt")
	var report, stderr bytes.Buffer
	if code := run(nil, &report, &stderr); code != exitFindings {
		t.Fatalf("exit status %d, want %d\nstdout:\n%s\nstderr:\n%s", code, exitFindings, report.String(), stderr.String())
	}
	write(t, saved, report.String())

	// A skipped entry is for a circuit the run would compile. One that names
	// a type that was passed over matches nothing, like any other entry
	// about a circuit that is not there.
	skipsPassed := filepath.Join(t.TempDir(), "skips.txt")
	write(t, skipsPassed, "# example.org/target/mix\n== inTest\nskipped: a helper of the tests\n")

	runCasesIn(t, dir, []runCase{
		{
			// Plain has a finding, and the exit status is the one of that
			// finding: the types that were passed over do not make it 2.
			name: "no arguments",
			args: nil,
			code: exitFindings,
			stdout: []string{
				"# example.org/target/given\n== Base\n",
				"== ByName\n", "== Gen/int\n", "== Wrapped\n",
				"# example.org/target/mix\n== Plain\n",
				`unconstrained-input: public input "Nonce"`,
				// After the last circuit, and before the line that counts
				// them, which is the last one.
				whole + plainRun + "gnarkspect: 5 circuits in 2 packages: 1 with unconstrained inputs, 0 with unused hint outputs, 0 could not be checked\n",
			},
			once: []string{"passed over"},
			// The package with a circuit in its tests alone has no report,
			// and the types the function of given accounts for no line.
			notStdouts: []string{"# example.org/target/only", "example.org/target/given: ", "Wrapped (", "Gen (", "ByName (", "error:"},
		},
		{
			name: "one package",
			args: []string{"./mix"},
			code: exitFindings,
			stdout: []string{
				"note: 3 types that have a Define method were passed over, and no line of the report is about them." + todo + mixLines,
			},
			// One circuit has no line that counts it, and the note is last.
			notStdouts: []string{"Helper", " circuits in "},
		},
		{
			name:       "a package whose function accounts for every type",
			args:       []string{"./given"},
			code:       exitClean,
			stdout:     []string{"gnarkspect: 4 circuits in 1 package: 0 with unconstrained inputs"},
			notStdouts: []string{"passed over", "note:"},
		},
		{
			// A run of the circuits it names misses none.
			name:       "with -circuit",
			args:       []string{"-circuit", "Plain", "./mix"},
			code:       exitFindings,
			stdout:     []string{"== Plain\n"},
			notStdouts: []string{"passed over"},
		},
		{
			// A type in a test file is named with -circuit like any other,
			// and a generic one by an expression, which is what the note
			// says to do.
			name:       "the types the note names, given to -circuit",
			args:       []string{"-circuit", "inTest", "-circuit", "&Outer[int]{}", "./mix"},
			code:       exitClean,
			stdout:     []string{"== inTest\ngnarkspect: gnark v0.9.0, R1CS, ", "== &Outer[int]{}\ngnarkspect: gnark v0.9.0, R1CS, "},
			notStdouts: []string{"passed over", "error:"},
		},
		{
			// Nothing to check is an error, and the types that are there
			// come under its message.
			name:       "a package with a circuit in its tests alone",
			args:       []string{"./only"},
			code:       exitError,
			stderr:     "gnarkspect: no type in example.org/target/only has a Define(frontend.API) error method; a circuit defined in a _test.go file has to be returned by GnarkspectCircuits or named with -circuit\nnote: 1 type that has a Define method was passed over, and no line of the report is about it. To have it checked, return a circuit of it from GnarkspectCircuits, in a _test.go file of its package, or give -circuit an expression for it.\n" + onlyLine,
			notStdouts: []string{"note:"},
		},
		{
			name:   "a skipped entry for a type that was passed over",
			args:   []string{"-allow", skipsPassed, "./mix"},
			code:   exitError,
			stdout: []string{"inTest (" + at("mix/mix_test.go", passedMixTest, "type inTest ") + ")"},
			stderr: "example.org/target/mix has no circuit inTest; delete the line",
		},
		{
			// The report of the first case as the allow file: its note lines
			// are not read, the finding it has is accepted, and the notes are
			// printed again.
			name:       "the saved report as the allow file",
			args:       []string{"-allow", saved},
			code:       exitClean,
			stdout:     []string{"0 unconstrained, 1 allowed", whole},
			notStdouts: []string{"unconstrained-input:"},
			notStderrs: []string{saved},
		},
	})

	t.Run("-json", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		if code := run([]string{"-json"}, &stdout, &stderr); code != exitFindings {
			t.Errorf("exit status %d, want %d", code, exitFindings)
		}
		var doc struct {
			ExitStatus int `json:"exit_status"`
			Summary    struct {
				Circuits   int `json:"circuits"`
				NotChecked int `json:"not_checked"`
			} `json:"summary"`
			PassedOver []struct {
				Package, Type, Reason string
				Position              struct {
					File         string
					Line, Column int
				}
			} `json:"passed_over"`
		}
		if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil {
			t.Fatalf("%v\n%s", err, stdout.String())
		}
		if doc.ExitStatus != exitFindings || doc.Summary.Circuits != 5 || doc.Summary.NotChecked != 0 {
			t.Errorf("exit_status %d, %d circuits, %d not checked; want %d, 5, 0", doc.ExitStatus, doc.Summary.Circuits, doc.Summary.NotChecked, exitFindings)
		}
		var got []string
		for _, p := range doc.PassedOver {
			got = append(got, fmt.Sprintf("%s %s %s %s:%d", p.Package, p.Type, p.Reason, p.Position.File, p.Position.Line))
			if p.Position.Column < 1 {
				t.Errorf("%s: column %d", p.Type, p.Position.Column)
			}
		}
		want := []string{
			"example.org/target/mix ext external-test-package " + at("mix/ext_test.go", passedMixExternal, "type ext "),
			"example.org/target/mix Outer generic " + at("mix/mix.go", passedMix, "type Outer["),
			"example.org/target/mix inTest test-file " + at("mix/mix_test.go", passedMixTest, "type inTest "),
			"example.org/target/only Helper test-file " + at("only/only_test.go", passedOnlyTest, "type Helper "),
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("passed_over =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
		if strings.Contains(stdout.String(), "note:") {
			t.Errorf("the document has a line of the text report:\n%s", stdout.String())
		}

		// A run with nothing passed over has no such field.
		stdout.Reset()
		stderr.Reset()
		if code := run([]string{"-json", "./given"}, &stdout, &stderr); code != exitClean {
			t.Errorf("./given: exit status %d, want %d", code, exitClean)
		}
		if strings.Contains(stdout.String(), "passed_over") {
			t.Errorf("./given: the document has passed_over:\n%s", stdout.String())
		}
	})

	// Packages the cases above do not run on, written after them.
	write(t, filepath.Join(dir, "outside", "outside.go"), passedOutside)
	write(t, filepath.Join(dir, "outside", "ext_test.go"), passedOutsideTest)
	write(t, filepath.Join(dir, "asked", "asked_test.go"), passedAskedTest)
	write(t, filepath.Join(dir, "unasked", "unasked.go"), passedUnasked)
	write(t, filepath.Join(dir, "unasked", "unasked_test.go"), passedUnaskedTest)
	write(t, filepath.Join(dir, "failed", "failed_test.go"), passedFailedTest)
	write(t, filepath.Join(dir, "lib", "lib.go"), passedLib)
	write(t, filepath.Join(dir, "app", "app.go"), passedApp)
	write(t, filepath.Join(dir, "app", "app_test.go"), passedAppTest)
	write(t, filepath.Join(dir, "local", "local.go"), passedLocal)
	write(t, filepath.Join(dir, "local", "local_test.go"), passedLocalTest)
	write(t, filepath.Join(dir, "shadow", "shadow.go"), passedShadow)
	write(t, filepath.Join(dir, "shadow", "shadow_test.go"), passedShadowTest)
	write(t, filepath.Join(dir, "localgen", "localgen.go"), passedLocalGen)
	write(t, filepath.Join(dir, "localgen", "localgen_test.go"), passedLocalGenTest)
	write(t, filepath.Join(dir, "maker", "maker.go"), passedMaker)
	write(t, filepath.Join(dir, "maker", "maker_test.go"), passedMakerTest)
	write(t, filepath.Join(dir, "taker", "taker.go"), passedTaker)
	write(t, filepath.Join(dir, "taker", "taker_test.go"), passedTakerTest)
	helperNote := func(pkg, source string) string {
		return "note: 1 type that has a Define method was passed over, and no line of the report is about it. To have it checked, return a circuit of it from GnarkspectCircuits, in a _test.go file of its package, or give -circuit an expression for it.\n" +
			"note: example.org/target/" + pkg + ": Define is in a _test.go file: helper (" + at(pkg+"/"+pkg+"_test.go", source, "type helper ") + ")\n"
	}
	runCasesIn(t, dir, []runCase{
		{
			// What the first line of the note says to do elsewhere cannot be
			// done for a type of the external test package, and is not said.
			name: "a package with a circuit in its external tests alone",
			args: []string{"./outside"},
			code: exitError,
			stderr: "gnarkspect: no type in example.org/target/outside has a Define(frontend.API) error method; a circuit defined in a _test.go file has to be returned by GnarkspectCircuits or named with -circuit\n" +
				"note: 1 type that has a Define method was passed over, and no line of the report is about it.\n" +
				"note: example.org/target/outside: declared in package outside_test; to have one checked, return a circuit of it from a GnarkspectCircuits declared in that package, or give -external-circuit an expression for it: Ext (" + at("outside/ext_test.go", passedOutsideTest, "type Ext ") + ")\n",
			notStdouts: []string{"note:"},
		},
		{
			// The function that returns a circuit of the type was not
			// called, so the run does not say that nothing returns one.
			name:       "a package whose GnarkspectCircuits was not called",
			args:       []string{"./asked"},
			code:       exitError,
			stdout:     []string{"# example.org/target/asked\nerror: the generated test did not run\n"},
			notStdouts: []string{"passed over", "note:", "returned ("},
		},
		{
			// The report has a circuit of the generic type, from the
			// function of another package, and does not say it has none.
			name:       "a generic type that another package gives a circuit of",
			args:       []string{"./lib", "./app"},
			code:       exitClean,
			stdout:     []string{"# example.org/target/app\n== Plain\n", "== Shared/int\ngnarkspect: gnark v0.9.0, R1CS, "},
			notStdouts: []string{"passed over", "note:", "error:"},
		},
		{
			// A type that a function declares is not the type of the test
			// file that has its name.
			name: "a circuit of a function's own type with the name of a type in a test file",
			args: []string{"./local"},
			code: exitClean,
			stdout: []string{
				"== sized\n",
				"note: 1 type that has a Define method was passed over, and no line of the report is about it. To have it checked, return a circuit of it from GnarkspectCircuits, in a _test.go file of its package, or give -circuit an expression for it.\n" +
					"note: example.org/target/local: Define is in a _test.go file: helper (" + at("local/local_test.go", passedLocalTest, "type helper ") + ")\n",
			},
		},
		{
			// The generated test has variables of its own. A type of a test
			// file that has the name of one is that type all the same: the
			// test builds, the one the function returns is not named and
			// the others are.
			name: "types of a test file named like the variables of the generated test",
			args: []string{"./shadow"},
			code: exitClean,
			stdout: []string{
				"== Plain\n", "== sized\n",
				"note: 11 types that have a Define method were passed over, and no line of the report is about them.",
				"note: example.org/target/shadow: Define is in a _test.go file: circuits (" + at("shadow/shadow_test.go", passedShadowTest, "type circuits ") + "), err (",
				"), t (", "), listed (", "), given (", "), labels (", "), allowed (", "), skipped (", "), checked (", "), moved (",
				"), witnesses (" + at("shadow/shadow_test.go", passedShadowTest, "type witnesses ") + ")\n" +
					plainRun + "gnarkspect: 2 circuits in 1 package: 0 with unconstrained inputs, 0 with unused hint outputs, 0 could not be checked\n",
			},
			notStdouts: []string{"result (", "error:"},
		},
		{
			// An instantiated type that a function declares has the name
			// of the type of the test file, and is not it.
			name:   "an instantiated circuit of a function's own type with the name of a type in a test file",
			args:   []string{"./localgen"},
			code:   exitClean,
			stdout: []string{"== sized\n", helperNote("localgen", passedLocalGenTest)},
		},
		{
			// No other package can return a circuit of a type of a test
			// file, whatever the name of the type it returns.
			name:   "a circuit another package returns, of a type with the name of a type in a test file",
			args:   []string{"./maker", "./taker"},
			code:   exitClean,
			stdout: []string{"== made\n", helperNote("maker", passedMakerTest)},
		},
		{
			// A function that failed may be the one that returns a circuit
			// of the generic type, and the run does not say that none does.
			name:       "a generic type and a package whose GnarkspectCircuits panics",
			args:       []string{"./lib", "./failed"},
			code:       exitError,
			stdout:     []string{"# example.org/target/failed\nerror: GnarkspectCircuits: panic: assignment to entry in nil map\n"},
			notStdouts: []string{"passed over", "note:", "Shared ("},
		},
		{
			// Alone, the package of the generic type has nothing to check,
			// and the type is named under the error.
			name:   "the package of that generic type alone",
			args:   []string{"./lib"},
			code:   exitError,
			stderr: "note: example.org/target/lib: generic, so a circuit of it needs type arguments: Shared (" + at("lib/lib.go", passedLib, "type Shared[") + ")\n",
		},
		{
			// A function that fails says no more about what it returns
			// than one that was not called.
			name:       "a package whose GnarkspectCircuits panics",
			args:       []string{"./failed"},
			code:       exitError,
			stdout:     []string{"# example.org/target/failed\nerror: GnarkspectCircuits: panic: assignment to entry in nil map\n"},
			notStdouts: []string{"passed over", "note:", "returned ("},
		},
		{
			// Without such a function nothing could have returned one, and
			// the type is named although the test did not run.
			name: "a package without GnarkspectCircuits whose test did not run",
			args: []string{"./unasked"},
			code: exitError,
			stdout: []string{
				"# example.org/target/unasked\nerror: the generated test did not run\n" +
					"note: 1 type that has a Define method was passed over, and no line of the report is about it. To have it checked, return a circuit of it from GnarkspectCircuits, in a _test.go file of its package, or give -circuit an expression for it.\n" +
					"note: example.org/target/unasked: Define is in a _test.go file: helper (" + at("unasked/unasked_test.go", passedUnaskedTest, "type helper ") + ")\n",
			},
		},
	})
}
