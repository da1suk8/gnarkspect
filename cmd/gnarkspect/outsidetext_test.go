package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// What every first line of the report about the packages the run was not
// given says after its counts.
const outsideAdvice = " -json lists every such type, under not_in_run. To have a run look at a package, give it to the run; a run on ./... in the directory of go.mod is given every package that is counted here."

// The lines a report can have about the packages the run was not given, each
// as the whole of its line: the counts, the files that were not read, a
// package with its types, the packages without a line, and the two lines of
// a run that did not look.
var (
	notGivenCounts  = regexp.MustCompile(`^note: (1 type that has a Define method is declared in 1 package|[0-9]+ types that have a Define method are declared in [0-9]+ packages?) of the module that the run was not given: [0-9]+ in non-test files and [0-9]+ in _test\.go files\.` + regexp.QuoteMeta(outsideAdvice) + `$`)
	notGivenUnread  = regexp.MustCompile(`^note: (1 file of 1 package of the module that the run was not given was not read for what it declares|[0-9]+ files of [0-9]+ packages? of the module that the run was not given were not read for what they declare), and the types declared there are not known: .+$`)
	notGivenPackage = regexp.MustCompile(`^note: [^ ]+: not given to the run: .+$`)
	notGivenRest    = regexp.MustCompile(`^note: and [0-9]+ more packages? that the run was not given, which ha(s|ve) [0-9]+ of those types in non-test files and [0-9]+ in _test\.go files$`)
)

// apartFromNotGiven returns a report without the lines about the packages
// the run was not given. The tests that were written before a report had
// those lines compare a report, or look for a text in it, apart from them:
// what the lines say depends on every package of the module a test shares
// with others, and it is held by TestRunNotGiven and TestOutsideLines.
//
// It takes out those lines and no other, and fails the test unless they are
// where a report has them and shaped as one has them: next to each other,
// after every line of a package and of a type that was passed over, before
// the lines about the run, and either the one line of a run that did not
// look, or the counts, the files that were not read, at most
// outsidePackagesNamed packages and the line for the rest, in that order.
func apartFromNotGiven(t *testing.T, stdout string) string {
	t.Helper()
	lines := strings.SplitAfter(stdout, "\n")
	kind := func(line string) string {
		line = strings.TrimSuffix(line, "\n")
		switch {
		case line == outsideNamedRun, line == outsideNotListed:
			return "alone"
		case notGivenCounts.MatchString(line):
			return "counts"
		case notGivenUnread.MatchString(line):
			return "unread"
		case notGivenRest.MatchString(line):
			return "rest"
		case notGivenPackage.MatchString(line):
			return "package"
		}
		return ""
	}
	first, last, shape := -1, -1, []string{}
	for i, line := range lines {
		if k := kind(line); k != "" {
			if first < 0 {
				first = i
			}
			last = i
			shape = append(shape, k)
		}
	}
	if first < 0 {
		return stdout
	}
	bad := func(why string) string {
		t.Helper()
		t.Errorf("the lines about the packages the run was not given %s:\n%s", why, stdout)
		return stdout
	}
	if last-first+1 != len(shape) {
		return bad("are not next to each other")
	}
	// The shape: one line alone, or counts, unread, packages, rest.
	at, packages := 0, 0
	for _, want := range []string{"alone", "counts", "unread"} {
		if at < len(shape) && shape[at] == want {
			at++
			if want == "alone" && len(shape) > 1 {
				return bad("say that the run did not look and name packages all the same")
			}
		}
	}
	for at < len(shape) && shape[at] == "package" {
		at, packages = at+1, packages+1
	}
	if at < len(shape) && shape[at] == "rest" && packages == outsidePackagesNamed {
		at++
	}
	if at != len(shape) || packages > outsidePackagesNamed || (packages > 0 && shape[0] != "counts") {
		return bad(fmt.Sprintf("are not in the order a report has them in (%s)", strings.Join(shape, ", ")))
	}
	for _, line := range lines[:first] {
		if strings.HasPrefix(line, "gnarkspect: no circuit was checked") || strings.HasPrefix(line, "gnarkspect: a circuit without a finding") {
			return bad("come after the lines about the run")
		}
	}
	for _, line := range lines[last+1:] {
		if line != "" && !strings.HasPrefix(line, "gnarkspect: ") {
			return bad("come before a line that is not about the run")
		}
	}
	return strings.Join(lines[:first], "") + strings.Join(lines[last+1:], "")
}

// TestApartFromNotGiven holds that the tests which compare a report apart
// from the lines about the packages the run was not given lose those lines
// and nothing else.
func TestApartFromNotGiven(t *testing.T) {
	const (
		circuit = "# example.org/zk/pay\n== Pay\ngnarkspect: gnark v0.9.0, R1CS, 1 constraints, 1 public and 1 secret inputs: 0 unconstrained; no hints\n"
		passed  = "note: 1 type that has a Define method was passed over, and no line of the report is about it. To have it checked, return a circuit of it from GnarkspectCircuits, in a _test.go file of its package, or give -circuit an expression for it.\n" +
			"note: example.org/zk/pay: Define is in a _test.go file: helper (pay/pay_test.go:5)\n"
		plonk = "note: for a public input, a PLONK verifier accepts only the value it is given\n"
	)
	found := []outsidePackage{{Package: "example.org/zk/shut", Unparsed: []string{"shut/shut.go"}}}
	for i := 0; i <= outsidePackagesNamed; i++ {
		found = append(found, outsidePackage{Package: fmt.Sprintf("example.org/zk/p%d", i), Types: []outsideType{{Name: "C", file: "c.go", line: 5}}})
	}
	block := func(found []outsidePackage) string {
		return strings.Join(outsideLines(found, func(file string) string { return file }), "\n") + "\n"
	}
	for _, tc := range []struct{ name, before, lines, after string }{
		{"no such line", circuit + plonk + passed, "", plainRun},
		{"every kind of line", circuit + plonk + passed, block(found), plainRun + "gnarkspect: 2 circuits in 1 package: 0 with unconstrained inputs, 0 with unused hint outputs, 0 could not be checked\n"},
		{"the counts and a package", circuit, block(found[1:2]), plainRun},
		{"files alone", circuit, block(found[:1]), plainRun},
		{"at the end of a report", "# example.org/zk/pay\nerror: the generated test did not run\n", block(found[1:3]), ""},
		{"a run of the circuits it names", circuit, outsideNamedRun + "\n", plainRun},
		{"a listing that failed", circuit, outsideNotListed + "\n", plainRun},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, want := apartFromNotGiven(t, tc.before+tc.lines+tc.after), tc.before+tc.after; got != want {
				t.Errorf("apart from the lines the report is\n%s\nwant\n%s", got, want)
			}
		})
	}
}

// TestOutsideLines holds the lines of the text report about the packages a
// run was not given: what they count, what they name and where they stop
// naming.
func TestOutsideLines(t *testing.T) {
	shown := func(file string) string { return "src/" + file }
	lines := func(t *testing.T, found []outsidePackage, want ...string) {
		t.Helper()
		got := outsideLines(found, shown)
		if !reflect.DeepEqual(got, want) {
			t.Errorf("outsideLines =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
		for _, line := range got {
			if !strings.HasPrefix(line, "note: ") || strings.Contains(line, "\n") {
				t.Errorf("a line that an allow file would read: %q", line)
			}
		}
		noIDs(t, got)
	}
	// typ is a type declared at a line of a file.
	typ := func(name, file string, line int) outsideType {
		return outsideType{Name: name, file: file, line: line, column: 6}
	}

	t.Run("no package", func(t *testing.T) {
		lines(t, nil)
		lines(t, []outsidePackage{})
	})

	// One type: the line counts it as one, and says which kind of file it
	// is in by the two numbers, as every first line does.
	t.Run("one type", func(t *testing.T) {
		lines(t, []outsidePackage{{Package: "example.org/zk/merkle", Types: []outsideType{typ("Merkle", "merkle/merkle.go", 8)}}},
			"note: 1 type that has a Define method is declared in 1 package of the module that the run was not given: 1 in non-test files and 0 in _test.go files."+outsideAdvice,
			"note: example.org/zk/merkle: not given to the run: Merkle (src/merkle/merkle.go:8)",
		)
		lines(t, []outsidePackage{{Package: "example.org/zk/merkle", Types: []outsideType{typ("pathCircuit", "merkle/path_test.go", 14)}}},
			"note: 1 type that has a Define method is declared in 1 package of the module that the run was not given: 0 in non-test files and 1 in _test.go files."+outsideAdvice,
			"note: example.org/zk/merkle: not given to the run: pathCircuit (src/merkle/path_test.go:14)",
		)
	})

	// The types of non-test files are counted apart from those of test
	// files, and come first in the line of their package, whatever the names
	// of the files. The packages that have a type in a non-test file come
	// before the others.
	t.Run("the order", func(t *testing.T) {
		lines(t, []outsidePackage{
			{Package: "example.org/zk/aux", Types: []outsideType{typ("wrap", "aux/aux_test.go", 5)}},
			{Package: "example.org/zk/merkle", Types: []outsideType{
				typ("inTest", "merkle/a_test.go", 30),
				typ("Merkle", "merkle/merkle.go", 8),
				typ("Gen", "merkle/merkle.go", 20),
				typ("ext", "merkle/x_test.go", 9),
			}},
			{Package: "example.org/zk/bench", Types: []outsideType{typ("probe", "bench/bench_test.go", 7)}},
			{Package: "example.org/zk/rec", Types: []outsideType{typ("Outer", "rec/outer.go", 21)}},
		},
			"note: 7 types that have a Define method are declared in 4 packages of the module that the run was not given: 3 in non-test files and 4 in _test.go files."+outsideAdvice,
			"note: example.org/zk/merkle: not given to the run: Merkle (src/merkle/merkle.go:8), Gen (src/merkle/merkle.go:20), inTest (src/merkle/a_test.go:30), ext (src/merkle/x_test.go:9)",
			"note: example.org/zk/rec: not given to the run: Outer (src/rec/outer.go:21)",
			"note: example.org/zk/aux: not given to the run: wrap (src/aux/aux_test.go:5)",
			"note: example.org/zk/bench: not given to the run: probe (src/bench/bench_test.go:7)",
		)
	})

	// A line names outsideTypesNamed types and counts the others. As many
	// types as that are all named.
	t.Run("the types of a package past the bound", func(t *testing.T) {
		var types []outsideType
		var named []string
		for i := 1; i <= outsideTypesNamed+3; i++ {
			types = append(types, typ(fmt.Sprintf("T%d", i), "big/big.go", 10*i))
			if i <= outsideTypesNamed {
				named = append(named, fmt.Sprintf("T%d (src/big/big.go:%d)", i, 10*i))
			}
		}
		// Two types of a test file, which come after those of the non-test
		// file and so are among the ones that are counted.
		all := append([]outsideType{typ("early", "big/a_test.go", 3), typ("other", "big/a_test.go", 9)}, types...)
		lines(t, []outsidePackage{{Package: "example.org/zk/big", Types: all}},
			fmt.Sprintf("note: %d types that have a Define method are declared in 1 package of the module that the run was not given: %d in non-test files and 2 in _test.go files.", outsideTypesNamed+5, outsideTypesNamed+3)+outsideAdvice,
			"note: example.org/zk/big: not given to the run: "+strings.Join(named, ", ")+", and 5 more",
		)
		lines(t, []outsidePackage{{Package: "example.org/zk/big", Types: types[:outsideTypesNamed]}},
			fmt.Sprintf("note: %d types that have a Define method are declared in 1 package of the module that the run was not given: %d in non-test files and 0 in _test.go files.", outsideTypesNamed, outsideTypesNamed)+outsideAdvice,
			"note: example.org/zk/big: not given to the run: "+strings.Join(named, ", "),
		)
	})

	// outsidePackagesNamed packages have a line, and the others are counted
	// with their types. The first line counts them all.
	t.Run("the packages past the bound", func(t *testing.T) {
		var found []outsidePackage
		var want []string
		// Packages with a type in a test file alone, which come after the
		// ones below: the first of them are the ones without a line.
		found = append(found,
			outsidePackage{Package: "example.org/zk/a1", Types: []outsideType{typ("w1", "a1/a_test.go", 4), typ("w2", "a1/a_test.go", 9)}},
			outsidePackage{Package: "example.org/zk/a2", Types: []outsideType{typ("w3", "a2/a_test.go", 4)}},
		)
		for i := 1; i <= outsidePackagesNamed+1; i++ {
			name := fmt.Sprintf("p%d", i)
			found = append(found, outsidePackage{Package: "example.org/zk/" + name, Types: []outsideType{typ("C", name+"/c.go", i)}})
			if i <= outsidePackagesNamed {
				want = append(want, fmt.Sprintf("note: example.org/zk/%s: not given to the run: C (src/%s/c.go:%d)", name, name, i))
			}
		}
		head := fmt.Sprintf("note: %d types that have a Define method are declared in %d packages of the module that the run was not given: %d in non-test files and 3 in _test.go files.", outsidePackagesNamed+4, outsidePackagesNamed+3, outsidePackagesNamed+1) + outsideAdvice
		lines(t, found, append(append([]string{head}, want...),
			"note: and 3 more packages that the run was not given, which have 1 of those types in non-test files and 3 in _test.go files")...)

		// One package more than the bound.
		found = found[2 : 2+outsidePackagesNamed+1]
		head = fmt.Sprintf("note: %d types that have a Define method are declared in %d packages of the module that the run was not given: %d in non-test files and 0 in _test.go files.", outsidePackagesNamed+1, outsidePackagesNamed+1, outsidePackagesNamed+1) + outsideAdvice
		lines(t, found, append(append([]string{head}, want...),
			"note: and 1 more package that the run was not given, which has 1 of those types in non-test files and 0 in _test.go files")...)

		// As many packages as the bound all have a line.
		found = found[:outsidePackagesNamed]
		head = fmt.Sprintf("note: %d types that have a Define method are declared in %d packages of the module that the run was not given: %d in non-test files and 0 in _test.go files.", outsidePackagesNamed, outsidePackagesNamed, outsidePackagesNamed) + outsideAdvice
		lines(t, found, append([]string{head}, want...)...)
	})

	// A file that was not read: what its package declares is not all
	// known, which the report says in a line of its own, after the counts.
	// A package with no type found is not counted as one that has none: it
	// is in that line alone.
	t.Run("files that were not read", func(t *testing.T) {
		lines(t, []outsidePackage{{Package: "example.org/zk/shut", Unparsed: []string{"shut/shut.go"}}},
			"note: 1 file of 1 package of the module that the run was not given was not read for what it declares, and the types declared there are not known: src/shut/shut.go",
		)
		lines(t, []outsidePackage{
			{Package: "example.org/zk/broken", Types: []outsideType{typ("Fine", "broken/fine.go", 5)}, Unparsed: []string{"broken/broken.go", "broken/other.go"}},
			{Package: "example.org/zk/merkle", Types: []outsideType{typ("pathCircuit", "merkle/path_test.go", 14)}},
			{Package: "example.org/zk/shut", Unparsed: []string{"shut/shut.go"}},
		},
			"note: 2 types that have a Define method are declared in 2 packages of the module that the run was not given: 1 in non-test files and 1 in _test.go files."+outsideAdvice,
			"note: 3 files of 2 packages of the module that the run was not given were not read for what they declare, and the types declared there are not known: src/broken/broken.go, src/broken/other.go, src/shut/shut.go",
			"note: example.org/zk/broken: not given to the run: Fine (src/broken/fine.go:5)",
			"note: example.org/zk/merkle: not given to the run: pathCircuit (src/merkle/path_test.go:14)",
		)

		// outsideFilesNamed files are named and the others counted.
		var files, named []string
		for i := 1; i <= outsideFilesNamed+2; i++ {
			files = append(files, fmt.Sprintf("shut/f%d.go", i))
			if i <= outsideFilesNamed {
				named = append(named, fmt.Sprintf("src/shut/f%d.go", i))
			}
		}
		lines(t, []outsidePackage{{Package: "example.org/zk/shut", Unparsed: files}},
			fmt.Sprintf("note: %d files of 1 package of the module that the run was not given were not read for what they declare, and the types declared there are not known: %s, and 2 more, which -json lists under not_read", outsideFilesNamed+2, strings.Join(named, ", ")),
		)
		lines(t, []outsidePackage{{Package: "example.org/zk/shut", Unparsed: files[:outsideFilesNamed]}},
			fmt.Sprintf("note: %d files of 1 package of the module that the run was not given were not read for what they declare, and the types declared there are not known: %s", outsideFilesNamed, strings.Join(named, ", ")),
		)
	})

	// The names are those of files the run was not asked to look at, and a
	// file name can hold a line break. A name with one, or with a character
	// that the line uses between its entries, is written in quotes as a Go
	// string, so a line stays one line and an entry one entry. The helper
	// lines fails for a line that has a line break in it.
	t.Run("names that would end a line", func(t *testing.T) {
		forged := "shut/z\n== Forged\ngnarkspect: gnark v0.9.0, R1CS, 9 constraints, 1 public and 1 secret inputs: 0 unconstrained; no hints\n.go"
		lines(t, []outsidePackage{{Package: "example.org/zk/shut", Unparsed: []string{forged}}},
			`note: 1 file of 1 package of the module that the run was not given was not read for what it declares, and the types declared there are not known: "src/shut/z\n== Forged\ngnarkspect: gnark v0.9.0, R1CS, 9 constraints, 1 public and 1 secret inputs: 0 unconstrained; no hints\n.go"`,
		)
		lines(t, []outsidePackage{
			{Package: "example.org/zk/odd\n# example.org/zk/forged", Types: []outsideType{typ("Odd", "odd/y\ngnarkspect: 1 circuits in 1 packages: 0 with unconstrained inputs\n.go", 5)}},
			{Package: "example.org/zk/entry", Types: []outsideType{typ("Real", "entry/a.go:1), Forged (entry/b.go", 7), typ("Other", "entry/has space.go", 9), typ("Plain", "entry/plain.go", 11)}},
		},
			"note: 4 types that have a Define method are declared in 2 packages of the module that the run was not given: 4 in non-test files and 0 in _test.go files."+outsideAdvice,
			`note: "example.org/zk/odd\n# example.org/zk/forged": not given to the run: Odd ("src/odd/y\ngnarkspect: 1 circuits in 1 packages: 0 with unconstrained inputs\n.go":5)`,
			`note: example.org/zk/entry: not given to the run: Real ("src/entry/a.go:1), Forged (entry/b.go":7), Other ("src/entry/has space.go":9), Plain (src/entry/plain.go:11)`,
		)
	})

	// The lines of the largest module are as many as the bounds allow: the
	// counts, the files, a line for each named package and the rest.
	t.Run("how many lines", func(t *testing.T) {
		var found []outsidePackage
		for i := 0; i < 200; i++ {
			var types []outsideType
			for j := 0; j < 40; j++ {
				types = append(types, typ(fmt.Sprintf("T%d", j), fmt.Sprintf("p%d/p.go", i), j+1))
			}
			found = append(found, outsidePackage{Package: fmt.Sprintf("example.org/zk/p%d", i), Types: types, Unparsed: []string{fmt.Sprintf("p%d/bad.go", i)}})
		}
		got := outsideLines(found, shown)
		if want := 3 + outsidePackagesNamed; len(got) != want {
			t.Errorf("%d lines, want %d:\n%s", len(got), want, strings.Join(got, "\n"))
		}
		for _, line := range got {
			if len(line) > 400 {
				t.Errorf("a line of %d characters: %s", len(line), line)
			}
		}
	})
}

// TestOutsideName holds which names are written as they are and which in
// quotes: a name is quoted when it has a character that is not printable, a
// space, a comma, a bracket or a double quote, and then it has no line
// break and no other such character outside its quotes.
func TestOutsideName(t *testing.T) {
	for _, name := range []string{
		"merkle/merkle.go",
		"../merkle/path_test.go",
		`C:\src\zk\merkle.go`,
		"/abs/dir-1/a_b+c@v1.2.3/x.go",
		"példa/回路.go",
		"example.org/zk/merkle",
		"Merkle",
	} {
		if got := outsideName(name); got != name {
			t.Errorf("outsideName(%q) = %q, want the name as it is", name, got)
		}
	}
	for _, name := range []string{
		"a\nb.go",
		"a\rb.go",
		"a\tb.go",
		"a\x00b.go",
		"a\x1b[2Kb.go",
		"a\u0085b.go",
		"a\u2028b.go",
		"a\u2029b.go",
		"a\u202eb.go",
		"a\xffb.go",
		"a b.go",
		"a,b.go",
		"a(b.go",
		"a)b.go",
		`a"b.go`,
	} {
		got := outsideName(name)
		if got != strconv.Quote(name) {
			t.Errorf("outsideName(%q) = %q, want it in quotes", name, got)
		}
		if back, err := strconv.Unquote(got); err != nil || back != name {
			t.Errorf("outsideName(%q) = %q, which does not read back as the name", name, got)
		}
		for _, r := range got {
			if r == '\n' || r == '\r' || r == '\u0085' || r == '\u2028' || r == '\u2029' {
				t.Errorf("outsideName(%q) = %q has a line break", name, got)
			}
		}
	}
}

// TestRunNotGiven holds what the text report says of the packages of the
// module that a run was not given, and where it says it: after the types
// that were passed over and before the lines about the run.
func TestRunNotGiven(t *testing.T) {
	// A type with a Define method, as a file of a package declares it.
	circuit := func(name string) string {
		return fmt.Sprintf(`
type %s struct {
	Out frontend.Variable `+"`gnark:\",public\"`"+`
	In  frontend.Variable
}

func (c *%s) Define(api frontend.API) error {
	api.AssertIsEqual(c.In, c.Out)
	return nil
}
`, name, name)
	}
	const frontend = "\nimport \"github.com/consensys/gnark/frontend\"\n"

	dir := targetModule(t)
	// The package the runs are given.
	pay := "package pay\n" + frontend + circuit("Plain")
	write(t, filepath.Join(dir, "pay", "pay.go"), pay)
	// A package they are not given, with a type of each kind: one a run
	// would compile from its zero value, a generic one, one of a test file
	// and one of the external test package. The test file sorts before the
	// other, and its type comes after theirs in the line all the same.
	agg := "package agg\n" + frontend + circuit("Vote") + `
type Gen[T any] struct {
	In T
}

func (c *Gen[T]) Define(api frontend.API) error { return nil }
`
	aggTest := "package agg\n" + frontend + circuit("inTest")
	aggExt := "package agg_test\n" + frontend + circuit("ext")
	write(t, filepath.Join(dir, "agg", "b.go"), agg)
	write(t, filepath.Join(dir, "agg", "a_test.go"), aggTest)
	write(t, filepath.Join(dir, "agg", "ext_test.go"), aggExt)
	// A package with the word and no such method.
	write(t, filepath.Join(dir, "util", "util.go"), "package util\n\n// Define is a function here, and no method.\nfunc Define() {}\n")
	// What the go command does not list for ./... in the directory of
	// go.mod, and a file that a build constraint leaves out.
	write(t, filepath.Join(dir, "nested", "go.mod"), "module example.org/target/nested\n\ngo 1.19\n")
	write(t, filepath.Join(dir, "nested", "inner", "inner.go"), "package inner\n"+frontend+circuit("Nested"))
	write(t, filepath.Join(dir, "agg", "testdata", "td", "td.go"), "package td\n"+frontend+circuit("InTestdata"))
	write(t, filepath.Join(dir, "_under", "under.go"), "package under\n"+frontend+circuit("Under"))
	write(t, filepath.Join(dir, ".hidden", "hidden.go"), "package hidden\n"+frontend+circuit("Hidden"))
	tagged := "//go:build integration\n\npackage tagged\n" + frontend + circuit("Tagged")
	write(t, filepath.Join(dir, "tagged", "tagged.go"), tagged)
	enter(t, dir)

	// report runs the command and returns what it printed. No run may
	// change a file of the module.
	report := func(t *testing.T, code int, args ...string) (string, string) {
		t.Helper()
		before := snapshot(t, dir)
		stdout, stderr, got := runOnce(t, args...)
		if got != code {
			t.Errorf("gnarkspect %s: exit status %d, want %d\nstdout:\n%s\nstderr:\n%s", strings.Join(args, " "), got, code, stdout, stderr)
		}
		if after := snapshot(t, dir); !reflect.DeepEqual(before, after) {
			t.Errorf("the module was modified:\nbefore %v\nafter  %v", before, after)
		}
		return stdout, stderr
	}
	// after is the report from its line n+1 on: what follows the lines of
	// the packages when those are n.
	after := func(t *testing.T, stdout string, n int) string {
		t.Helper()
		lines := strings.SplitAfter(stdout, "\n")
		if len(lines) < n {
			t.Fatalf("the report has fewer than %d lines:\n%s", n, stdout)
		}
		return strings.Join(lines[n:], "")
	}
	// same fails the test unless a text is the one that is wanted.
	same := func(t *testing.T, what, got, want string) {
		t.Helper()
		if got != want {
			t.Errorf("%s is\n%s\nwant\n%s", what, got, want)
		}
	}
	// notes are the lines of a report about the packages the run was not
	// given.
	notes := func(stdout string) string {
		var found []string
		for _, line := range strings.SplitAfter(stdout, "\n") {
			if strings.HasPrefix(line, "note: ") && (strings.Contains(line, "the run was not given") || strings.Contains(line, "not given to the run") || strings.Contains(line, "were not looked for")) {
				found = append(found, line)
			}
		}
		return strings.Join(found, "")
	}
	// head is the first of them, for n types in so many packages, own of
	// them in non-test files.
	head := func(n, packages, own int) string {
		noun := "packages"
		if packages == 1 {
			noun = "package"
		}
		return fmt.Sprintf("note: %d types that have a Define method are declared in %d %s of the module that the run was not given: %d in non-test files and %d in _test.go files.%s\n", n, packages, noun, own, n-own, outsideAdvice)
	}
	// named is a type as its line has it: with where the source declares it.
	named := func(name, file, source string) string {
		return fmt.Sprintf("%s (%s:%d)", name, file, lineOf(t, source, "type "+name))
	}
	// line is the line of a package with its types.
	line := func(pkg string, types ...string) string {
		return "note: example.org/target/" + pkg + ": not given to the run: " + strings.Join(types, ", ") + "\n"
	}
	aggLine := func(prefix string) string {
		return line("agg", named("Vote", prefix+"agg/b.go", agg), named("Gen", prefix+"agg/b.go", agg), named("inTest", prefix+"agg/a_test.go", aggTest), named("ext", prefix+"agg/ext_test.go", aggExt))
	}
	const plain = "# example.org/target/pay\n== Plain\n"

	var whole string
	t.Run("a run on one package", func(t *testing.T) {
		stdout, stderr := report(t, exitClean, "./pay")
		if !strings.HasPrefix(stdout, plain+"gnarkspect: gnark ") {
			t.Errorf("the report does not start with the circuit of the package:\n%s", stdout)
		}
		same(t, "the report after its package", after(t, stdout, 3), head(4, 1, 2)+aggLine("")+plainRun)
		same(t, "standard error", stderr, "")
		whole = stdout
	})

	t.Run("from a directory below that of go.mod", func(t *testing.T) {
		if err := os.Chdir("pay"); err != nil {
			t.Fatal(err)
		}
		defer os.Chdir(dir)
		stdout, _ := report(t, exitClean)
		same(t, "the report after its package", after(t, stdout, 3), head(4, 1, 2)+aggLine("../")+plainRun)
	})

	// A run that was given every package the go command lists has no line
	// about the others: there is none.
	t.Run("a run that is given every package", func(t *testing.T) {
		for _, args := range [][]string{{"./..."}, {"./pay", "./agg/..."}, {"./pay", "example.org/target/agg"}} {
			stdout, _ := report(t, exitClean, args...)
			if got := notes(stdout); got != "" || strings.Contains(stdout, "not given") || !strings.Contains(stdout, "== Vote\n") {
				t.Errorf("gnarkspect %s says of packages it was not given:\n%s", strings.Join(args, " "), stdout)
			}
		}
	})

	// A package that the run was given through a symbolic link to its
	// directory is one of the run under the path of the link, and is not
	// named under its own. The other package has one type, and the first
	// line says so.
	t.Run("a package given through a symbolic link", func(t *testing.T) {
		link := filepath.Join(dir, "link")
		if err := os.Symlink("agg", link); err != nil {
			t.Skip(err)
		}
		defer os.Remove(link)
		stdout, _, code := runOnce(t, "./link")
		if code != exitClean {
			t.Errorf("exit status %d, want %d", code, exitClean)
		}
		same(t, "the lines about the other packages", notes(stdout),
			"note: 1 type that has a Define method is declared in 1 package of the module that the run was not given: 1 in non-test files and 0 in _test.go files."+outsideAdvice+"\n"+
				line("pay", named("Plain", "pay/pay.go", pay)))
	})

	// A run of the circuits it names has not looked for any other type, of
	// its own package or of another, and says that in one line.
	t.Run("a run of the circuits it names", func(t *testing.T) {
		stdout, stderr := report(t, exitClean, "-circuit", "Plain", "./pay")
		same(t, "the report after its package", after(t, stdout, 3), outsideNamedRun+"\n"+plainRun)
		same(t, "standard error", stderr, "")
		stdout, _ = report(t, exitClean, "-external-circuit", "ext", "./agg")
		if !strings.HasPrefix(stdout, "# "+extName("agg")+"\n== ext\n") {
			t.Errorf("the report does not start with the circuit that was named:\n%s", stdout)
		}
		same(t, "the report after its package", after(t, stdout, 3), outsideNamedRun+"\n"+plainRun)
	})

	// The document has the list and none of the lines.
	t.Run("-json", func(t *testing.T) {
		for _, args := range [][]string{{"-json", "./pay"}, {"-json", "-circuit", "Plain", "./pay"}} {
			stdout, _ := report(t, exitClean, args...)
			if strings.Contains(stdout, "note: ") || strings.Contains(stdout, "not given to the run") || strings.Contains(stdout, "were not looked for") {
				t.Errorf("gnarkspect %s has a line of the text report:\n%s", strings.Join(args, " "), stdout)
			}
		}
	})

	// A report that is saved as the allow file reads as one: the run with
	// it prints the same report and ends the same way. No line of an allow
	// file takes a package the run was not given out of the report.
	t.Run("the report as the allow file", func(t *testing.T) {
		if whole == "" {
			t.Skip("the run on one package printed no report")
		}
		files := t.TempDir()
		write(t, filepath.Join(files, "report.txt"), whole)
		stdout, stderr := report(t, exitClean, "-allow", filepath.Join(files, "report.txt"), "./pay")
		same(t, "the report", stdout, whole)
		same(t, "standard error", stderr, "")
		write(t, filepath.Join(files, "other.txt"), "# example.org/target/agg\npassed over: Vote\npassed over: inTest\n")
		stdout, stderr = report(t, exitClean, "-allow", filepath.Join(files, "other.txt"), "./pay")
		same(t, "the report", stdout, whole)
		same(t, "standard error", stderr, "")
	})

	// A file that a build constraint leaves out is read by a run that has
	// the tag, as it is in a package of the run.
	t.Run("with a build tag", func(t *testing.T) {
		t.Setenv("GOFLAGS", "-tags=integration")
		stdout, _ := report(t, exitClean, "./pay")
		same(t, "the report after its package", after(t, stdout, 3),
			head(5, 2, 3)+aggLine("")+line("tagged", named("Tagged", "tagged/tagged.go", tagged))+plainRun)
	})

	// When the go command does not list the packages of the module, the
	// report says that the run did not see them, in the place of the lines
	// about them, and standard error says why. The exit status is what it
	// is without the listing.
	t.Run("a listing that fails", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("the stand-in for the go command is a shell script")
		}
		realGo, err := exec.LookPath("go")
		if err != nil {
			t.Fatal(err)
		}
		bin := t.TempDir()
		script := "#!/bin/sh\ncase \" $* \" in *\" -find \"*) echo 'go: no listing today' >&2; exit 1;; esac\nexec '" + realGo + "' \"$@\"\n"
		if err := os.WriteFile(filepath.Join(bin, "go"), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
		stdout, stderr := report(t, exitClean, "./pay")
		same(t, "the report after its package", after(t, stdout, 3), outsideNotListed+"\n"+plainRun)
		same(t, "standard error", stderr, "gnarkspect: the packages of the module that the run was not given could not be listed, so the report does not name the types in them: go list ./...: exit status 1\ngo: no listing today\n")
	})

	// The lines come after the types that were passed over and before the
	// lines about the run, the last of which counts the circuits. That line
	// counts what it counts without them.
	passes := "package passes\n" + frontend + circuit("Kept")
	passesTest := "package passes\n" + frontend + circuit("inPasses")
	write(t, filepath.Join(dir, "passes", "passes.go"), passes)
	write(t, filepath.Join(dir, "passes", "passes_test.go"), passesTest)
	t.Run("after the types that were passed over", func(t *testing.T) {
		stdout, _ := report(t, exitClean, "./pay", "./passes")
		same(t, "the report after its packages", after(t, stdout, 6),
			"note: 1 type that has a Define method was passed over, and no line of the report is about it. To have it checked, return a circuit of it from GnarkspectCircuits, in a _test.go file of its package, or give -circuit an expression for it.\n"+
				"note: example.org/target/passes: Define is in a _test.go file: "+named("inPasses", "passes/passes_test.go", passesTest)+"\n"+
				head(4, 1, 2)+aggLine("")+plainRun+
				"gnarkspect: 2 circuits in 2 packages: 0 with unconstrained inputs, 0 with unused hint outputs, 0 could not be checked\n")
	})
	if err := os.RemoveAll(filepath.Join(dir, "passes")); err != nil {
		t.Fatal(err)
	}

	// Packages that no run could check are counted all the same: none of
	// them is loaded or compiled. A file that was not read for what it
	// declares is named in a line of its own: the types of its package are
	// not all known, and a package with no type found is in that line
	// alone, and not counted as a package whose types are known.
	fine := "package broken\n" + frontend + circuit("Fine")
	noimp := "package noimp\n\nimport (\n\t\"example.org/gone\"\n\t\"github.com/consensys/gnark/frontend\"\n)\n\nvar _ = gone.X\n" + circuit("NoImp")
	write(t, filepath.Join(dir, "aliased", "api.go"), "package aliased\n"+frontend+"\ntype API = frontend.API\n\nfunc (\n")
	write(t, filepath.Join(dir, "aliased", "a.go"), "package aliased\n\ntype A struct{}\n\nfunc (c *A) Define(api API) error { return nil }\n")
	write(t, filepath.Join(dir, "quiet", "quiet.go"), "package quiet\n\nfunc (\n")
	write(t, filepath.Join(dir, "broken", "fine.go"), fine)
	write(t, filepath.Join(dir, "broken", "broken.go"), "package broken\n\nfunc (c *Lost) Define(api frontend.API) error {\n")
	write(t, filepath.Join(dir, "broken", "other.go"), "package broken\n\nfunc (\n")
	write(t, filepath.Join(dir, "noimp", "noimp.go"), noimp)
	write(t, filepath.Join(dir, "shut", "shut.go"), "package shut\n\nfunc (c *Shut) Define(api frontend.API) error {\n")
	const unread = "note: 4 files of 3 packages of the module that the run was not given were not read for what they declare, and the types declared there are not known: aliased/api.go, broken/broken.go, broken/other.go, shut/shut.go\n"
	brokenLines := func() string {
		return line("broken", named("Fine", "broken/fine.go", fine)) + line("noimp", named("NoImp", "noimp/noimp.go", noimp))
	}
	t.Run("packages that do not compile", func(t *testing.T) {
		stdout, stderr := report(t, exitClean, "./pay")
		same(t, "the report after its package", after(t, stdout, 3), head(6, 3, 4)+unread+aggLine("")+brokenLines()+plainRun)
		same(t, "standard error", stderr, "")
	})

	// The report of a run that ends because a generated test did not run
	// has the lines as well, and the exit status of such a run.
	write(t, filepath.Join(dir, "unbuilt", "unbuilt.go"), "package unbuilt\n"+frontend+circuit("Unbuilt"))
	write(t, filepath.Join(dir, "unbuilt", "unbuilt_test.go"), "package unbuilt\n\nvar _ int = \"no\"\n")
	t.Run("a generated test that did not run", func(t *testing.T) {
		stdout, _ := report(t, exitError, "./unbuilt")
		same(t, "the report", stdout, "# example.org/target/unbuilt\nerror: the generated test did not run\n"+
			head(7, 4, 5)+unread+aggLine("")+brokenLines()+line("pay", named("Plain", "pay/pay.go", pay)))
	})
	if err := os.RemoveAll(filepath.Join(dir, "unbuilt")); err != nil {
		t.Fatal(err)
	}

	// The lines go by where a type is declared, as the list of the document
	// does. A type that is not generic is named also when a package of the
	// run returns a circuit of it, so the lines do not say that the report
	// has nothing about a type. A generic type that such a circuit accounts
	// for is not counted and not named; it is when the function that may
	// return one did not return. The exit status is that of the findings
	// and errors of the run.
	for name, body := range map[string]string{
		"gives":       `return map[string]frontend.Circuit{"Vote": &agg.Vote{}}`,
		"givesgen":    `return map[string]frontend.Circuit{"Gen of a variable": &agg.Gen[frontend.Variable]{}}`,
		"givesfailed": "var none *agg.Gen[frontend.Variable]\n\t_ = *none\n\treturn nil",
	} {
		write(t, filepath.Join(dir, name, name+".go"), "package "+name+"\n")
		write(t, filepath.Join(dir, name, name+"_test.go"), "package "+name+`

import (
	"example.org/target/agg"
	"github.com/consensys/gnark/frontend"
)

func GnarkspectCircuits() map[string]frontend.Circuit {
	`+body+`
}
`)
	}
	payLine := line("pay", named("Plain", "pay/pay.go", pay))
	t.Run("where a type is declared", func(t *testing.T) {
		stdout, _ := report(t, exitClean, "./gives")
		if !strings.HasPrefix(stdout, "# example.org/target/gives\n== Vote\n") {
			t.Errorf("the run is not of the circuit Vote:\n%s", stdout)
		}
		same(t, "the lines about the other packages", notes(stdout), head(7, 4, 5)+unread+aggLine("")+brokenLines()+payLine)

		stdout, _ = report(t, exitFindings, "./givesgen")
		if !strings.HasPrefix(stdout, "# example.org/target/givesgen\n== Gen of a variable\n") {
			t.Errorf("the run is not of the circuit of Gen:\n%s", stdout)
		}
		same(t, "the lines about the other packages", notes(stdout), head(6, 4, 4)+unread+
			line("agg", named("Vote", "agg/b.go", agg), named("inTest", "agg/a_test.go", aggTest), named("ext", "agg/ext_test.go", aggExt))+brokenLines()+payLine)

		stdout, _ = report(t, exitError, "./givesfailed")
		same(t, "the lines about the other packages", notes(stdout), head(7, 4, 5)+unread+aggLine("")+brokenLines()+payLine)
	})

	// More packages than have a line: the ones that have a type in a
	// non-test file come first, and the others are counted with their types.
	for _, name := range []string{"m1", "m2", "m3"} {
		write(t, filepath.Join(dir, name, name+".go"), "package "+name+"\n"+frontend+circuit("M"))
	}
	t.Run("more packages than have a line", func(t *testing.T) {
		own := "package m0\n" + frontend + circuit("onlyInTest")
		write(t, filepath.Join(dir, "m0", "m0.go"), "package m0\n")
		write(t, filepath.Join(dir, "m0", "m0_test.go"), own)
		defer os.RemoveAll(filepath.Join(dir, "m0"))
		stdout, _ := report(t, exitClean, "./pay")
		m := "package m1\n" + frontend + circuit("M")
		same(t, "the report after its package", after(t, stdout, 3), head(10, 7, 7)+unread+aggLine("")+
			line("broken", named("Fine", "broken/fine.go", fine))+
			line("m1", named("M", "m1/m1.go", m))+line("m2", named("M", "m2/m2.go", m))+line("m3", named("M", "m3/m3.go", m))+
			"note: and 2 more packages that the run was not given, which have 1 of those types in non-test files and 1 in _test.go files\n"+plainRun)
	})

	// A run that finds no circuit has no report, and no such line on either
	// stream.
	t.Run("a run that finds nothing to check", func(t *testing.T) {
		stdout, stderr := report(t, exitError, "./util")
		if stdout != "" || strings.Contains(stderr, "not given") || strings.Contains(stderr, "Vote") {
			t.Errorf("stdout:\n%s\nstderr:\n%s", stdout, stderr)
		}
	})

	// A file that cannot be read is named as not read, also when no other
	// file of its package has the word Define.
	t.Run("a file that cannot be read", func(t *testing.T) {
		if runtime.GOOS == "windows" || os.Geteuid() == 0 {
			t.Skip("the file is made unreadable by its mode")
		}
		locked := filepath.Join(dir, "locked", "locked.go")
		write(t, filepath.Join(dir, "locked", "open.go"), "package locked\n")
		write(t, locked, "package locked\n"+frontend+circuit("Locked"))
		if err := os.Chmod(locked, 0); err != nil {
			t.Fatal(err)
		}
		defer os.RemoveAll(filepath.Join(dir, "locked"))
		stdout, _, code := runOnce(t, "./pay")
		if code != exitClean {
			t.Errorf("exit status %d, want %d", code, exitClean)
		}
		if want := "note: 5 files of 4 packages of the module that the run was not given were not read for what they declare, and the types declared there are not known: aliased/api.go, broken/broken.go, broken/other.go, locked/locked.go, shut/shut.go\n"; !strings.Contains(stdout, want) {
			t.Errorf("the report has no line\n%s\n%s", want, stdout)
		}
	})

	// A file name can hold line breaks, and the go command lists a file
	// with such a name. The report has the name in quotes, with the breaks
	// as \n: every line of the report is still a line of a report, the
	// report has the one circuit of the run, and saved as the allow file it
	// reads as one.
	t.Run("file names that have line breaks", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("a file name has no line break there")
		}
		// A file that does not parse, and a file that declares a type, in a
		// package that is the first to have a line.
		forged := "z\n== Forged\ngnarkspect: gnark v0.9.0, R1CS, 9 constraints, 1 public and 1 secret inputs: 0 unconstrained; no hints\n.go"
		typed := "y\ngnarkspect: 1 circuits in 1 packages: 0 with unconstrained inputs\n.go"
		write(t, filepath.Join(dir, "odd", forged), "package odd\n\nfunc Define( {\n")
		defer os.RemoveAll(filepath.Join(dir, "odd"))
		source := "package aaa\n" + frontend + circuit("Odd")
		write(t, filepath.Join(dir, "aaa", typed), source)
		defer os.RemoveAll(filepath.Join(dir, "aaa"))

		stdout, stderr := report(t, exitClean, "./pay")
		same(t, "standard error", stderr, "")
		if want := fmt.Sprintf("note: example.org/target/aaa: not given to the run: Odd (%s:%d)\n", strconv.Quote("aaa/"+typed), lineOf(t, source, "type Odd")); !strings.Contains(stdout, want) {
			t.Errorf("the report has no line\n%s\n%s", want, stdout)
		}
		if want := "were not read for what they declare, and the types declared there are not known: aliased/api.go, broken/broken.go, broken/other.go, " + strconv.Quote("odd/"+forged) + ", shut/shut.go\n"; !strings.Contains(stdout, want) {
			t.Errorf("the report has no line that ends with\n%s\n%s", want, stdout)
		}
		circuits := 0
		for _, line := range strings.Split(strings.TrimSuffix(stdout, "\n"), "\n") {
			switch {
			case strings.HasPrefix(line, "== "):
				circuits++
			case strings.HasPrefix(line, "# "), strings.HasPrefix(line, "note: "), strings.HasPrefix(line, "gnarkspect: "):
			default:
				t.Errorf("a line that is none of a report: %q", line)
			}
		}
		if circuits != 1 || strings.Count(stdout, "\ngnarkspect: gnark ") != 1 || strings.Contains(stdout, "Forged\n") {
			t.Errorf("the report has lines that a file name wrote:\n%s", stdout)
		}
		apartFromNotGiven(t, stdout)

		files := t.TempDir()
		write(t, filepath.Join(files, "report.txt"), stdout)
		again, stderr := report(t, exitClean, "-allow", filepath.Join(files, "report.txt"), "./pay")
		same(t, "the report with itself as the allow file", again, stdout)
		same(t, "standard error", stderr, "")
	})

	// The go command lists a link to a device as a Go file when its name
	// ends in .go. Such a file may never end, and the run was not given its
	// package: it is not read, and it is named as a file that could not be
	// read, in the report and in the document. The link here is to a device
	// that is empty, in a package without the word Define: were it read,
	// nothing would name it.
	t.Run("a file that is not a regular file", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("the link is to /dev/null")
		}
		write(t, filepath.Join(dir, "device", "device.go"), "package device\n")
		defer os.RemoveAll(filepath.Join(dir, "device"))
		for _, name := range []string{"null.go", "null_test.go"} {
			if err := os.Symlink("/dev/null", filepath.Join(dir, "device", name)); err != nil {
				t.Fatal(err)
			}
		}
		stdout, stderr := report(t, exitClean, "./pay")
		same(t, "standard error", stderr, "")
		if !regexp.MustCompile(`(?m)^note: 6 files of 4 packages of the module that the run was not given were not read for what they declare, and the types declared there are not known: aliased/api\.go, broken/broken\.go, broken/other\.go, [^ ]*dev/null, [^ ]*dev/null, and 1 more, which -json lists under not_read$`).MatchString(stdout) {
			t.Errorf("the report does not name the link among the files that were not read:\n%s", stdout)
		}
		document, _ := report(t, exitClean, "-json", "./pay")
		if !regexp.MustCompile(`"package": "example\.org/target/device",\s*"types": \[\],\s*"not_read": \[\s*"[^"]*dev/null",\s*"[^"]*dev/null"\s*\]`).MatchString(document) {
			t.Errorf("the document does not name the link in not_read of its package:\n%s", document)
		}
	})

	// The go command says of a directory it cannot read, and of one with Go
	// files whose name no import path can have, that it could not follow
	// the pattern, and lists the packages it found. The run has then not
	// seen every package, and the report says that and no count.
	notListed := func(t *testing.T) {
		t.Helper()
		stdout, stderr, code := runOnce(t, "./pay")
		if code != exitClean {
			t.Errorf("exit status %d, want %d", code, exitClean)
		}
		same(t, "the report after its package", after(t, stdout, 3), outsideNotListed+"\n"+plainRun)
		if want := "gnarkspect: the packages of the module that the run was not given could not be listed, so the report does not name the types in them: go list ./...: "; !strings.HasPrefix(stderr, want) || strings.Count(stderr, "\n") != 1 {
			t.Errorf("standard error is %q, want one line that starts with %q", stderr, want)
		}
	}
	t.Run("a directory that cannot be read", func(t *testing.T) {
		if runtime.GOOS == "windows" || os.Geteuid() == 0 {
			t.Skip("the directory is made unreadable by its mode")
		}
		closed := filepath.Join(dir, "closed")
		write(t, filepath.Join(closed, "closed.go"), "package closed\n"+frontend+circuit("Closed"))
		if err := os.Chmod(closed, 0); err != nil {
			t.Fatal(err)
		}
		defer func() {
			os.Chmod(closed, 0o755)
			os.RemoveAll(closed)
		}()
		notListed(t)
	})
	t.Run("a directory whose name no import path can have", func(t *testing.T) {
		spaced := filepath.Join(dir, "has space")
		write(t, filepath.Join(spaced, "spaced.go"), "package spaced\n"+frontend+circuit("Spaced"))
		defer os.RemoveAll(spaced)
		notListed(t)
	})
}

// TestRunNotGivenBound holds that the lines of the text report come from
// what the run reads of a package it was not given, which is regular files
// alone and 16 MiB of one package at most: a file past that, and a file of
// zero bytes, are named in the line of the files that were not read, the
// types of the other files are named, and the rest of the report and the
// exit status are those of the module without these packages.
func TestRunNotGivenBound(t *testing.T) {
	const frontend = "\nimport \"github.com/consensys/gnark/frontend\"\n"
	circuit := func(name string) string {
		return fmt.Sprintf(`
type %s struct {
	Out frontend.Variable `+"`gnark:\",public\"`"+`
	In  frontend.Variable
}

func (c *%s) Define(api frontend.API) error {
	api.AssertIsEqual(c.In, c.Out)
	return nil
}
`, name, name)
	}
	// What docs/command.md says is read of a package: 16 MiB.
	const bound = 16 << 20

	dir := targetModule(t)
	write(t, filepath.Join(dir, "pay", "pay.go"), "package pay\n"+frontend+circuit("Plain"))
	// A file of a byte more than is read, which is Go source to its end and
	// declares a circuit, before a small file that declares one.
	large := "package over\n" + frontend + circuit("Large")
	write(t, filepath.Join(dir, "over", "big.go"), large+strings.Repeat(" ", bound+1-len(large)))
	write(t, filepath.Join(dir, "over", "small.go"), "package over\n"+frontend+circuit("Small"))
	// A file of zero bytes after a declaration, as a sparse file is.
	write(t, filepath.Join(dir, "zeros", "ok.go"), "package zeros\n"+frontend+circuit("Fine"))
	write(t, filepath.Join(dir, "zeros", "zeros.go"), "package zeros\n\nvar x int\n")
	if err := os.Truncate(filepath.Join(dir, "zeros", "zeros.go"), 1<<20); err != nil {
		t.Fatal(err)
	}
	enter(t, dir)

	with, stderr, code := runOnce(t, "./pay")
	if code != exitClean {
		t.Errorf("exit status %d, want %d", code, exitClean)
	}
	if stderr != "" {
		t.Errorf("standard error has\n%s", stderr)
	}
	lines := "note: 2 types that have a Define method are declared in 2 packages of the module that the run was not given: 2 in non-test files and 0 in _test.go files." + outsideAdvice + "\n" +
		"note: 2 files of 2 packages of the module that the run was not given were not read for what they declare, and the types declared there are not known: over/big.go, zeros/zeros.go\n" +
		"note: example.org/target/over: not given to the run: Small (over/small.go:5)\n" +
		"note: example.org/target/zeros: not given to the run: Fine (zeros/ok.go:5)\n"
	if !strings.Contains(with, lines) {
		t.Errorf("the report does not have\n%s\nit is\n%s", lines, with)
	}

	// The same run in the module without the two packages.
	for _, pkg := range []string{"over", "zeros"} {
		if err := os.RemoveAll(filepath.Join(dir, pkg)); err != nil {
			t.Fatal(err)
		}
	}
	without, stderr, code := runOnce(t, "./pay")
	if code != exitClean || stderr != "" {
		t.Errorf("without the packages: exit status %d and on standard error\n%s", code, stderr)
	}
	if strings.Contains(without, "note: ") {
		t.Errorf("the report of the module without the packages has a note:\n%s", without)
	}
	if got := strings.Replace(with, lines, "", 1); got != without {
		t.Errorf("apart from the lines about the packages the run was not given, the report is\n%s\nand without those packages it is\n%s", got, without)
	}
}
