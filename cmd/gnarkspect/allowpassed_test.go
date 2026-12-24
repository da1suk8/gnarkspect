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

// TestParseAllowPassed: a "passed over" line is an entry about a type of the
// package it is under, known by the name alone. A line that was a finding
// before the word had a meaning is one still.
func TestParseAllowPassed(t *testing.T) {
	const file = `# example.org/zk/merkle
passed over: pathCircuit (merkle/path_test.go:14)
== Merkle
unconstrained-input: "Root"
passed over: rootCircuit: a fixture of the proof tests
passed over:Outer[T]
passed over: größe_1, and what follows a name is not read
note: example.org/zk/merkle: Define is in a _test.go file: pathCircuit (merkle/path_test.go:14)
passed over: x.go:12: unconstrained-input: "Amount"
passed over
`
	got, err := parseAllow("allow.txt", []byte(strings.ReplaceAll(strings.TrimSuffix(file, "passed over\n"), "\n", "\r\n")))
	if err != nil {
		t.Fatal(err)
	}
	want := []allowEntry{
		{line: 2, pkg: "example.org/zk/merkle", name: "pathCircuit", passed: true},
		{line: 4, pkg: "example.org/zk/merkle", circuit: "Merkle", check: checkInput, name: "Root"},
		// Under the name of a circuit, the entry is about the package all the
		// same, and the circuit goes on after it.
		{line: 5, pkg: "example.org/zk/merkle", name: "rootCircuit", passed: true},
		{line: 6, pkg: "example.org/zk/merkle", name: "Outer", passed: true},
		{line: 7, pkg: "example.org/zk/merkle", name: "größe_1", passed: true},
		// Line 8 is the line a report has about the type. It is no entry.
		// Line 9 has a place in front of a finding, and a file can have any
		// name.
		{line: 9, pkg: "example.org/zk/merkle", circuit: "Merkle", check: checkInput, name: "Amount"},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d entries, want %d", len(got), len(want))
	}
	for i := range want {
		if !reflect.DeepEqual(*got[i], want[i]) {
			t.Errorf("entry %d = %+v, want %+v", i, *got[i], want[i])
		}
	}

	for _, tc := range []struct{ file, want string }{
		{"passed over: T\n", `allow.txt:1: a "passed over" line has to come under a "# package" line`},
		{file, `allow.txt:10: want the name of a type after "passed over: "`},
		{"# p\npassed over: \n", `allow.txt:2: want the name of a type after "passed over: "`},
		{"# p\npassed over: 3rd\n", `allow.txt:2: want the name of a type after "passed over: "`},
		{"# p\npassed over: (T)\n", `allow.txt:2: want the name of a type after "passed over: "`},
		{"# p\npassed over: func\n", `allow.txt:2: want the name of a type after "passed over: "`},
		{"# p\npassed overT\n", "allow.txt:2: not a line of a gnarkspect report"},
		{"# p\nPassed over: T\n", "allow.txt:2: not a line of a gnarkspect report"},
		{"# p\npassed-over: T\n", "allow.txt:2: not a line of a gnarkspect report"},
	} {
		if _, err := parseAllow("allow.txt", []byte(tc.file)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("parseAllow(%q) = %v, want an error with %q", tc.file, err, tc.want)
		}
	}
}

// TestAllowPassed: an entry accepts the types of its name that the run would
// name, and is stale when there is none and the run knows there is none.
func TestAllowPassed(t *testing.T) {
	listed := []*listedPackage{{ImportPath: "a"}, {ImportPath: "b"}, {ImportPath: "c"}}
	found := []passedType{
		{Package: "a", Name: "helper", Reason: passedTestFile},
		{Package: "a", Name: "Outer", Reason: passedGeneric, file: "a/outer_test.go"},
		{Package: "a", Name: "twice", Reason: passedTestFile},
		{Package: "a", Name: "twice", Reason: passedExternalTest},
		{Package: "b", Name: "helper", Reason: passedTestFile},
		{Package: "b", Name: "returned", Reason: passedTestFile},
		{Package: "c", Name: "maybe", Reason: passedTestFile},
		{Package: "c", Name: "Shared", Reason: passedGeneric, file: "c/shared.go"},
	}
	// The function of b returns a circuit of returned, and the one of c did
	// not say what it returns: a circuit of a type of c, or of a generic
	// type that a non-test file of the run declares, which Shared is and
	// Outer is not.
	given := newAccounted()
	given.add("b", &packageResult{GivenInTests: []string{"returned"}})
	left := notGiven(found, given, map[string]bool{"c": true})

	entries := []*allowEntry{
		{pkg: "a", name: "helper", passed: true},
		{pkg: "a", name: "twice", passed: true},
		{pkg: "a", name: "gone", passed: true},
		{pkg: "b", name: "returned", passed: true},
		{pkg: "b", name: "Outer", passed: true},
		{pkg: "c", name: "maybe", passed: true},
		{pkg: "c", name: "Shared", passed: true},
		{pkg: "c", name: "gone", passed: true},
		{pkg: "elsewhere", name: "gone", passed: true},
		// Entries of the other kinds are not this function's, but for a
		// stale "skipped" one that names a type of the list.
		{pkg: "a", circuit: "Outer", skip: true, stale: "a has no circuit Outer"},
		{pkg: "a", circuit: "Outer", skip: true},
		{pkg: "a", circuit: "Other", skip: true, stale: "a has no circuit Other"},
		{pkg: "b", circuit: "Outer", skip: true, stale: "b has no circuit Outer"},
		{pkg: "a", circuit: "Outer", check: checkInput, name: "X", stale: "Outer in a has no finding"},
		// The file has the line for helper, and is not told to write it.
		{pkg: "a", circuit: "helper", skip: true, stale: "a has no circuit helper"},
	}
	allowPassed(entries, listed, found, left, given)

	var allowed, named []string
	for _, pt := range left {
		if pt.allowed {
			allowed = append(allowed, pt.Package+"."+pt.Name+" "+pt.Reason)
		}
	}
	for _, pt := range notAllowed(left) {
		named = append(named, pt.Package+"."+pt.Name)
	}
	// One entry stands for the type of the package and for the one of its
	// external test package that has the same name.
	if want := []string{"a.helper test-file", "a.twice test-file", "a.twice external-test-package"}; !reflect.DeepEqual(allowed, want) {
		t.Errorf("allowed = %q, want %q", allowed, want)
	}
	if want := []string{"a.Outer", "b.helper"}; !reflect.DeepEqual(named, want) {
		t.Errorf("still named = %q, want %q", named, want)
	}
	const advice = `. Outer is a type the run passes over, and not a circuit of the report: the line that says it is not there to be checked is "passed over: Outer", under the "# " line of its package`
	for i, want := range []struct{ stale, advice string }{
		{},
		{},
		{stale: "a has no type gone that the run passes over"},
		// A circuit of it is in the run now.
		{stale: "b has no type returned that the run passes over"},
		// A type of another package of the run.
		{stale: "b has no type Outer that the run passes over"},
		// What the function of c returns is not known: it may be a circuit
		// of either type, and the entry is not said to stand for nothing.
		{},
		{},
		// No function could have returned a circuit of a type that is not
		// there.
		{stale: "c has no type gone that the run passes over"},
		// A package the run does not check.
		{},
		{stale: "a has no circuit Outer", advice: advice},
		{},
		{stale: "a has no circuit Other"},
		{stale: "b has no circuit Outer"},
		{stale: "Outer in a has no finding"},
		{stale: "a has no circuit helper"},
	} {
		if e := entries[i]; e.stale != want.stale || e.advice != want.advice {
			t.Errorf("entry %d: stale %q, advice %q; want %q, %q", i, e.stale, e.advice, want.stale, want.advice)
		}
	}
}

// TestRunAllowPassed: a type that the allow file says is passed over on
// purpose is no longer named by the run, and is in the JSON document as
// allowed. An entry about a type that the run does not pass over is an error,
// like an entry about a finding that is not there. Neither the report on the
// circuits nor the exit status they give changes.
func TestRunAllowPassed(t *testing.T) {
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
	const (
		todo  = " To have one checked, return a circuit of it from GnarkspectCircuits, in a _test.go file of its package, or give -circuit an expression for it.\n"
		count = plainRun + "gnarkspect: 5 circuits in 2 packages: 1 with unconstrained inputs, 0 with unused hint outputs, 0 could not be checked\n"
	)
	inTestLine := "note: example.org/target/mix: Define is in a _test.go file: inTest (" + at("mix/mix_test.go", passedMixTest, "type inTest ") + ")\n"
	outerLine := "note: example.org/target/mix: generic, so a circuit of it needs type arguments: Outer (" + at("mix/mix.go", passedMix, "type Outer[") + ")\n"
	extLine := "note: example.org/target/mix: declared in package mix_test; to have one checked, return a circuit of it from a GnarkspectCircuits declared in that package, or give -external-circuit an expression for it: ext (" + at("mix/ext_test.go", passedMixExternal, "type ext ") + ")\n"
	onlyLine := "note: example.org/target/only: Define is in a _test.go file: Helper (" + at("only/only_test.go", passedOnlyTest, "type Helper ") + ")\n"
	whole := "note: 4 types that have a Define method were passed over, and no line of the report is about them." + todo + inTestLine + outerLine + extLine + onlyLine

	files := t.TempDir()
	allow := func(name, content string) string {
		file := filepath.Join(files, name)
		write(t, file, content)
		return file
	}
	// Every type the run names, each as the report writes it or with a
	// reason, and one under the name of a circuit of its package.
	every := allow("every.txt", `// The fixtures of the tests.
# example.org/target/mix
passed over: inTest (`+at("mix/mix_test.go", passedMixTest, "type inTest ")+`)
== Plain
passed over: Outer: instantiated by the packages that import this one
passed over: ext
# example.org/target/only
passed over: Helper
`)
	one := allow("one.txt", "# example.org/target/mix\npassed over: inTest\n")
	// Line 2 names no type, line 3 a type that is compiled from its zero
	// value, and lines 6 to 8 the types the function of given accounts for.
	stale := allow("stale.txt", `# example.org/target/mix
passed over: gone
passed over: Plain
passed over: inTest
# example.org/target/given
passed over: Wrapped
passed over: Gen
passed over: ByName
`)
	skips := allow("skips.txt", `# example.org/target/mix
== inTest
skipped: a helper of the tests
== Nothing
skipped
# example.org/target/only
== Helper
skipped
`)

	// The report of a run that names no type, to be read back as an allow
	// file: it has no line about the types that were accepted.
	saved := filepath.Join(files, "saved.txt")
	var report, errs bytes.Buffer
	if code := run([]string{"-allow", every}, &report, &errs); code != exitFindings {
		t.Fatalf("exit status %d, want %d\nstdout:\n%s\nstderr:\n%s", code, exitFindings, report.String(), errs.String())
	}
	write(t, saved, report.String())

	runCasesIn(t, dir, []runCase{
		{
			// The finding of Plain is still there, and the exit status is
			// the one it gives.
			name: "every type accepted",
			args: []string{"-allow", every},
			code: exitFindings,
			stdout: []string{
				"# example.org/target/mix\n== Plain\n",
				`unconstrained-input: public input "Nonce"`,
				count,
			},
			notStdouts: []string{"note:", "passed over", "inTest", "Outer", "ext", "Helper"},
			notStderrs: []string{"every.txt"},
		},
		{
			// The count is of the types that are still named, and the line
			// of a package and a reason that has none left is not printed.
			name:       "one type accepted",
			args:       []string{"-allow", one},
			code:       exitFindings,
			stdout:     []string{"note: 3 types that have a Define method were passed over, and no line of the report is about them." + todo + outerLine + extLine + onlyLine + count},
			notStdouts: []string{"inTest"},
			notStderrs: []string{"one.txt"},
		},
		{
			// An entry about a package the run does not check is not looked
			// at, so one file serves a run on a part of the module.
			name:       "entries about a package that is not in the run",
			args:       []string{"-allow", every, "./mix"},
			code:       exitFindings,
			stdout:     []string{"== Plain\n"},
			notStdouts: []string{"note:", "passed over"},
			notStderrs: []string{"every.txt"},
		},
		{
			name:       "stale entries about a package that is not in the run",
			args:       []string{"-allow", stale, "./only", "./given"},
			code:       exitError,
			stdout:     []string{"gnarkspect: 4 circuits in 1 package: 0 with unconstrained inputs", "note: 1 type that has a Define method was passed over", onlyLine},
			stderr:     "stale.txt:6: example.org/target/given has no type Wrapped that the run passes over; delete the line\n",
			notStderrs: []string{"stale.txt:2:", "stale.txt:3:", "stale.txt:4:"},
		},
		{
			// A run with -circuit is of the circuits it names. It finds no
			// type that was passed over, and judges no entry about one.
			name:       "with -circuit",
			args:       []string{"-allow", stale, "-circuit", "Plain", "./mix"},
			code:       exitFindings,
			stdout:     []string{"== Plain\n"},
			notStdouts: []string{"note:", "passed over"},
			notStderrs: []string{"stale.txt"},
		},
		{
			// Nothing to check is still an error. The type that was accepted
			// is not named under it.
			name:       "a package with a circuit in its tests alone, accepted",
			args:       []string{"-allow", every, "./only"},
			code:       exitError,
			stderr:     "gnarkspect: no type in example.org/target/only has a Define(frontend.API) error method; a circuit defined in a _test.go file has to be returned by GnarkspectCircuits or named with -circuit\n",
			notStdouts: []string{"note:"},
			notStderrs: []string{"note:", "Helper"},
		},
		{
			// A report prints no line that accepts a type. Saved as the
			// allow file, the report of a run that named none accepts the
			// finding it has and no type, and they are named again.
			name:       "the saved report of a run that named no type",
			args:       []string{"-allow", saved},
			code:       exitClean,
			stdout:     []string{"0 unconstrained, 1 allowed", whole + plainRun + "gnarkspect: 5 circuits in 2 packages: 0 with unconstrained inputs, 0 with unused hint outputs, 0 could not be checked\n"},
			notStdouts: []string{"unconstrained-input:"},
			notStderrs: []string{"saved.txt"},
		},
	})

	// The cases that have more than one line on standard error.
	lines := func(t *testing.T, args []string, code int) (stdout, stderr string) {
		t.Helper()
		var out, errs bytes.Buffer
		if got := run(args, &out, &errs); got != code {
			t.Errorf("exit status %d, want %d\nstdout:\n%s\nstderr:\n%s", got, code, out.String(), errs.String())
		}
		return out.String(), errs.String()
	}
	const (
		staleGone    = "stale.txt:2: example.org/target/mix has no type gone that the run passes over; delete the line\n"
		stalePlain   = "stale.txt:3: example.org/target/mix has no type Plain that the run passes over; delete the line\n"
		staleWrapped = "stale.txt:6: example.org/target/given has no type Wrapped that the run passes over; delete the line\n"
		staleGen     = "stale.txt:7: example.org/target/given has no type Gen that the run passes over; delete the line\n"
		staleByName  = "stale.txt:8: example.org/target/given has no type ByName that the run passes over; delete the line\n"
	)
	t.Run("entries that match nothing", func(t *testing.T) {
		// Exit status 2, although the run has a finding and no circuit that
		// could not be checked.
		stdout, stderr := lines(t, []string{"-allow", stale}, exitError)
		if want := strings.ReplaceAll(staleGone+stalePlain+staleWrapped+staleGen+staleByName, "stale.txt", stale); stderr != want {
			t.Errorf("stderr =\n%s\nwant\n%s", stderr, want)
		}
		// The entry of line 4 matches, and the report is the one of a run
		// with that entry alone.
		if want := "note: 3 types that have a Define method were passed over, and no line of the report is about them." + todo + outerLine + extLine + onlyLine + count; !strings.HasSuffix(stdout, want) {
			t.Errorf("stdout =\n%s\nwant it to end with\n%s", stdout, want)
		}
	})
	t.Run("an entry that matches nothing in a run with nothing to check", func(t *testing.T) {
		// The run has no report to say it after, and says it under its
		// error. The type that is accepted is not named there, and the
		// entries about packages that are not in the run are not judged.
		gone := allow("gone.txt", "# example.org/target/only\npassed over: gone\npassed over: Helper\n# example.org/target/mix\npassed over: gone\n")
		stdout, stderr := lines(t, []string{"-allow", gone, "./only"}, exitError)
		want := "gnarkspect: no type in example.org/target/only has a Define(frontend.API) error method; a circuit defined in a _test.go file has to be returned by GnarkspectCircuits or named with -circuit\n" +
			gone + ":2: example.org/target/only has no type gone that the run passes over; delete the line\n"
		if stdout != "" || stderr != want {
			t.Errorf("stdout =\n%s\nstderr =\n%s\nwant no stdout and stderr\n%s", stdout, stderr, want)
		}
		// With a type that is still named, the entry comes after the notes.
		gone = allow("gone2.txt", "# example.org/target/only\npassed over: gone\n")
		_, stderr = lines(t, []string{"-allow", gone, "./only"}, exitError)
		if want := onlyLine + gone + ":2: example.org/target/only has no type gone that the run passes over; delete the line\n"; !strings.HasSuffix(stderr, want) {
			t.Errorf("stderr =\n%s\nwant it to end with\n%s", stderr, want)
		}
	})
	t.Run("entries about circuits in a run with nothing to check", func(t *testing.T) {
		// No package of the run has a circuit, so every entry about one
		// matches nothing, and a "skipped" one that names a type the run
		// passes over is told what to write. An entry about a finding of
		// -mutate is not looked at in a run without it.
		none := allow("none.txt", `# example.org/target/only
== Helper
skipped: a fixture
passed over: gone
== Gone
unconstrained-input: "X"
free-hint-output: output 0 of hint "example.org/target/only.h" can be 2 in place of 3
# example.org/target/mix
== Gone
skipped
`)
		stdout, stderr := lines(t, []string{"-allow", none, "./only"}, exitError)
		want := "gnarkspect: no type in example.org/target/only has a Define(frontend.API) error method; a circuit defined in a _test.go file has to be returned by GnarkspectCircuits or named with -circuit\n" +
			"note: 1 type that has a Define method was passed over, and no line of the report is about it. To have it checked, return a circuit of it from GnarkspectCircuits, in a _test.go file of its package, or give -circuit an expression for it.\n" + onlyLine +
			none + `:3: example.org/target/only has no circuit Helper; delete the line. Helper is a type the run passes over, and not a circuit of the report: the line that says it is not there to be checked is "passed over: Helper", under the "# " line of its package` + "\n" +
			none + ":4: example.org/target/only has no type gone that the run passes over; delete the line\n" +
			none + ":6: example.org/target/only has no circuit Gone; delete the line\n"
		if stdout != "" || stderr != want {
			t.Errorf("stdout =\n%s\nstderr =\n%s\nwant no stdout and stderr\n%s", stdout, stderr, want)
		}
	})
	t.Run("a skipped entry for a type that was passed over", func(t *testing.T) {
		const told = `: the line that says it is not there to be checked is "passed over: `
		_, stderr := lines(t, []string{"-allow", skips}, exitError)
		want := skips + ":3: example.org/target/mix has no circuit inTest; delete the line. inTest is a type the run passes over, and not a circuit of the report" + told + `inTest", under the "# " line of its package` + "\n" +
			skips + ":5: example.org/target/mix has no circuit Nothing; delete the line\n" +
			skips + ":8: example.org/target/only has no circuit Helper; delete the line. Helper is a type the run passes over, and not a circuit of the report" + told + `Helper", under the "# " line of its package` + "\n"
		if stderr != want {
			t.Errorf("stderr =\n%s\nwant\n%s", stderr, want)
		}
	})

	t.Run("-json", func(t *testing.T) {
		type document struct {
			ExitStatus int `json:"exit_status"`
			Summary    struct {
				Circuits   int `json:"circuits"`
				NotChecked int `json:"not_checked"`
			} `json:"summary"`
			PassedOver []struct {
				Package, Type, Reason string
				Allowed               *bool
			} `json:"passed_over"`
			Stale []struct {
				File    string
				Line    int
				Message string
			} `json:"stale_allow_entries"`
		}
		read := func(t *testing.T, args []string, code int) (doc document, passed []string) {
			t.Helper()
			stdout, _ := lines(t, args, code)
			if err := json.Unmarshal([]byte(stdout), &doc); err != nil {
				t.Fatalf("%v\n%s", err, stdout)
			}
			if doc.ExitStatus != code || doc.Summary.Circuits != 5 || doc.Summary.NotChecked != 0 {
				t.Errorf("exit_status %d, %d circuits, %d not checked; want %d, 5, 0", doc.ExitStatus, doc.Summary.Circuits, doc.Summary.NotChecked, code)
			}
			for _, p := range doc.PassedOver {
				if p.Allowed == nil {
					t.Errorf("%s has no \"allowed\"", p.Type)
					continue
				}
				passed = append(passed, fmt.Sprintf("%s %s %s %v", p.Package, p.Type, p.Reason, *p.Allowed))
			}
			return doc, passed
		}
		for _, tc := range []struct {
			name                      string
			args                      []string
			code                      int
			inTest, outer, ext, hlper bool
		}{
			{name: "no allow file", args: []string{"-json"}, code: exitFindings},
			{name: "one type accepted", args: []string{"-json", "-allow", one}, code: exitFindings, inTest: true},
			// Every type is in the document still, each as accepted.
			{name: "every type accepted", args: []string{"-json", "-allow", every}, code: exitFindings, inTest: true, outer: true, ext: true, hlper: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				doc, got := read(t, tc.args, tc.code)
				want := []string{
					fmt.Sprintf("example.org/target/mix ext external-test-package %v", tc.ext),
					fmt.Sprintf("example.org/target/mix Outer generic %v", tc.outer),
					fmt.Sprintf("example.org/target/mix inTest test-file %v", tc.inTest),
					fmt.Sprintf("example.org/target/only Helper test-file %v", tc.hlper),
				}
				if !reflect.DeepEqual(got, want) {
					t.Errorf("passed_over =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
				}
				if len(doc.Stale) != 0 {
					t.Errorf("stale_allow_entries = %+v, want none", doc.Stale)
				}
			})
		}
		t.Run("entries that match nothing", func(t *testing.T) {
			doc, _ := read(t, []string{"-json", "-allow", stale}, exitError)
			var got string
			for _, s := range doc.Stale {
				got += fmt.Sprintf("%s:%d: %s\n", filepath.Base(s.File), s.Line, s.Message)
			}
			if want := staleGone + stalePlain + staleWrapped + staleGen + staleByName; got != want {
				t.Errorf("stale_allow_entries =\n%s\nwant\n%s", got, want)
			}
		})
	})

	// A function that fails does not say what it returns, and an entry
	// about a type it may return a circuit of is not said to match nothing.
	write(t, filepath.Join(dir, "failed", "failed_test.go"), passedFailedTest)
	unknown := allow("unknown.txt", "# example.org/target/failed\npassed over: returned\n")
	runCasesIn(t, dir, []runCase{
		{
			name:       "an entry about a type of a package whose GnarkspectCircuits panics",
			args:       []string{"-allow", unknown, "./failed"},
			code:       exitError,
			stdout:     []string{"# example.org/target/failed\nerror: GnarkspectCircuits: panic: assignment to entry in nil map\n"},
			notStdouts: []string{"note:", "passed over"},
			notStderrs: []string{"unknown.txt"},
		},
	})
}
