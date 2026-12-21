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

// The documents of these tests are written as -json prints them, field by
// field, so that what the comparison reads is the document and not a type of
// the command. Each case says what changed between its two documents, and
// the lines and the exit status are known from that alone.

func cmpDoc(exit int, packages ...string) string {
	return fmt.Sprintf(`{"exit_status": %d, "summary": {"packages": %d}, "packages": [%s]}`, exit, len(packages), strings.Join(packages, ", "))
}

// cmpDocPassed is a document that passes over the types given, each as
// `{"package": ..., "type": ..., "reason": ...}`.
func cmpDocPassed(exit int, passed []string, packages ...string) string {
	return fmt.Sprintf(`{"exit_status": %d, "packages": [%s], "passed_over": [%s]}`, exit, strings.Join(packages, ", "), strings.Join(passed, ", "))
}

func cmpPkg(name string, circuits ...string) string {
	return fmt.Sprintf(`{"package": %q, "circuits": [%s]}`, name, strings.Join(circuits, ", "))
}

// cmpCirc is a circuit with the fields given, each written as JSON.
func cmpCirc(name string, fields ...string) string {
	return fmt.Sprintf(`{"circuit": %q, "gnark": "v0.10.0"%s}`, name, withComma(fields))
}

func withComma(fields []string) string {
	if len(fields) == 0 {
		return ""
	}
	return ", " + strings.Join(fields, ", ")
}

func cmpChecks(entries ...string) string {
	return `"checks": [` + strings.Join(entries, ", ") + `]`
}

func cmpCheck(check, status, reason string) string {
	if reason == "" {
		return fmt.Sprintf(`{"check": %q, "status": %q}`, check, status)
	}
	return fmt.Sprintf(`{"check": %q, "status": %q, "reason": %q}`, check, status, reason)
}

// cmpRan is the checks of a circuit on which all four ran.
var cmpRan = cmpChecks(
	cmpCheck(checkInput, statusRan, ""),
	cmpCheck(checkHint, statusRan, ""),
	cmpCheck(checkFreeHint, statusRan, ""),
	cmpCheck(checkFreePublic, statusRan, ""),
)

func cmpFindings(findings ...string) string {
	return `"findings": [` + strings.Join(findings, ", ") + `]`
}

// docFinding is a finding with its key. how is "", "allowed", "in_gnark"
// or both.
func docFinding(key string, how ...string) string {
	check := key[:strings.Index(key, ":")]
	allowed := false
	inGnark := ""
	for _, h := range how {
		switch h {
		case "allowed":
			allowed = true
		case "in_gnark":
			inGnark = `, "in_gnark": true`
		}
	}
	return fmt.Sprintf(`{"check": %q, "kind": "public", "name": "N", "wire": 7, "key": %q, "allowed": %t%s}`, check, key, allowed, inGnark)
}

func cmpMutations(witnesses ...string) string {
	return `"mutations": [` + strings.Join(witnesses, ", ") + `]`
}

// docWitness is a witness that could be used, with the fields given.
func docWitness(n int, fields ...string) string {
	return fmt.Sprintf(`{"witness": %d, "hint_calls": 1, "outputs": []%s}`, n, withComma(fields))
}

func docWitnessError(n int) string {
	return fmt.Sprintf(`{"witness": %d, "error": "does not solve the circuit"}`, n)
}

func cmpHints(hints ...string) string {
	return `"hints": [` + strings.Join(hints, ", ") + `]`
}

// cmpHintOf is a hint with its calls and mutations, and the reasons of
// not_checked given as cmpReason.
func cmpHintOf(name string, calls, mutations int, reasons ...string) string {
	return fmt.Sprintf(`{"hint": %q, "calls": %d, "calls_tried": 0, "hint_outputs": %d, "mutations": %d, "tried": %d, "not_checked": [%s]}`,
		name, calls, 2*calls, mutations, mutations, strings.Join(reasons, ", "))
}

// cmpHintCalls is a hint with no mutations whose calls, and those of its
// reason many-outputs, are given as uint64, so that a count no int32 holds
// can be written.
func cmpHintCalls(name string, calls, reasonCalls uint64) string {
	return fmt.Sprintf(`{"hint": %q, "calls": %d, "mutations": 0, "not_checked": [{"reason": "many-outputs", "calls": %d, "mutations": 0}]}`, name, calls, reasonCalls)
}

func cmpReason(word string, calls, mutations int) string {
	return fmt.Sprintf(`{"reason": %q, "calls": %d, "mutations": %d}`, word, calls, mutations)
}

// compareIn writes the two documents to files and runs the command on
// them, in a directory with no module, so that nothing it does can be a
// check: a check needs the go command and a module.
func compareIn(t *testing.T, old, cur string, flags ...string) (code int, stdout, stderr string) {
	t.Helper()
	dir := t.TempDir()
	enter(t, dir)
	if err := os.WriteFile("old.json", []byte(old), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("new.json", []byte(cur), 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errs bytes.Buffer
	code = run(append(append([]string{"-compare"}, flags...), "old.json", "new.json"), &out, &errs)
	if left, err := os.ReadDir(dir); err != nil || len(left) != 2 {
		t.Errorf("the directory has %d files after the run, want the 2 documents (%v)", len(left), err)
	}
	return code, out.String(), errs.String()
}

const cmpP = "example.org/zk"

// TestCompare runs the command with -compare on pairs of documents whose
// difference is known, and checks every line it prints and its exit status.
func TestCompare(t *testing.T) {
	const (
		hA = "example.org/zk.a"
		hB = "example.org/zk.b"
		hC = "example.org/zk.c"
		hD = "example.org/zk.d"
		hE = "example.org/zk.e"
		hF = "example.org/zk.f"
		hG = "github.com/consensys/gnark/std/math/bits.nBits"
	)
	cases := []struct {
		name     string
		old, cur string
		code     int
		want     []string // the lines before the last
		last     string
	}{
		{
			name: "the same document",
			old:  cmpDoc(1, cmpPkg(cmpP, cmpCirc("X", cmpRan, cmpFindings(docFinding("unconstrained-input:A"))))),
			cur:  cmpDoc(1, cmpPkg(cmpP, cmpCirc("X", cmpRan, cmpFindings(docFinding("unconstrained-input:A"))))),
			code: 0,
			last: "gnarkspect: 0 worse, 0 better, 0 neither, 0 not comparable",
		},
		{
			name: "no package in either",
			old:  cmpDoc(2),
			cur:  cmpDoc(2),
			code: 0,
			last: "gnarkspect: 0 worse, 0 better, 0 neither, 0 not comparable",
		},
		{
			// The status is said when one of the two is 2 and the other
			// is not. 0 and 1 are the findings, which are said one by one.
			name: "the exit status went to 2",
			old:  cmpDoc(1),
			cur:  cmpDoc(2),
			code: 1,
			want: []string{"worse: exit-status: old 1, new 2"},
			last: "gnarkspect: 1 worse, 0 better, 0 neither, 0 not comparable",
		},
		{
			name: "the exit status came from 2",
			old:  cmpDoc(2),
			cur:  cmpDoc(0),
			code: 0,
			want: []string{"better: exit-status: old 2, new 0"},
			last: "gnarkspect: 0 worse, 1 better, 0 neither, 0 not comparable",
		},
		{
			name: "the exit status went from 0 to 1",
			old:  cmpDoc(0),
			cur:  cmpDoc(1),
			code: 0,
			last: "gnarkspect: 0 worse, 0 better, 0 neither, 0 not comparable",
		},
		{
			// A circuit that is gone is worse, and is named as passed over
			// when the new document passes over a type of its name. A new
			// circuit is neither, and its findings are new.
			name: "circuits gone and new",
			old: cmpDocPassed(1, []string{`{"package": "example.org/zk", "type": "C", "reason": "generic", "allowed": false}`},
				cmpPkg(cmpP, cmpCirc("A", cmpRan), cmpCirc("B", cmpRan), cmpCirc("D", cmpRan))),
			cur: cmpDocPassed(1, []string{`{"package": "example.org/zk", "type": "A", "reason": "test-file", "allowed": true}`, `{"package": "example.org/other", "type": "D", "reason": "test-file", "allowed": false}`},
				cmpPkg(cmpP, cmpCirc("B", cmpRan), cmpCirc("C", cmpRan, cmpFindings(docFinding("unconstrained-input:N"), docFinding("unconstrained-input:M", "allowed"))))),
			code: 1,
			want: []string{
				"worse: gone-circuit: A in example.org/zk: the new document passes over a type of this name: test-file",
				"neither: new-circuit: C in example.org/zk: the old document passes over a type of this name: generic",
				"neither: new-finding: C in example.org/zk: unconstrained-input:M: allowed",
				"worse: new-finding: C in example.org/zk: unconstrained-input:N",
				"worse: gone-circuit: D in example.org/zk",
			},
			last: "gnarkspect: 3 worse, 0 better, 2 neither, 0 not comparable",
		},
		{
			// A package is compared by its circuits: one that did not
			// load in the new run has none, and they are gone.
			name: "a package that did not load",
			old:  cmpDoc(0, cmpPkg(cmpP, cmpCirc("A", cmpRan))),
			cur:  cmpDoc(2, `{"package": "example.org/zk", "errors": ["not checked: the go command could not load the package"], "circuits": []}`),
			code: 1,
			want: []string{
				"worse: exit-status: old 0, new 2",
				"worse: gone-circuit: A in example.org/zk",
			},
			last: "gnarkspect: 2 worse, 0 better, 0 neither, 0 not comparable",
		},
		{
			name: "checks",
			old: cmpDoc(0, cmpPkg(cmpP,
				cmpCirc("X", cmpChecks(
					cmpCheck(checkInput, statusRan, ""),
					cmpCheck(checkHint, statusRan, ""),
					cmpCheck(checkFreeHint, statusNotRun, reasonNoMutate),
					cmpCheck(checkFreePublic, statusNotRun, reasonNoMutate),
				)),
				cmpCirc("Y", cmpChecks(
					cmpCheck(checkInput, statusRan, ""),
					cmpCheck(checkHint, statusNotRun, reasonHintsNotRead),
					cmpCheck(checkFreeHint, statusInPart, reasonWitnessError),
					cmpCheck(checkFreePublic, statusInPart, reasonWitnessError),
				)),
			)),
			cur: cmpDoc(0, cmpPkg(cmpP,
				cmpCirc("X", cmpChecks(
					cmpCheck(checkInput, statusRan, ""),
					cmpCheck(checkHint, statusNotRun, reasonHintsNotRead),
					cmpCheck(checkFreeHint, statusRan, ""),
					cmpCheck(checkFreePublic, statusNotRun, reasonNoOutput),
				)),
				cmpCirc("Y", cmpChecks(
					cmpCheck(checkInput, statusRan, ""),
					cmpCheck(checkHint, statusInPart, reasonHintsNotRead),
					cmpCheck(checkFreeHint, statusNotRun, reasonWitnessError),
					cmpCheck(checkFreePublic, statusRan, ""),
				)),
			)),
			code: 1,
			want: []string{
				"worse: check-ran-less: X in example.org/zk: unused-hint-output: old ran, new not-run (hints-not-read)",
				"better: check-ran-more: X in example.org/zk: free-hint-output: old not-run (no-mutate), new ran",
				"neither: check-reason: X in example.org/zk: free-public-output: old not-run (no-mutate), new not-run (no-output)",
				"better: check-ran-more: Y in example.org/zk: unused-hint-output: old not-run (hints-not-read), new ran-in-part (hints-not-read)",
				"worse: check-ran-less: Y in example.org/zk: free-hint-output: old ran-in-part (witness-error), new not-run (witness-error)",
				"better: check-ran-more: Y in example.org/zk: free-public-output: old ran-in-part (witness-error), new ran",
			},
			last: "gnarkspect: 2 worse, 3 better, 1 neither, 0 not comparable",
		},
		{
			// A document of a release before checks were in it, a check
			// that one document has and the other does not, and a status
			// this release does not know are not comparable, and make the
			// exit status 2 whatever else changed.
			name: "checks not comparable",
			old: cmpDoc(0, cmpPkg(cmpP,
				cmpCirc("A"),
				cmpCirc("B", cmpRan),
				cmpCirc("C"),
				cmpCirc("D", cmpChecks(cmpCheck(checkInput, statusRan, ""), cmpCheck("free-other", statusRan, ""))),
				cmpCirc("E", cmpChecks(cmpCheck(checkInput, "ran-twice", ""), cmpCheck(checkHint, statusRan, ""))),
			)),
			cur: cmpDoc(0, cmpPkg(cmpP,
				cmpCirc("A", cmpRan),
				cmpCirc("B"),
				cmpCirc("C"),
				cmpCirc("D", cmpChecks(cmpCheck(checkInput, statusNotRun, reasonCompile), cmpCheck("free-new", statusRan, ""))),
				cmpCirc("E", cmpChecks(cmpCheck(checkInput, statusRan, ""), cmpCheck(checkHint, statusRan, ""))),
			)),
			code: 2,
			want: []string{
				"not-comparable: checks: A in example.org/zk: the old document has no checks",
				"not-comparable: checks: B in example.org/zk: the new document has no checks",
				"not-comparable: checks: C in example.org/zk: neither document has checks",
				"worse: check-ran-less: D in example.org/zk: unconstrained-input: old ran, new not-run (compile-failed)",
				"not-comparable: checks: D in example.org/zk: free-other: the new document has no such check",
				"not-comparable: checks: D in example.org/zk: free-new: the old document has no such check",
				"not-comparable: checks: E in example.org/zk: unconstrained-input: old ran-twice, new ran",
			},
			last: "gnarkspect: 1 worse, 0 better, 0 neither, 6 not comparable",
		},
		{
			// A status this release does not know is not comparable, also
			// when both documents have the same word, and a finding of
			// that check that is gone has no line of its own: the line
			// about the check says why. So is a check that a finding names
			// and neither document has, and a check with no status. A
			// check, or a reason of a check, that this release does not
			// know is compared like any other.
			name: "words this release does not know",
			old: cmpDoc(1, cmpPkg(cmpP,
				cmpCirc("C", cmpChecks(cmpCheck(checkInput, "ran-twice", "")), cmpFindings(docFinding("unconstrained-input:A"))),
				cmpCirc("F", cmpChecks(`{"check": "unconstrained-input"}`)),
				cmpCirc("G", cmpChecks(cmpCheck("free-other", statusRan, ""), cmpCheck("free-same", statusNotRun, "too-big"))),
				cmpCirc("H", cmpChecks(cmpCheck(checkInput, statusNotRun, "too-big"), cmpCheck(checkHint, statusNotRun, "too-old"))),
				cmpCirc("I", cmpChecks(cmpCheck(checkInput, statusRan, "")), cmpFindings(docFinding("free-other:Z"))),
				cmpCirc("J", cmpChecks(cmpCheck(checkInput, statusRan, "")), cmpFindings(docFinding("zz-check:A"))),
			)),
			cur: cmpDoc(0, cmpPkg(cmpP,
				cmpCirc("C", cmpChecks(cmpCheck(checkInput, "ran-twice", "")), cmpFindings()),
				cmpCirc("F", cmpChecks(`{"check": "unconstrained-input"}`)),
				cmpCirc("G", cmpChecks(cmpCheck("free-other", statusNotRun, "too-big"), cmpCheck("free-same", statusNotRun, "too-big"))),
				cmpCirc("H", cmpChecks(cmpCheck(checkInput, statusNotRun, "too-new"), cmpCheck(checkHint, statusNotRun, "too-old"))),
				cmpCirc("I", cmpChecks(cmpCheck(checkInput, statusRan, "")), cmpFindings()),
				cmpCirc("J", cmpChecks(cmpCheck(checkInput, statusRan, "")), cmpFindings(docFinding("aa-check:B"))),
			)),
			code: 2,
			want: []string{
				"not-comparable: checks: C in example.org/zk: unconstrained-input: old ran-twice, new ran-twice",
				"not-comparable: checks: F in example.org/zk: unconstrained-input: old no status, new no status",
				"worse: check-ran-less: G in example.org/zk: free-other: old ran, new not-run (too-big)",
				"neither: check-reason: H in example.org/zk: unconstrained-input: old not-run (too-big), new not-run (too-new)",
				"not-comparable: checks: I in example.org/zk: free-other: neither document has such check",
				"not-comparable: checks: J in example.org/zk: aa-check: neither document has such check",
				"not-comparable: checks: J in example.org/zk: zz-check: neither document has such check",
				"worse: new-finding: J in example.org/zk: aa-check:B",
			},
			last: "gnarkspect: 2 worse, 0 better, 1 neither, 5 not comparable",
		},
		{
			// A document that says a check did not run, and has a finding
			// of it, cannot say whether the finding was looked for: the
			// check is not comparable, also when both documents say the
			// same of it.
			name: "a finding of a check that did not run",
			old: cmpDoc(1, cmpPkg(cmpP,
				cmpCirc("X", cmpChecks(cmpCheck(checkHint, statusNotRun, reasonHintsNotRead)), cmpFindings(docFinding("unused-hint-output:"+hA+"#0"))),
				cmpCirc("Y", cmpChecks(cmpCheck(checkHint, statusNotRun, reasonHintsNotRead))),
			)),
			cur: cmpDoc(0, cmpPkg(cmpP,
				cmpCirc("X", cmpChecks(cmpCheck(checkHint, statusNotRun, reasonHintsNotRead)), cmpFindings()),
				cmpCirc("Y", cmpChecks(cmpCheck(checkHint, statusNotRun, reasonHintsNotRead)), cmpFindings(docFinding("unused-hint-output:"+hA+"#0"))),
			)),
			code: 2,
			want: []string{
				"not-comparable: checks: X in example.org/zk: unused-hint-output: old not-run (hints-not-read), new not-run (hints-not-read)",
				"not-comparable: checks: Y in example.org/zk: unused-hint-output: old not-run (hints-not-read), new not-run (hints-not-read)",
				"worse: new-finding: Y in example.org/zk: unused-hint-output:example.org/zk.a#0",
			},
			last: "gnarkspect: 1 worse, 0 better, 0 neither, 2 not comparable",
		},
		{
			// An exit status that is not 0, 1 or 2 is not comparable,
			// also when both documents have it.
			name: "an exit status this release does not know",
			old:  cmpDoc(3),
			cur:  cmpDoc(3),
			code: 2,
			want: []string{"not-comparable: exit-status: old 3, new 3"},
			last: "gnarkspect: 0 worse, 0 better, 0 neither, 1 not comparable",
		},
		{
			name: "an exit status below 0",
			old:  cmpDoc(-1),
			cur:  cmpDoc(0),
			code: 2,
			want: []string{"not-comparable: exit-status: old -1, new 0"},
			last: "gnarkspect: 0 worse, 0 better, 0 neither, 1 not comparable",
		},
		{
			// Both runs end with 2 and the new one has a reason of its
			// own, a package that did not load and had no circuit: there
			// is no line, as the exit status is said only when one of the
			// two is 2.
			name: "both exit statuses 2",
			old:  `{"exit_status": 2, "packages": [], "stale_allow_entries": ["== A"]}`,
			cur:  `{"exit_status": 2, "packages": [{"package": "example.org/zk/broken", "errors": ["no Go files"], "circuits": []}], "stale_allow_entries": ["== A"]}`,
			code: 0,
			last: "gnarkspect: 0 worse, 0 better, 0 neither, 0 not comparable",
		},
		{
			// A list that is null or not there is empty, but for checks
			// and hints.
			name: "lists that are null or not there",
			old: cmpDoc(1,
				cmpPkg(cmpP, cmpCirc("X", cmpRan, cmpFindings(docFinding("unconstrained-input:A")), cmpMutations(docWitness(1, cmpHints(), cmpFindings())))),
				`{"package": "example.org/zk/y", "circuits": [{"circuit": "Y", "checks": []}]}`,
			),
			cur: cmpDoc(0,
				cmpPkg(cmpP, cmpCirc("X", cmpRan, `"findings": null`)),
				`{"package": "example.org/zk/y", "circuits": null}`,
			),
			code: 1,
			want: []string{
				"better: gone-finding: X in example.org/zk: unconstrained-input:A",
				"worse: gone-witness: X in example.org/zk: witness 1: not in the new document",
				"worse: gone-circuit: Y in example.org/zk/y",
			},
			last: "gnarkspect: 2 worse, 1 better, 0 neither, 0 not comparable",
		},
		{
			// A finding is new or gone by its key, and is worse or better
			// when it is counted: it is not accepted, and it is not about a
			// hint of gnark's own, unless it moves a public input. Two
			// findings with one key are one, which is counted when one of
			// them is and accepted when both are. Accepting a finding, or no
			// longer accepting it, is neither.
			name: "findings",
			old: cmpDoc(1, cmpPkg(cmpP, cmpCirc("X", cmpRan,
				cmpFindings(
					docFinding("unconstrained-input:Gone"),
					docFinding("unconstrained-input:GoneAllowed", "allowed"),
					docFinding("unconstrained-input:Kept"),
					docFinding("unconstrained-input:Accepted"),
					docFinding("unconstrained-input:Unaccepted", "allowed"),
					docFinding("unused-hint-output:"+hA+"#1"),
					docFinding("unused-hint-output:"+hA+"#1"),
					docFinding("unused-hint-output:"+hE+"#0"),
					docFinding("unused-hint-output:"+hE+"#0", "allowed"),
				),
				cmpMutations(docWitness(1, cmpHints(), cmpFindings(
					docFinding("free-hint-output:"+hB+"#0"),
					docFinding("free-hint-output:"+hG+"#0", "in_gnark"),
				))),
			))),
			cur: cmpDoc(1, cmpPkg(cmpP, cmpCirc("X", cmpRan,
				cmpFindings(
					docFinding("unconstrained-input:New"),
					docFinding("unconstrained-input:NewAllowed", "allowed"),
					docFinding("unconstrained-input:Kept"),
					docFinding("unconstrained-input:Accepted", "allowed"),
					docFinding("unconstrained-input:Unaccepted"),
					docFinding("unused-hint-output:"+hA+"#1"),
					docFinding("unused-hint-output:"+hE+"#0", "allowed"),
					docFinding("unused-hint-output:"+hE+"#0", "allowed"),
					docFinding("unused-hint-output:"+hF+"#0"),
					docFinding("unused-hint-output:"+hF+"#0", "allowed"),
					docFinding("unused-hint-output:"+hG+"#2", "in_gnark"),
				),
				cmpMutations(docWitness(1, cmpHints(), cmpFindings(
					docFinding("free-public-output:Out@"+hG+"#0", "in_gnark"),
					docFinding("free-hint-output:"+hG+"#1", "in_gnark"),
				))),
			))),
			code: 1,
			want: []string{
				"better: gone-finding: X in example.org/zk: free-hint-output:example.org/zk.b#0",
				"neither: gone-finding: X in example.org/zk: free-hint-output:github.com/consensys/gnark/std/math/bits.nBits#0: of gnark's own hint",
				"neither: new-finding: X in example.org/zk: free-hint-output:github.com/consensys/gnark/std/math/bits.nBits#1: of gnark's own hint",
				"worse: new-finding: X in example.org/zk: free-public-output:Out@github.com/consensys/gnark/std/math/bits.nBits#0",
				"neither: finding-allowed: X in example.org/zk: unconstrained-input:Accepted",
				"better: gone-finding: X in example.org/zk: unconstrained-input:Gone",
				"neither: gone-finding: X in example.org/zk: unconstrained-input:GoneAllowed: allowed",
				"worse: new-finding: X in example.org/zk: unconstrained-input:New",
				"neither: new-finding: X in example.org/zk: unconstrained-input:NewAllowed: allowed",
				"neither: finding-not-allowed: X in example.org/zk: unconstrained-input:Unaccepted",
				"neither: finding-allowed: X in example.org/zk: unused-hint-output:example.org/zk.e#0",
				"worse: new-finding: X in example.org/zk: unused-hint-output:example.org/zk.f#0",
				"neither: new-finding: X in example.org/zk: unused-hint-output:github.com/consensys/gnark/std/math/bits.nBits#2: of gnark's own hint",
			},
			last: "gnarkspect: 3 worse, 2 better, 8 neither, 0 not comparable",
		},
		{
			// A finding the new document does not have is gone only where
			// that document looked for it: its check ran there, or ran in
			// part, and the witnesses that found it could be used.
			name: "findings that were not looked for",
			old: cmpDoc(1, cmpPkg(cmpP,
				cmpCirc("NotRun", cmpRan, cmpFindings(docFinding("unused-hint-output:"+hA+"#0"))),
				cmpCirc("NoChecks", cmpRan, cmpFindings(docFinding("unconstrained-input:A"))),
				cmpCirc("Witness", cmpRan, cmpMutations(
					docWitness(1, cmpHints(), cmpFindings(docFinding("free-hint-output:"+hA+"#0"))),
					docWitness(2, cmpHints(), cmpFindings(docFinding("free-hint-output:"+hB+"#0"))),
					docWitnessError(3),
				)),
			)),
			cur: cmpDoc(1, cmpPkg(cmpP,
				cmpCirc("NotRun", cmpChecks(
					cmpCheck(checkInput, statusRan, ""),
					cmpCheck(checkHint, statusNotRun, reasonHintsNotRead),
					cmpCheck(checkFreeHint, statusRan, ""),
					cmpCheck(checkFreePublic, statusRan, ""),
				), cmpFindings()),
				cmpCirc("NoChecks", cmpFindings()),
				cmpCirc("Witness", cmpChecks(
					cmpCheck(checkInput, statusRan, ""),
					cmpCheck(checkHint, statusRan, ""),
					cmpCheck(checkFreeHint, statusInPart, reasonWitnessError),
					cmpCheck(checkFreePublic, statusRan, ""),
				), cmpMutations(
					docWitness(1, cmpHints(), cmpFindings()),
					docWitnessError(2),
					docWitnessError(3),
				)),
			)),
			code: 2,
			want: []string{
				"not-comparable: checks: NoChecks in example.org/zk: the new document has no checks",
				"worse: check-ran-less: NotRun in example.org/zk: unused-hint-output: old ran, new not-run (hints-not-read)",
				"worse: check-ran-less: Witness in example.org/zk: free-hint-output: old ran, new ran-in-part (witness-error)",
				"better: gone-finding: Witness in example.org/zk: free-hint-output:example.org/zk.a#0",
				"worse: gone-witness: Witness in example.org/zk: witness 2: could not be used in the new run",
			},
			last: "gnarkspect: 3 worse, 1 better, 0 neither, 1 not comparable",
		},
		{
			// A witness is one that could be used: one the new document
			// does not have, or has with an error, is gone.
			name: "witnesses",
			old: cmpDoc(0, cmpPkg(cmpP, cmpCirc("X", cmpRan, cmpMutations(
				docWitness(1, cmpHints(cmpHintOf(hA, 1, 3))),
				docWitness(2, cmpHints()),
				docWitnessError(3),
				docWitness(4, cmpHints()),
				docWitnessError(6),
			)))),
			cur: cmpDoc(0, cmpPkg(cmpP, cmpCirc("X", cmpRan, cmpMutations(
				docWitness(1, cmpHints(cmpHintOf(hA, 1, 3))),
				docWitnessError(2),
				docWitness(3, cmpHints()),
				docWitness(5, cmpHints()),
				docWitnessError(6),
			)))),
			code: 1,
			want: []string{
				"worse: gone-witness: X in example.org/zk: witness 2: could not be used in the new run",
				"better: new-witness: X in example.org/zk: witness 3: could not be used in the old run",
				"worse: gone-witness: X in example.org/zk: witness 4: not in the new document",
				"better: new-witness: X in example.org/zk: witness 5: not in the old document",
			},
			last: "gnarkspect: 2 worse, 2 better, 0 neither, 0 not comparable",
		},
		{
			// A reason is compared by the part of its hint it holds for, of
			// the calls and of the mutations. A larger part of either is
			// worse, also when the other part is smaller.
			name: "hints",
			old: cmpDoc(0, cmpPkg(cmpP, cmpCirc("X", cmpRan, cmpMutations(docWitness(1, cmpHints(
				cmpHintOf(hA, 2, 10),
				cmpHintOf(hB, 4, 100, cmpReason("mutate-runs", 2, 40), cmpReason("hint-failed", 1, 5)),
				cmpHintOf(hC, 2, 10, cmpReason("many-outputs", 1, 0)),
				cmpHintOf(hD, 3, 9, cmpReason("call-not-made", 1, 3)),
				cmpHintOf(hG, 1, 0, cmpReason("no-gnark-hints", 1, 0)),
			)))))),
			cur: cmpDoc(0, cmpPkg(cmpP, cmpCirc("X", cmpRan, cmpMutations(docWitness(1, cmpHints(
				cmpHintOf(hA, 2, 10, cmpReason("many-outputs", 2, 0)),
				cmpHintOf(hB, 8, 200, cmpReason("mutate-runs", 4, 80), cmpReason("hint-failed", 1, 20)),
				cmpHintOf(hC, 4, 20, cmpReason("many-outputs", 1, 0)),
				cmpHintOf(hD, 3, 9),
				cmpHintOf(hE, 1, 4, cmpReason("many-inputs", 1, 0)),
				cmpHintOf(hF, 1, 4),
			)))))),
			code: 1,
			want: []string{
				"worse: hint-checked-less: X in example.org/zk: witness 1: hint example.org/zk.a: many-outputs: old 0 of 2 calls and 0 of 10 mutations, new 2 of 2 calls and 0 of 10 mutations",
				"worse: hint-checked-less: X in example.org/zk: witness 1: hint example.org/zk.b: hint-failed: old 1 of 4 calls and 5 of 100 mutations, new 1 of 8 calls and 20 of 200 mutations",
				"better: hint-checked-more: X in example.org/zk: witness 1: hint example.org/zk.c: many-outputs: old 1 of 2 calls and 0 of 10 mutations, new 1 of 4 calls and 0 of 20 mutations",
				"better: hint-checked-more: X in example.org/zk: witness 1: hint example.org/zk.d: call-not-made: old 1 of 3 calls and 3 of 9 mutations, new 0 of 3 calls and 0 of 9 mutations",
				"neither: new-hint: X in example.org/zk: witness 1: hint example.org/zk.e: not checked: many-inputs",
				"neither: new-hint: X in example.org/zk: witness 1: hint example.org/zk.f",
				"neither: gone-hint: X in example.org/zk: witness 1: hint github.com/consensys/gnark/std/math/bits.nBits: not checked: no-gnark-hints",
			},
			last: "gnarkspect: 2 worse, 2 better, 3 neither, 0 not comparable",
		},
		{
			// A reason this release does not know is compared like any
			// other. One that holds for fewer than none, or for more than
			// its hint has, in either document, is not comparable, also
			// when both documents have the same numbers.
			name: "reasons this release does not know, and numbers that are not a part",
			old: cmpDoc(0, cmpPkg(cmpP, cmpCirc("X", cmpRan, cmpMutations(docWitness(1, cmpHints(
				cmpHintOf(hA, 2, 10),
				cmpHintOf(hB, 2, 10, cmpReason("many-outputs", 3, 0)),
				cmpHintOf(hC, 2, 10, cmpReason("many-outputs", 1, 0)),
				cmpHintOf(hD, -1, 10),
			)))))),
			cur: cmpDoc(0, cmpPkg(cmpP, cmpCirc("X", cmpRan, cmpMutations(docWitness(1, cmpHints(
				cmpHintOf(hA, 2, 10, cmpReason("too-many-wires", 1, 0)),
				cmpHintOf(hB, 2, 10, cmpReason("many-outputs", 3, 0)),
				cmpHintOf(hC, 2, 10, cmpReason("many-outputs", 1, -2)),
				cmpHintOf(hD, -1, 10, cmpReason("mutate-runs", 0, 5)),
			)))))),
			code: 2,
			want: []string{
				"worse: hint-checked-less: X in example.org/zk: witness 1: hint example.org/zk.a: too-many-wires: old 0 of 2 calls and 0 of 10 mutations, new 1 of 2 calls and 0 of 10 mutations",
				"not-comparable: hints: X in example.org/zk: witness 1: hint example.org/zk.b: many-outputs: old 3 of 2 calls and 0 of 10 mutations, new 3 of 2 calls and 0 of 10 mutations",
				"not-comparable: hints: X in example.org/zk: witness 1: hint example.org/zk.c: many-outputs: old 1 of 2 calls and 0 of 10 mutations, new 1 of 2 calls and -2 of 10 mutations",
				"not-comparable: hints: X in example.org/zk: witness 1: hint example.org/zk.d: mutate-runs: old 0 of -1 calls and 0 of 10 mutations, new 0 of -1 calls and 5 of 10 mutations",
			},
			last: "gnarkspect: 1 worse, 0 better, 0 neither, 3 not comparable",
		},
		{
			// The part of the mutations of a hint that has none is 0, as
			// is that of its calls. A reason that holds for every call in
			// both documents and for the same part of the mutations has no
			// line, nor has a new reason that holds for nothing; one that
			// holds for every call in both and for a larger part of the
			// mutations is worse.
			name: "a hint with no mutations",
			old: cmpDoc(0, cmpPkg(cmpP, cmpCirc("X", cmpRan, cmpMutations(docWitness(1, cmpHints(
				cmpHintOf(hA, 2, 0, cmpReason("mutate-runs", 1, 0)),
				cmpHintOf(hB, 2, 10, cmpReason("mutate-runs", 1, 5)),
				cmpHintOf(hC, 0, 10, cmpReason("hint-failed", 0, 5)),
				cmpHintOf(hD, 2, 10),
				cmpHintOf(hE, 2, 10, cmpReason("mutate-runs", 2, 5)),
				cmpHintOf(hF, 2, 10, cmpReason("mutate-runs", 2, 5)),
			)))))),
			cur: cmpDoc(0, cmpPkg(cmpP, cmpCirc("X", cmpRan, cmpMutations(docWitness(1, cmpHints(
				cmpHintOf(hA, 2, 10, cmpReason("mutate-runs", 1, 5)),
				cmpHintOf(hB, 2, 0, cmpReason("mutate-runs", 1, 0)),
				cmpHintOf(hC, 2, 10, cmpReason("hint-failed", 1, 5)),
				cmpHintOf(hD, 2, 10, cmpReason("mutate-runs", 0, 0)),
				cmpHintOf(hE, 4, 20, cmpReason("mutate-runs", 4, 10)),
				cmpHintOf(hF, 2, 10, cmpReason("mutate-runs", 2, 8)),
			)))))),
			code: 1,
			want: []string{
				"worse: hint-checked-less: X in example.org/zk: witness 1: hint example.org/zk.a: mutate-runs: old 1 of 2 calls and 0 of 0 mutations, new 1 of 2 calls and 5 of 10 mutations",
				"better: hint-checked-more: X in example.org/zk: witness 1: hint example.org/zk.b: mutate-runs: old 1 of 2 calls and 5 of 10 mutations, new 1 of 2 calls and 0 of 0 mutations",
				"worse: hint-checked-less: X in example.org/zk: witness 1: hint example.org/zk.c: hint-failed: old 0 of 0 calls and 5 of 10 mutations, new 1 of 2 calls and 5 of 10 mutations",
				"worse: hint-checked-less: X in example.org/zk: witness 1: hint example.org/zk.f: mutate-runs: old 2 of 2 calls and 5 of 10 mutations, new 2 of 2 calls and 8 of 10 mutations",
			},
			last: "gnarkspect: 3 worse, 1 better, 0 neither, 0 not comparable",
		},
		{
			// The parts are compared exactly, also when the products of the
			// counts do not fit in 64 bits: 1 of 4 calls is a smaller part
			// than 2^62 of 2^62, the largest count is as large a part of
			// itself as 1 of 1, and 2^62 of 2^62+1 is larger than 2^62-1 of
			// 2^62 by 1 in 2^124.
			name: "counts whose products do not fit in 64 bits",
			old: cmpDoc(0, cmpPkg(cmpP, cmpCirc("X", cmpRan, cmpMutations(docWitness(1, cmpHints(
				cmpHintCalls(hA, 4, 1),
				cmpHintCalls(hB, 1<<62, 1<<62),
				cmpHintCalls(hC, 1<<63-1, 1<<63-1),
				cmpHintCalls(hD, 1<<62, 1<<62-1),
			)))))),
			cur: cmpDoc(0, cmpPkg(cmpP, cmpCirc("X", cmpRan, cmpMutations(docWitness(1, cmpHints(
				cmpHintCalls(hA, 1<<62, 1<<62),
				cmpHintCalls(hB, 4, 1),
				cmpHintCalls(hC, 1, 1),
				cmpHintCalls(hD, 1<<62+1, 1<<62),
			)))))),
			code: 1,
			want: []string{
				"worse: hint-checked-less: X in example.org/zk: witness 1: hint example.org/zk.a: many-outputs: old 1 of 4 calls and 0 of 0 mutations, new 4611686018427387904 of 4611686018427387904 calls and 0 of 0 mutations",
				"better: hint-checked-more: X in example.org/zk: witness 1: hint example.org/zk.b: many-outputs: old 4611686018427387904 of 4611686018427387904 calls and 0 of 0 mutations, new 1 of 4 calls and 0 of 0 mutations",
				"worse: hint-checked-less: X in example.org/zk: witness 1: hint example.org/zk.d: many-outputs: old 4611686018427387903 of 4611686018427387904 calls and 0 of 0 mutations, new 4611686018427387904 of 4611686018427387905 calls and 0 of 0 mutations",
			},
			last: "gnarkspect: 2 worse, 1 better, 0 neither, 0 not comparable",
		},
		{
			// A run with -gnark-hints and one without: the hint of gnark's
			// own that one of them left as it is, and the other tried,
			// gains reasons, which are worse, and loses no-gnark-hints,
			// which is better.
			name: "-gnark-hints in the new run only",
			old: cmpDoc(0, cmpPkg(cmpP, cmpCirc("X", cmpRan, cmpMutations(docWitness(1, cmpHints(
				cmpHintOf(hG, 1, 0, cmpReason("no-gnark-hints", 1, 0)),
			)))))),
			cur: cmpDoc(0, cmpPkg(cmpP, cmpCirc("X", cmpRan, cmpMutations(docWitness(1, cmpHints(
				cmpHintOf(hG, 1, 18, cmpReason("many-outputs", 1, 0)),
			)))))),
			code: 1,
			want: []string{
				"better: hint-checked-more: X in example.org/zk: witness 1: hint github.com/consensys/gnark/std/math/bits.nBits: no-gnark-hints: old 1 of 1 calls and 0 of 0 mutations, new 0 of 1 calls and 0 of 18 mutations",
				"worse: hint-checked-less: X in example.org/zk: witness 1: hint github.com/consensys/gnark/std/math/bits.nBits: many-outputs: old 0 of 1 calls and 0 of 0 mutations, new 1 of 1 calls and 0 of 18 mutations",
			},
			last: "gnarkspect: 1 worse, 1 better, 0 neither, 0 not comparable",
		},
		{
			// The findings of a witness that could not be used are not
			// read, whichever document has them.
			name: "findings of a witness that could not be used",
			old: cmpDoc(1, cmpPkg(cmpP,
				cmpCirc("X", cmpRan, cmpMutations(`{"witness": 1, "error": "does not solve the circuit", "findings": [`+docFinding("free-hint-output:"+hA+"#0")+`]}`)),
				cmpCirc("Y", cmpRan, cmpMutations(docWitness(1, cmpHints(), cmpFindings()))),
			)),
			cur: cmpDoc(1, cmpPkg(cmpP,
				cmpCirc("X", cmpRan, cmpMutations(docWitness(1, cmpHints(), cmpFindings()))),
				cmpCirc("Y", cmpRan, cmpMutations(`{"witness": 1, "error": "does not solve the circuit", "findings": [`+docFinding("free-hint-output:"+hA+"#0")+`]}`)),
			)),
			code: 1,
			want: []string{
				"better: new-witness: X in example.org/zk: witness 1: could not be used in the old run",
				"worse: gone-witness: Y in example.org/zk: witness 1: could not be used in the new run",
			},
			last: "gnarkspect: 1 worse, 1 better, 0 neither, 0 not comparable",
		},
		{
			// A release before the one that added hints has none, and
			// the hints of a witness both documents could use are then
			// not comparable. A witness one of them could not use has no
			// hints to compare.
			name: "hints not comparable",
			old: cmpDoc(0, cmpPkg(cmpP, cmpCirc("X", cmpRan, cmpMutations(
				docWitness(1),
				docWitness(2, cmpHints()),
				docWitness(3),
				docWitness(4),
			)))),
			cur: cmpDoc(0, cmpPkg(cmpP, cmpCirc("X", cmpRan, cmpMutations(
				docWitness(1, cmpHints()),
				docWitness(2),
				docWitness(3),
				docWitnessError(4),
			)))),
			code: 2,
			want: []string{
				"not-comparable: hints: X in example.org/zk: witness 1: the old document has no hints",
				"not-comparable: hints: X in example.org/zk: witness 2: the new document has no hints",
				"not-comparable: hints: X in example.org/zk: witness 3: neither document has hints",
				"worse: gone-witness: X in example.org/zk: witness 4: could not be used in the new run",
			},
			last: "gnarkspect: 1 worse, 0 better, 0 neither, 3 not comparable",
		},
		{
			name: "better and neither alone",
			old:  cmpDoc(1, cmpPkg(cmpP, cmpCirc("X", cmpRan, cmpFindings(docFinding("unconstrained-input:A"))))),
			cur:  cmpDoc(0, cmpPkg(cmpP, cmpCirc("X", cmpRan, cmpFindings(docFinding("unconstrained-input:B", "allowed"))))),
			code: 0,
			want: []string{
				"better: gone-finding: X in example.org/zk: unconstrained-input:A",
				"neither: new-finding: X in example.org/zk: unconstrained-input:B: allowed",
			},
			last: "gnarkspect: 0 worse, 1 better, 1 neither, 0 not comparable",
		},
		{
			// Packages and circuits are in the order of their names,
			// whatever order the documents have them in.
			name: "order",
			old: cmpDoc(0,
				cmpPkg("example.org/zk/b", cmpCirc("Z", cmpRan), cmpCirc("A", cmpRan)),
				cmpPkg("example.org/zk/a", cmpCirc("Q", cmpRan)),
			),
			cur:  cmpDoc(0),
			code: 1,
			want: []string{
				"worse: gone-circuit: Q in example.org/zk/a",
				"worse: gone-circuit: A in example.org/zk/b",
				"worse: gone-circuit: Z in example.org/zk/b",
			},
			last: "gnarkspect: 3 worse, 0 better, 0 neither, 0 not comparable",
		},
		{
			// Witnesses are in the order of their numbers, whatever order
			// the documents have them in.
			name: "the order of witnesses",
			old:  cmpDoc(0, cmpPkg(cmpP, cmpCirc("X", cmpRan, cmpMutations(docWitness(3, cmpHints()), docWitness(1, cmpHints()))))),
			cur:  cmpDoc(0, cmpPkg(cmpP, cmpCirc("X", cmpRan, cmpMutations(docWitness(4, cmpHints()), docWitness(2, cmpHints()))))),
			code: 1,
			want: []string{
				"worse: gone-witness: X in example.org/zk: witness 1: not in the new document",
				"better: new-witness: X in example.org/zk: witness 2: not in the old document",
				"worse: gone-witness: X in example.org/zk: witness 3: not in the new document",
				"better: new-witness: X in example.org/zk: witness 4: not in the old document",
			},
			last: "gnarkspect: 2 worse, 2 better, 0 neither, 0 not comparable",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := compareIn(t, tc.old, tc.cur)
			if code != tc.code {
				t.Errorf("exit status %d, want %d", code, tc.code)
			}
			if stderr != "" {
				t.Errorf("stderr: %s", stderr)
			}
			want := strings.Join(append(append([]string{}, tc.want...), tc.last), "\n") + "\n"
			if stdout != want {
				t.Errorf("stdout:\n%s\nwant:\n%s", stdout, want)
			}
			// The JSON form has the same changes, in the same order, and
			// the same exit status.
			code, stdout, _ = compareIn(t, tc.old, tc.cur, "-json")
			if code != tc.code {
				t.Errorf("-json: exit status %d, want %d", code, tc.code)
			}
			var doc jsonComparison
			if err := json.Unmarshal([]byte(stdout), &doc); err != nil {
				t.Fatalf("-json: %v\n%s", err, stdout)
			}
			if doc.ExitStatus != tc.code {
				t.Errorf("-json: exit_status %d, want %d", doc.ExitStatus, tc.code)
			}
			if len(doc.Changes) != len(tc.want) {
				t.Fatalf("-json: %d changes, want %d:\n%s", len(doc.Changes), len(tc.want), stdout)
			}
			for i, c := range doc.Changes {
				if prefix := c.Verdict + ": " + c.Change + ": "; !strings.HasPrefix(tc.want[i], prefix) {
					t.Errorf("-json: change %d is %q, the text has %q", i, prefix, tc.want[i])
				}
			}
			if got := fmt.Sprintf("gnarkspect: %d worse, %d better, %d neither, %d not comparable",
				doc.Summary.Worse, doc.Summary.Better, doc.Summary.Neither, doc.Summary.NotComparable); got != tc.last {
				t.Errorf("-json: summary %q, want %q", got, tc.last)
			}
		})
	}
}

// TestCompareJSON checks the JSON form field by field: what names each
// change, and what each document has of it.
func TestCompareJSON(t *testing.T) {
	old := cmpDocPassed(1, nil, cmpPkg(cmpP,
		cmpCirc("Bare"),
		cmpCirc("Gone", cmpRan),
		cmpCirc("X", cmpChecks(
			cmpCheck(checkInput, statusRan, ""),
			cmpCheck(checkHint, statusRan, ""),
			cmpCheck(checkFreeHint, statusRan, ""),
			cmpCheck(checkFreePublic, statusNotRun, reasonNoOutput),
		), cmpFindings(
			docFinding("unconstrained-input:A"),
			docFinding("unconstrained-input:B"),
		), cmpMutations(
			docWitness(1, cmpHints(
				cmpHintOf("example.org/zk.a", 2, 10),
				cmpHintOf("example.org/zk.b", 1, 2, cmpReason("many-inputs", 1, 0)),
			)),
			docWitness(2, cmpHints()),
		)),
	))
	cur := cmpDocPassed(2, []string{`{"package": "example.org/zk", "type": "Gone", "reason": "test-file", "allowed": false}`}, cmpPkg(cmpP,
		cmpCirc("New"),
		cmpCirc("Bare"),
		cmpCirc("X", cmpChecks(
			cmpCheck(checkInput, statusRan, ""),
			cmpCheck(checkHint, statusRan, ""),
			cmpCheck(checkFreeHint, statusInPart, reasonWitnessError),
			cmpCheck(checkFreePublic, statusNotRun, reasonNoOutput),
		), cmpFindings(
			docFinding("unconstrained-input:A", "allowed"),
			docFinding("unconstrained-input:C", "in_gnark"),
		), cmpMutations(
			docWitness(1, cmpHints(
				cmpHintOf("example.org/zk.a", 2, 10, cmpReason("mutate-runs", 1, 4)),
				cmpHintOf("example.org/zk.c", 3, 0, cmpReason("no-gnark-hints", 3, 0)),
			)),
			docWitnessError(2),
		)),
	))
	code, stdout, stderr := compareIn(t, old, cur, "-json")
	if code != 2 || stderr != "" {
		t.Errorf("exit status %d, want 2; stderr: %s", code, stderr)
	}
	want := `{
	"exit_status": 2,
	"summary": {"worse": 5, "better": 1, "neither": 5, "not_comparable": 1},
	"changes": [
		{"verdict": "worse", "change": "exit-status", "old": {"exit_status": 1}, "new": {"exit_status": 2}},
		{"verdict": "not-comparable", "change": "checks", "package": "example.org/zk", "circuit": "Bare", "missing_in": "both"},
		{"verdict": "worse", "change": "gone-circuit", "package": "example.org/zk", "circuit": "Gone", "new": {"passed_over": "test-file"}},
		{"verdict": "neither", "change": "new-circuit", "package": "example.org/zk", "circuit": "New"},
		{"verdict": "worse", "change": "check-ran-less", "package": "example.org/zk", "circuit": "X", "check": "free-hint-output",
			"old": {"status": "ran"}, "new": {"status": "ran-in-part", "reason": "witness-error"}},
		{"verdict": "neither", "change": "finding-allowed", "package": "example.org/zk", "circuit": "X", "check": "unconstrained-input",
			"key": "unconstrained-input:A", "old": {"allowed": false}, "new": {"allowed": true}},
		{"verdict": "better", "change": "gone-finding", "package": "example.org/zk", "circuit": "X", "check": "unconstrained-input",
			"key": "unconstrained-input:B", "old": {"allowed": false}},
		{"verdict": "neither", "change": "new-finding", "package": "example.org/zk", "circuit": "X", "check": "unconstrained-input",
			"key": "unconstrained-input:C", "new": {"allowed": false, "in_gnark": true}},
		{"verdict": "worse", "change": "hint-checked-less", "package": "example.org/zk", "circuit": "X", "witness": 1,
			"hint": "example.org/zk.a", "reason": "mutate-runs",
			"old": {"calls": 0, "hint_calls": 2, "mutations": 0, "hint_mutations": 10},
			"new": {"calls": 1, "hint_calls": 2, "mutations": 4, "hint_mutations": 10}},
		{"verdict": "neither", "change": "gone-hint", "package": "example.org/zk", "circuit": "X", "witness": 1,
			"hint": "example.org/zk.b", "old": {"calls": 1, "mutations": 2, "not_checked": [{"reason": "many-inputs", "calls": 1, "mutations": 0}]}},
		{"verdict": "neither", "change": "new-hint", "package": "example.org/zk", "circuit": "X", "witness": 1,
			"hint": "example.org/zk.c", "new": {"calls": 3, "mutations": 0, "not_checked": [{"reason": "no-gnark-hints", "calls": 3, "mutations": 0}]}},
		{"verdict": "worse", "change": "gone-witness", "package": "example.org/zk", "circuit": "X", "witness": 2,
			"new": {"error": "does not solve the circuit"}}
	]
}`
	var got, expected map[string]any
	if err := json.Unmarshal([]byte(stdout), &got); err != nil {
		t.Fatalf("%v\n%s", err, stdout)
	}
	if err := json.Unmarshal([]byte(want), &expected); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, expected) {
		g, _ := json.MarshalIndent(got, "", "\t")
		e, _ := json.MarshalIndent(expected, "", "\t")
		t.Errorf("got:\n%s\nwant:\n%s", g, e)
	}
	if strings.Contains(stdout, "null") {
		t.Errorf("the document has a null:\n%s", stdout)
	}

	// No change at all is an empty list, not null.
	same := cmpDoc(0, cmpPkg(cmpP, cmpCirc("X", cmpRan)))
	_, stdout, _ = compareIn(t, same, same, "-json")
	if want := "{\n\t\"exit_status\": 0,\n\t\"summary\": {\n\t\t\"worse\": 0,\n\t\t\"better\": 0,\n\t\t\"neither\": 0,\n\t\t\"not_comparable\": 0\n\t},\n\t\"changes\": []\n}\n"; stdout != want {
		t.Errorf("no change:\n%s\nwant:\n%s", stdout, want)
	}
}

// TestCompareRefuses: what is not two documents of -json is not compared.
// The exit status is 2, nothing is printed on standard output, and standard
// error says why.
func TestCompareRefuses(t *testing.T) {
	good := cmpDoc(0, cmpPkg(cmpP, cmpCirc("X", cmpRan)))
	cases := []struct {
		name     string
		old, cur string
		flags    []string
		stderr   string
	}{
		{"not JSON", "gnarkspect: 1 circuit", good, nil, "old.json is not a document of gnarkspect -json"},
		{"a list", good, "[]", nil, "new.json is not a document of gnarkspect -json"},
		{"no packages", `{"exit_status": 0}`, good, nil, "old.json is not a document of gnarkspect -json: it has no exit_status or no packages"},
		{"packages null", `{"exit_status": 0, "packages": null}`, good, nil, "it has no exit_status or no packages"},
		{"no exit status", good, `{"packages": []}`, nil, "new.json is not a document of gnarkspect -json: it has no exit_status or no packages"},
		{"the difference itself", good, `{"exit_status": 0, "summary": {"worse": 0}, "changes": []}`, nil, "it has no exit_status or no packages"},
		{"an empty file", "\n", good, nil, "old.json is not a document of gnarkspect -json: it is empty"},
		{"a field of another type", good, `{"exit_status": "0", "packages": []}`, nil, "new.json is not a document of gnarkspect -json: its exit_status is a JSON string"},
		{"a field of another type further in", good, `{"exit_status": 0, "packages": [{"circuits": [{"checks": "ran"}]}]}`, nil, "checks is a JSON string"},
		{"two documents in one file", good + good, good, nil, "old.json is not a document of gnarkspect -json: something follows its JSON object"},
		{"something after the document", good + "\nexit status 1\n", good, nil, "old.json is not a document of gnarkspect -json: something follows its JSON object"},
		{"a finding without a key", cmpDoc(1, cmpPkg(cmpP, cmpCirc("X", cmpRan, `"findings": [{"check": "unconstrained-input", "name": "A"}]`))), good, nil, "old.json is not a document of gnarkspect -json: a finding of X in example.org/zk has no key"},
		{"a finding of -mutate without a key", good, cmpDoc(1, cmpPkg(cmpP, cmpCirc("X", cmpRan, cmpMutations(docWitness(1, `"findings": [{"check": "free-hint-output", "key": ""}]`))))), nil, "new.json is not a document of gnarkspect -json: a finding of X in example.org/zk has no key"},
		{"a check without a name", good, cmpDoc(0, cmpPkg(cmpP, cmpCirc("X", cmpChecks(`{"status": "ran"}`)))), nil, "new.json is not a document of gnarkspect -json: a check of X in example.org/zk has no name"},
		{"a hint without a name", good, cmpDoc(0, cmpPkg(cmpP, cmpCirc("X", cmpRan, cmpMutations(docWitness(1, cmpHints(cmpHintOf("", 1, 2))))))), nil, "new.json is not a document of gnarkspect -json: a hint under witness 1 of X in example.org/zk has no name"},
		{"a reason without a name", good, cmpDoc(0, cmpPkg(cmpP, cmpCirc("X", cmpRan, cmpMutations(docWitness(1, cmpHints(cmpHintOf("h", 1, 2, `{"calls": 1, "mutations": 0}`))))))), nil, "new.json is not a document of gnarkspect -json: a reason in not_checked of hint h under witness 1 of X in example.org/zk has no name"},
		{"a check twice", good, cmpDoc(0, cmpPkg(cmpP, cmpCirc("X", cmpChecks(cmpCheck(checkInput, statusNotRun, reasonCompile), cmpCheck(checkInput, statusRan, ""))))), nil, "new.json has check unconstrained-input of X in example.org/zk twice"},
		{"a reason twice", good, cmpDoc(0, cmpPkg(cmpP, cmpCirc("X", cmpRan, cmpMutations(docWitness(1, cmpHints(cmpHintOf("h", 2, 4, cmpReason("mutate-runs", 1, 2), cmpReason("mutate-runs", 0, 0)))))))), nil, "new.json has reason mutate-runs twice in not_checked of hint h under witness 1 of X in example.org/zk"},
		{"a hint without not_checked", good, cmpDoc(0, cmpPkg(cmpP, cmpCirc("X", cmpRan, cmpMutations(docWitness(1, cmpHints(`{"hint": "h", "calls": 1, "mutations": 2}`)))))), nil, "new.json is not a document of gnarkspect -json: hint h under witness 1 of X in example.org/zk has no not_checked"},
		{"not_checked null", cmpDoc(0, cmpPkg(cmpP, cmpCirc("X", cmpRan, cmpMutations(docWitness(1, cmpHints(`{"hint": "h", "calls": 1, "mutations": 2, "not_checked": null}`)))))), good, nil, "old.json is not a document of gnarkspect -json: hint h under witness 1 of X in example.org/zk has no not_checked"},
		{"a circuit twice", cmpDoc(0, cmpPkg(cmpP, cmpCirc("X")), cmpPkg(cmpP, cmpCirc("X"))), good, nil, "old.json has circuit X in example.org/zk twice"},
		{"a witness twice", good, cmpDoc(0, cmpPkg(cmpP, cmpCirc("X", cmpMutations(docWitness(1), docWitnessError(1))))), nil, "new.json has witness 1 of X in example.org/zk twice"},
		{"a hint twice", good, cmpDoc(0, cmpPkg(cmpP, cmpCirc("X", cmpMutations(docWitness(1, cmpHints(cmpHintOf("h", 1, 1), cmpHintOf("h", 1, 1))))))), nil, "new.json has hint h twice under witness 1 of X in example.org/zk"},
		{"exit status null", `{"exit_status": null, "packages": []}`, good, nil, "old.json is not a document of gnarkspect -json: it has no exit_status or no packages"},
		{"a number with a fraction", good, `{"exit_status": 1.5, "packages": []}`, nil, "new.json is not a document of gnarkspect -json: its exit_status is a JSON number 1.5"},
		{"a number with an exponent", `{"exit_status": 1e0, "packages": []}`, good, nil, "old.json is not a document of gnarkspect -json: its exit_status is a JSON number 1e0"},
		{"a number that no int64 holds", good, cmpDoc(0, cmpPkg(cmpP, cmpCirc("X", cmpRan, cmpMutations(docWitness(1, cmpHints(`{"hint": "h", "calls": 9223372036854775808, "mutations": 0, "not_checked": []}`)))))), nil, "calls is a JSON number 9223372036854775808"},
		{"an entry of a list that is not an object", good, `{"exit_status": 0, "packages": [1]}`, nil, "new.json is not a document of gnarkspect -json: its packages is a JSON number"},
		{"a field of passed_over of another type", good, `{"exit_status": 0, "packages": [], "passed_over": [{"package": "p", "type": 1}]}`, nil, "type is a JSON number"},
		{"a package without a name", good, cmpDoc(0, `{"circuits": []}`), nil, "new.json is not a document of gnarkspect -json: a package has no name"},
		{"a circuit without a name", good, cmpDoc(0, cmpPkg(cmpP, `{"checks": []}`)), nil, "new.json is not a document of gnarkspect -json: a circuit of example.org/zk has no name"},
		{"a finding without a check", `{"exit_status": 1, "packages": [{"package": "p", "circuits": [{"circuit": "C", "checks": [{"check": "unconstrained-input", "status": "ran"}], "findings": [{"key": "unconstrained-input:A"}]}]}]}`, `{"exit_status": 0, "packages": [{"package": "p", "circuits": [{"circuit": "C", "checks": [{"check": "unconstrained-input", "status": "ran"}], "findings": []}]}]}`, nil, "old.json is not a document of gnarkspect -json: finding unconstrained-input:A of C in p has no check"},
		{"a finding of -mutate without a check", good, cmpDoc(1, cmpPkg(cmpP, cmpCirc("X", cmpRan, cmpMutations(docWitness(1, `"findings": [{"key": "free-hint-output:h"}]`))))), nil, "new.json is not a document of gnarkspect -json: finding free-hint-output:h of X in example.org/zk has no check"},
		{"-json", "", good, []string{"-json"}, "old.json is not a document of gnarkspect -json: it is empty"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := compareIn(t, tc.old, tc.cur, tc.flags...)
			if code != 2 {
				t.Errorf("exit status %d, want 2", code)
			}
			if stdout != "" {
				t.Errorf("stdout: %s", stdout)
			}
			if !strings.Contains(stderr, tc.stderr) || !strings.HasPrefix(stderr, "gnarkspect: -compare: ") {
				t.Errorf("stderr:\n%s\nwant gnarkspect: -compare: and %q", stderr, tc.stderr)
			}
		})
	}

	t.Run("a file that is not there", func(t *testing.T) {
		enter(t, t.TempDir())
		var stdout, stderr bytes.Buffer
		if code := run([]string{"-compare", "old.json", "new.json"}, &stdout, &stderr); code != 2 || stdout.Len() > 0 {
			t.Errorf("exit status %d, stdout %q", code, stdout.String())
		}
		if !strings.HasPrefix(stderr.String(), "gnarkspect: -compare: open old.json: ") {
			t.Errorf("stderr: %s", stderr.String())
		}
	})

	// The arguments are two files, and no flag of a check goes with them.
	dir := t.TempDir()
	for _, name := range []string{"a.json", "b.json", "c.json"} {
		write(t, filepath.Join(dir, name), good)
	}
	enter(t, dir)
	for _, tc := range []struct {
		args   []string
		stderr string
	}{
		{[]string{"-compare"}, "gnarkspect: -compare takes two files, the document of the old run and that of the new one, and was given 0\n"},
		{[]string{"-compare", "a.json"}, "gnarkspect: -compare takes two files, the document of the old run and that of the new one, and was given 1\n"},
		{[]string{"-compare", "a.json", "b.json", "c.json"}, "gnarkspect: -compare takes two files, the document of the old run and that of the new one, and was given 3\n"},
		{[]string{"-compare", "a.json", "b.json", "-json"}, "gnarkspect: -compare takes two files, the document of the old run and that of the new one, and was given 3\n"},
		{[]string{"-compare", "-mutate", "a.json", "b.json"}, "gnarkspect: -compare reads two documents and checks nothing, so -mutate does not go with it\n"},
		{[]string{"-allow", "a.json", "-compare", "a.json", "b.json"}, "gnarkspect: -compare reads two documents and checks nothing, so -allow does not go with it\n"},
		{[]string{"-compare", "-each", "-json", "a.json", "b.json"}, "gnarkspect: -compare reads two documents and checks nothing, so -each does not go with it\n"},
		{[]string{"-compare", "-builder", "r1cs", "a.json", "b.json"}, "gnarkspect: -compare reads two documents and checks nothing, so -builder does not go with it\n"},
	} {
		var stdout, stderr bytes.Buffer
		if code := run(tc.args, &stdout, &stderr); code != 2 || stdout.Len() > 0 || stderr.String() != tc.stderr {
			t.Errorf("%q: exit status %d, stdout %q, stderr %q, want 2 and %q", tc.args, code, stdout.String(), stderr.String(), tc.stderr)
		}
	}
	// -compare=false is a run of the checks, which this directory, with
	// no module, does not have.
	var stdout, stderr bytes.Buffer
	if code := run([]string{"-compare=false", "a.json", "b.json"}, &stdout, &stderr); code != 2 || strings.Contains(stderr.String(), "-compare") {
		t.Errorf("-compare=false: exit status %d, stderr %q", code, stderr.String())
	}
	// -h names the way it is called.
	stderr.Reset()
	run([]string{"-h"}, &stdout, &stderr)
	for _, want := range []string{"       gnarkspect -compare [-json] old.json new.json\n", "  -compare\n"} {
		if !strings.Contains(stderr.String(), want) {
			t.Errorf("-h lacks %q:\n%s", want, stderr.String())
		}
	}
}
