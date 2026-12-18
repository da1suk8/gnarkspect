package main

import (
	"fmt"
	"go/token"
	"strconv"
	"strings"
	"unicode"
)

// An allow file lists the findings that are accepted as they are. It is
// written in the lines of a report, so that an entry is made by copying:
//
//	# example.org/zkapp/circuit
//	== Transfer
//	unconstrained-input: public input "Amount" (wire 2) appears in no constraint
//
// A "# " line names a package and a "== " line a circuit in it; the finding
// lines under them are the entries. What identifies a finding is its check,
// the quoted name and, for a hint, the output numbers. The rest of the line is
// not read, because it holds wire ids, which move when a circuit changes; a
// reason can be written there. Blank lines and lines starting with "//" are
// skipped, and so are the summary, note and error lines of a report, so that a
// whole report can be pasted in.
//
// A report puts the place an input is declared at in front of its line:
//
//	circuit/transfer.go:12: unconstrained-input: public input "Amount" (wire 2) appears in no constraint
//
// The place is not read either. It moves like a wire id does, and a line
// copied before the report had it is the same entry.
//
// A report puts the inputs whose names differ only in an index on one line,
// with a "*" in the name where the index is:
//
//	circuit/merkle.go:9: unconstrained-input: 20 secret inputs "Proof_Path_*" (first at wire 6) appear in no constraint
//
// That line is an entry like the others, and is read no other way: the name
// goes to the library with the "*" in it, and it is Report.Allow that takes a
// "*" to stand for any index. How many inputs the line counts is not read, so
// the entry holds when there are more of them or fewer.
//
// A circuit is left out of the run by a line of another kind under its name:
//
//	# example.org/zkapp/bench
//	== Probe
//	skipped: sized by the benchmark that runs it
//
// The circuit is then not compiled. The report says so with the same line,
// which is why a report of such a run is still its own allow file. What comes
// after the word is a reason, and is not read.
//
// A type that the run passes over (passed.go) and that is not there to be
// checked is said to be so by a line under the name of its package, and of no
// circuit:
//
//	# example.org/zkapp/merkle
//	passed over: pathCircuit (merkle/path_test.go:14)
//
// The run then no longer names the type. What is read is the name of the
// type, which is how a report writes it; the place and anything else after it
// is not read, and a reason can be written there. A report prints no such
// line: its own lines about these types start with "note: " and are not read,
// so a report that is saved as the file accepts none of them.
//
// The findings of a run with -mutate are entries too:
//
//	free-hint-output: outputs 0, 1 of hint "example.org/zkapp/circuit.divMod" can be 2, 7 in place of 3, 2 with every constraint still satisfied (inputs 17, 5)
//	free-public-output: public input "Quotient" can be 2 in place of 3 for the same secret inputs, with outputs 0, 1 of hint "example.org/zkapp/circuit.divMod" 2, 7 in place of 3, 2 (inputs 17, 5)
//
// What identifies one is its check, the name of the hint and the output
// numbers, which stand for one finding together and not for one each, and for
// the second kind the name of the public input. The values are not read: they
// are the witness's, and a witness made with random values has others on
// every run. So an entry accepts those outputs in every call of the hint and
// under every witness of the circuit. In a run without -mutate these entries
// are not looked at.

// The identifiers of the checks, as the library prints them. The command does
// not import the library, which would link a gnark into it. The last two are
// the checks of -mutate.
const (
	checkInput      = "unconstrained-input"
	checkHint       = "unused-hint-output"
	checkFreeHint   = "free-hint-output"
	checkFreePublic = "free-public-output"
)

// skipWord is the line that leaves a circuit out, alone or followed by ": "
// and a reason.
const skipWord = "skipped"

// passedWord starts the line that says a type the run passes over is not
// there to be checked: the word, ": " and the name of the type.
const passedWord = "passed over"

// allowEntry is one accepted finding, which is an input, one output of a
// hint or a finding of -mutate, or one circuit to leave out, or one type that
// is passed over on purpose.
type allowEntry struct {
	line    int
	pkg     string // import path
	circuit string // the label the report prints after "== "
	check   string
	name    string // of the input, of the hint, or of the type passed over
	output  int    // of a hint, for an output nothing reads

	// outputs are the outputs of the hint a finding of -mutate is about, and
	// public is the public input that moved with them, if one did.
	outputs []int
	public  string

	// skip says the entry is a "skipped" line, and reason is what the line
	// gives after the word. Such an entry has no check and no name.
	skip   bool
	reason string

	// passed says the entry is a "passed over" line: name is a type of pkg
	// that the run makes no circuit of, and the run is not to name it. Such
	// an entry has no circuit and no check.
	passed bool

	// stale says why the entry stands for nothing, once a run has shown that
	// it does. advice is what to write in its place, when the run can tell.
	stale, advice string
}

// mutation reports whether the entry is about a finding of -mutate.
func (e *allowEntry) mutation() bool {
	return e.check == checkFreeHint || e.check == checkFreePublic
}

func (e *allowEntry) finding() string {
	switch e.check {
	case checkHint:
		return fmt.Sprintf("%s: output %d of hint %q", e.check, e.output, e.name)
	case checkFreeHint:
		return fmt.Sprintf("%s: %s of hint %q", e.check, outputList(e.outputs), e.name)
	case checkFreePublic:
		return fmt.Sprintf("%s: %q with %s of hint %q", e.check, e.public, outputList(e.outputs), e.name)
	}
	return fmt.Sprintf("%s: %q", e.check, e.name)
}

// outputList prints output numbers the way a report does: "output 1", or
// "outputs 0, 1".
func outputList(outputs []int) string {
	list := make([]string, len(outputs))
	for i, o := range outputs {
		list[i] = strconv.Itoa(o)
	}
	if len(list) == 1 {
		return "output " + list[0]
	}
	return "outputs " + strings.Join(list, ", ")
}

// parseAllow reads an allow file. file is its name, for the messages.
func parseAllow(file string, data []byte) ([]*allowEntry, error) {
	var (
		entries      []*allowEntry
		pkg, circuit string
	)
	for i, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		fail := func(format string, args ...interface{}) error {
			return fmt.Errorf("%s:%d: %s", file, i+1, fmt.Sprintf(format, args...))
		}
		switch {
		case line == "", strings.HasPrefix(line, "//"),
			strings.HasPrefix(line, "gnarkspect: "), strings.HasPrefix(line, "note: "), strings.HasPrefix(line, "error: "):
		case strings.HasPrefix(line, "# "):
			pkg, circuit = strings.TrimSpace(line[2:]), ""
		case strings.HasPrefix(line, "== "):
			if pkg == "" {
				return nil, fail(`a "== circuit" line has to come under a "# package" line`)
			}
			circuit = strings.TrimSpace(line[3:])
		case line == skipWord, strings.HasPrefix(line, skipWord+": "):
			if circuit == "" {
				return nil, fail(`a "%s" line has to come under a "# package" line and a "== circuit" line`, skipWord)
			}
			_, reason, _ := strings.Cut(line, ": ")
			entries = append(entries, &allowEntry{line: i + 1, pkg: pkg, circuit: circuit, skip: true, reason: strings.TrimSpace(reason)})
		default:
			// What is left has to be a finding. It comes last because its
			// line may start with a file name, which can be anything.
			check, rest, ok := findingLine(line)
			if !ok && (line == passedWord || strings.HasPrefix(line, passedWord+":")) {
				// After the findings, so that a line that was one before
				// this word had a meaning is one still.
				if pkg == "" {
					return nil, fail(`a "%s" line has to come under a "# package" line`, passedWord)
				}
				name, err := passedName(line)
				if err != nil {
					return nil, fail("%v", err)
				}
				entries = append(entries, &allowEntry{line: i + 1, pkg: pkg, name: name, passed: true})
				continue
			}
			if !ok {
				return nil, fail("not a line of a gnarkspect report: %q", line)
			}
			if circuit == "" {
				return nil, fail(`a finding has to come under a "# package" line and a "== circuit" line`)
			}
			name, err := quotedName(rest)
			if err != nil {
				return nil, fail("%v", err)
			}
			entry := allowEntry{line: i + 1, pkg: pkg, circuit: circuit, check: check, name: name}
			switch check {
			case checkHint:
				// Each output nothing reads is a finding of its own.
				outputs, err := hintOutputs(rest)
				if err != nil {
					return nil, fail("%v", err)
				}
				for _, o := range outputs {
					e := entry
					e.output = o
					entries = append(entries, &e)
				}
			case checkFreeHint:
				// The outputs that took other values together are one finding.
				if entry.outputs, err = hintOutputs(rest); err != nil {
					return nil, fail("%v", err)
				}
				entries = append(entries, &entry)
			case checkFreePublic:
				// The first name is that of the public input. The outputs and
				// the hint they are of come after it.
				entry.public = name
				if entry.name, entry.outputs, err = movedWith(rest); err != nil {
					return nil, fail("%v", err)
				}
				entries = append(entries, &entry)
			default:
				entries = append(entries, &entry)
			}
		}
	}
	return entries, nil
}

// passedName returns the name of the type a "passed over" line is about: the
// Go identifier after the word and its colon. What follows the name is not
// read: the place a report gives in brackets, or a reason.
func passedName(line string) (string, error) {
	rest := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(line, passedWord), ":"))
	end := strings.IndexFunc(rest, func(r rune) bool {
		return r != '_' && !unicode.IsLetter(r) && !unicode.IsDigit(r)
	})
	name := rest
	if end >= 0 {
		name = rest[:end]
	}
	if !token.IsIdentifier(name) {
		return "", fmt.Errorf(`want the name of a type after "%s: ", as a report writes it, in %q`, passedWord, line)
	}
	return name, nil
}

// findingLine splits the line of a finding into its check and what follows
// it. The line starts with the check, or with the place of the finding and
// then the check: "file:line: ", as a report prints it, or "file:line:column: ".
func findingLine(line string) (check, rest string, ok bool) {
	checks := []string{checkInput, checkHint, checkFreeHint, checkFreePublic}
	for _, c := range checks {
		if strings.HasPrefix(line, c+": ") {
			return c, line[len(c)+2:], true
		}
	}
	for _, c := range checks {
		at := strings.Index(line, ": "+c+": ")
		if at < 0 {
			continue
		}
		// A place ends in a colon and a number. The file name before them
		// is not looked at.
		place := line[:at]
		number := len(place) - len(strings.TrimRight(place, "0123456789"))
		if number > 0 && number < len(place)-1 && place[len(place)-number-1] == ':' {
			return c, line[at+len(c)+4:], true
		}
	}
	return "", "", false
}

// quotedName returns the first quoted string of a finding line, which is the
// name of the input or of the hint.
func quotedName(s string) (string, error) {
	at := strings.IndexByte(s, '"')
	if at < 0 {
		return "", fmt.Errorf("no quoted name in %q; a finding without a name cannot be allowed", s)
	}
	quoted, err := strconv.QuotedPrefix(s[at:])
	if err != nil {
		return "", fmt.Errorf("the name in %q is not a quoted string", s)
	}
	return strconv.Unquote(quoted)
}

// hintOutputs returns the output numbers of a line about a hint, which starts
// "output 1 of hint" or "outputs 1, 2 of hint".
func hintOutputs(s string) ([]int, error) {
	want := fmt.Errorf(`want "output N of hint" or "outputs N, M of hint" before the name, in %q`, s)
	list, _, found := strings.Cut(s, " of hint ")
	if !found || !strings.HasPrefix(list, "output") {
		return nil, want
	}
	list = strings.TrimPrefix(strings.TrimPrefix(list, "output"), "s")
	var outputs []int
	for _, field := range strings.Split(list, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(field))
		if err != nil || n < 0 {
			return nil, want
		}
		outputs = append(outputs, n)
	}
	return outputs, nil
}

// movedWith reads, from a line about a public input that moved, the hint
// whose outputs moved with it and which outputs they were. The line names the
// input first and then says "with output 0 of hint" and the name of the hint.
func movedWith(s string) (hint string, outputs []int, err error) {
	want := fmt.Errorf(`want "with output N of hint" and the name of the hint after the name of the input, in %q`, s)
	// Past the name of the input, which can have any text in it.
	at := strings.IndexByte(s, '"')
	if at < 0 {
		return "", nil, want
	}
	quoted, err := strconv.QuotedPrefix(s[at:])
	if err != nil {
		return "", nil, want
	}
	_, with, found := strings.Cut(s[at+len(quoted):], " with ")
	if !found {
		return "", nil, want
	}
	if outputs, err = hintOutputs(with); err != nil {
		return "", nil, want
	}
	_, after, _ := strings.Cut(with, " of hint ")
	if hint, err = quotedName(after); err != nil {
		return "", nil, want
	}
	return hint, outputs, nil
}

// assignAllowed hands each entry to the package it is about, under the name of
// its circuit. An entry about a package this run does not check is left alone:
// the run may be of a part of the module. So is an entry about a finding of
// -mutate in a run without it, which looks for no such finding.
//
// Whether the circuit is there, and has the finding, is for the generated test
// to say, since a package can name its circuits itself and the names are not
// known before it runs. That is also why a circuit to leave out is handed to
// the test and not taken off the list here. A package in which nothing is
// checked has no test, so its entries are stale here and now.
//
// An entry about a type that is passed over is about no circuit, and is not
// handed to a test: allowPassed takes it once the tests have run.
func assignAllowed(entries []*allowEntry, listed []*listedPackage, targets []*target, mutate bool) {
	inRun := map[string]bool{}
	for _, p := range listed {
		inRun[p.ImportPath] = true
	}
	byPkg := map[string]*target{}
	for _, t := range targets {
		byPkg[t.pkg.ImportPath] = t
	}
	for id, e := range entries {
		if !inRun[e.pkg] || e.passed || (e.mutation() && !mutate) {
			continue
		}
		t := byPkg[e.pkg]
		if t == nil {
			e.stale = fmt.Sprintf("%s has no circuit %s", e.pkg, e.circuit)
			continue
		}
		if e.skip {
			if t.skipped == nil {
				t.skipped = map[string]skippedCircuit{}
			}
			t.skipped[e.circuit] = skippedCircuit{Label: e.circuit, ID: id, Reason: e.reason}
			continue
		}
		if t.allowed == nil {
			t.allowed = map[string]*allowedCircuit{}
		}
		c := t.allowed[e.circuit]
		if c == nil {
			c = &allowedCircuit{Label: e.circuit}
			t.allowed[e.circuit] = c
		}
		if e.mutation() {
			c.Free = append(c.Free, allowedFree{ID: id, Check: e.check, Hint: e.name, Outputs: e.outputs, Public: e.public})
		} else {
			c.Findings = append(c.Findings, allowedFinding{ID: id, Check: e.check, Name: e.name, Output: e.output})
		}
	}
}
