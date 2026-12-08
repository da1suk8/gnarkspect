package main

import (
	"fmt"
	"strconv"
	"strings"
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

// The identifiers of the two checks, as the library prints them. The command
// does not import the library, which would link a gnark into it.
const (
	checkInput = "unconstrained-input"
	checkHint  = "unused-hint-output"
)

// skipWord is the line that leaves a circuit out, alone or followed by ": "
// and a reason.
const skipWord = "skipped"

// allowEntry is one accepted finding, which is an input or one output of a
// hint, or one circuit to leave out.
type allowEntry struct {
	line    int
	pkg     string // import path
	circuit string // the label the report prints after "== "
	check   string
	name    string
	output  int // of a hint

	// skip says the entry is a "skipped" line, and reason is what the line
	// gives after the word. Such an entry has no check and no name.
	skip   bool
	reason string

	// stale says why the entry stands for nothing, once a run has shown that
	// it does.
	stale string
}

func (e *allowEntry) finding() string {
	if e.check == checkHint {
		return fmt.Sprintf("%s: output %d of hint %q", e.check, e.output, e.name)
	}
	return fmt.Sprintf("%s: %q", e.check, e.name)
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
			outputs := []int{0}
			if check == checkHint {
				if outputs, err = hintOutputs(rest); err != nil {
					return nil, fail("%v", err)
				}
			}
			for _, o := range outputs {
				entries = append(entries, &allowEntry{line: i + 1, pkg: pkg, circuit: circuit, check: check, name: name, output: o})
			}
		}
	}
	return entries, nil
}

// findingLine splits the line of a finding into its check and what follows
// it. The line starts with the check, or with the place of the finding and
// then the check: "file:line: ", as a report prints it, or "file:line:column: ".
func findingLine(line string) (check, rest string, ok bool) {
	checks := []string{checkInput, checkHint}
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

// assignAllowed hands each entry to the package it is about, under the name of
// its circuit. An entry about a package this run does not check is left alone:
// the run may be of a part of the module.
//
// Whether the circuit is there, and has the finding, is for the generated test
// to say, since a package can name its circuits itself and the names are not
// known before it runs. That is also why a circuit to leave out is handed to
// the test and not taken off the list here. A package in which nothing is
// checked has no test, so its entries are stale here and now.
func assignAllowed(entries []*allowEntry, listed []*listedPackage, targets []*target) {
	inRun := map[string]bool{}
	for _, p := range listed {
		inRun[p.ImportPath] = true
	}
	byPkg := map[string]*target{}
	for _, t := range targets {
		byPkg[t.pkg.ImportPath] = t
	}
	for id, e := range entries {
		if !inRun[e.pkg] {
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
			t.allowed = map[string][]allowedFinding{}
		}
		t.allowed[e.circuit] = append(t.allowed[e.circuit], allowedFinding{ID: id, Check: e.check, Name: e.name, Output: e.output})
	}
}
