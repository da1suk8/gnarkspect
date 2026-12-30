package main

import (
	"fmt"
	"strings"
)

// Which checks ran on a circuit, which did not, and why.
//
// A circuit of the document has one entry for each check a finding can be of,
// in the order of checks. An entry without a finding says something only when
// its check ran: the document says so itself, so that a program that reads it
// does not take a check that never ran for one that found nothing.
// docs/command.md has the words; docs/checks.md says what a check that ran
// and found nothing has shown.

// checks are the checks a circuit has an entry for: the two that read the
// compiled system, then the two of -mutate.
var checks = [...]string{checkInput, checkHint, checkFreeHint, checkFreePublic}

// What an entry says of its check.
const (
	// statusRan: the check ran on the circuit. For a check of -mutate
	// that is: a replacement was tried and the constraints said yes or no to
	// it, or the circuit calls no hint, so there was nothing to replace.
	statusRan = "ran"
	// statusNotRun: nothing of the check ran, for the reason given.
	statusNotRun = "not-run"
	// statusInPart: a check of -mutate ran with some of the circuit's
	// witnesses, and another witness could not be used.
	statusInPart = "ran-in-part"
)

// Why a check did not run, or ran in part. The first five are about the
// circuit, and go for every check: there is no system to check. The generated
// test hands them back as the step the circuit stopped at, all but the first.
const (
	reasonSkipped     = "skipped"        // the allow file leaves the circuit out
	reasonNoCircuit   = "no-circuit"     // what was to give the circuit gave none: nil, an error, a panic
	reasonCompile     = "compile-failed" // gnark did not compile it
	reasonEmptySlice  = "empty-slice"    // it compiled without an empty slice, so the system is not the circuit's
	reasonNotAnalyzed = "not-analyzed"   // the library could not read the system

	// Of the hint outputs that nothing reads, and of -mutate on a circuit
	// that made no hint call the run saw: the system is not laid out the way
	// gnark lays one out, so which hints it has is not known.
	reasonHintsNotRead = "hints-not-read"

	// Of the two checks of -mutate, in the order they are looked at.
	reasonNoMutate        = "no-mutate"        // the run has no -mutate
	reasonWitnessesFailed = "witnesses-failed" // the package's GnarkspectWitnesses did not return
	reasonNoWitness       = "no-witness"       // the package gives no witness for the circuit
	reasonWitnessError    = "witness-error"    // a witness could not be used, or the circuit's name has none under it
	reasonNoOutput        = "no-output"        // no name given with -output is a public input of the circuit

	// The circuit was solved, it calls hints, and no replacement was put to
	// the constraints.
	reasonNoGnarkHints = "no-gnark-hints" // every hint call the run saw is of gnark's own hints, left as they are without -gnark-hints
	reasonCallsNotSeen = "calls-not-seen" // every hint call was made without the run seeing it
	reasonUndecided    = "undecided"      // under every replacement a hint failed, so no constraint was asked
	reasonMutateRuns   = "mutate-runs"    // -mutate-runs was reached before a replacement that moves a public input
	reasonNothingToTry = "nothing-to-try" // the library had no replacement for what the hints returned
)

// jsonCheck is one check of a circuit in the document.
type jsonCheck struct {
	Check  string `json:"check"`
	Status string `json:"status"`
	// Reason is there when the status is not statusRan.
	Reason string `json:"reason,omitempty"`
}

// checks says of each check whether it ran on the circuit. mutate says that
// the run has -mutate, and witnessesFailed that the package's
// GnarkspectWitnesses did not return.
func (c *circuitResult) checks(mutate, witnessesFailed bool) []jsonCheck {
	out := make([]jsonCheck, len(checks))
	for i, check := range checks {
		out[i].Check = check
	}
	none := func(reason string) []jsonCheck {
		for i := range out {
			out[i].Status, out[i].Reason = statusNotRun, reason
		}
		return out
	}
	switch {
	case c.Skipped:
		return none(reasonSkipped)
	case c.Report == nil:
		// A circuit with no report has an error, and the step it stopped at.
		if c.Stopped == "" {
			return none(reasonNotAnalyzed)
		}
		return none(c.Stopped)
	}
	// The inputs are checked on every system the library reads.
	out[0].Status = statusRan
	out[1].Status = statusRan
	if !c.Report.HintsChecked {
		out[1].Status, out[1].Reason = statusNotRun, reasonHintsNotRead
	}
	out[2].Status, out[2].Reason = c.mutated(mutate, witnessesFailed, false)
	out[3].Status, out[3].Reason = c.mutated(mutate, witnessesFailed, true)
	return out
}

// mutated says whether a check of -mutate ran on a circuit that has a report:
// the one that keeps the witness as it is, or with public the one that moves
// a public input named with -output along.
func (c *circuitResult) mutated(mutate, witnessesFailed, public bool) (status, reason string) {
	switch {
	case !mutate:
		return statusNotRun, reasonNoMutate
	case witnessesFailed:
		return statusNotRun, reasonWitnessesFailed
	case len(c.Errors) > 0:
		// The report was made and something failed after it, which is the
		// solving.
		return statusNotRun, reasonWitnessError
	case len(c.Mutations) == 0:
		return statusNotRun, reasonNoWitness
	}
	// What the witnesses that could be used add up to. The hint calls are the
	// instructions of the system, the same under every witness; the
	// replacements depend on the values.
	var (
		used, calls, gnarkCalls, unseen, outputs int
		gnarkHints                               bool
		tried, decided, mutations                int
	)
	for _, m := range c.Mutations {
		if m.Error != "" {
			continue
		}
		used++
		calls += m.Calls
		gnarkCalls += m.GnarkCalls
		unseen += m.Unseen
		outputs += len(m.Outputs)
		gnarkHints = gnarkHints || m.GnarkHints
		if public {
			mutations += m.PublicMutations
			tried += m.PublicTried
			decided += m.PublicTried - m.PublicUndecided
		} else {
			mutations += m.Mutations - m.PublicMutations
			tried += m.Tried - m.PublicTried
			decided += (m.Tried - m.PublicTried) - (m.Undecided - m.PublicUndecided)
		}
	}
	// ran is the status of a check that ran with every witness that could be
	// used.
	ran := func() (string, string) {
		if used < len(c.Mutations) {
			return statusInPart, reasonWitnessError
		}
		return statusRan, ""
	}
	// The hint calls the run replaces what they return of.
	replaced := calls
	if !gnarkHints {
		replaced -= gnarkCalls
	}
	switch {
	case used == 0:
		return statusNotRun, reasonWitnessError
	case public && outputs == 0:
		return statusNotRun, reasonNoOutput
	case decided > 0:
		return ran()
	case calls == 0 && unseen == 0 && c.Report.HintsChecked:
		// The circuit calls no hint: there is nothing to replace, as there is
		// no hint output for nothing to read.
		return ran()
	case calls == 0 && unseen == 0:
		return statusNotRun, reasonHintsNotRead
	case tried > 0:
		return statusNotRun, reasonUndecided
	case replaced == 0 && gnarkCalls > 0:
		return statusNotRun, reasonNoGnarkHints
	case replaced == 0:
		return statusNotRun, reasonCallsNotSeen
	case mutations > 0:
		// There were replacements, and the run stopped before the first.
		// The first replacement of a run keeps the witness, so this is about
		// the ones that move a public input.
		return statusNotRun, reasonMutateRuns
	}
	return statusNotRun, reasonNothingToTry
}

// What the text report says of the checks.
//
// The report has a line only about a check that did not run, or ran in part:
// a check that no line names ran on every circuit that has a summary line. A
// reason that holds for every circuit of the run is said once, after the
// packages. A circuit has a line of its own for any other reason. A circuit
// without a summary line was left out or did not get as far as the checks,
// which its own lines say: no check ran on it, and it has no line here. A
// run in which no circuit has a summary line has none of these lines.
//
// The lines name a check by what it finds, in the words of the line that
// counts the circuits, and not by its id: a program that looks for an id on
// standard output, to find the findings of the check, must not take one of
// these lines for a finding.

// checkSaid is what a check finds, as the line that counts the circuits
// names it.
var checkSaid = map[string]string{
	checkInput:      "unconstrained inputs",
	checkHint:       "unused hint outputs",
	checkFreeHint:   "free hint outputs",
	checkFreePublic: "free public outputs",
}

// notSound is the line a report ends its packages with. It is there once in
// a run, so that what the report does not say is said where it is read.
const notSound = "gnarkspect: a circuit without a finding is not shown to be sound; what each check has shown: " +
	"https://github.com/da1suk8/gnarkspect/blob/main/docs/checks.md#what-no-finding-says"

// reasonSaid is a reason of a circuit as a reader is given it, after the word
// the document has for it.
var reasonSaid = map[string]string{
	reasonHintsNotRead:    "the hints of the system could not be read",
	reasonWitnessesFailed: "GnarkspectWitnesses of the package failed",
	reasonNoWitness:       "the package gives no witness for it",
	reasonWitnessError:    "no witness of it could be used",
	reasonNoOutput:        "no name given with -output is a public input of it",
	reasonNoGnarkHints:    "the run saw only calls of gnark's own hints, which -gnark-hints replaces",
	reasonCallsNotSeen:    "its hint calls were made without the run seeing them",
	reasonUndecided:       "a hint failed under every replacement",
	reasonMutateRuns:      "-mutate-runs was reached before a replacement that moves a public input",
	reasonNothingToTry:    "the library had no replacement to try",
}

// runSaid is a reason of the run, said the same way.
var runSaid = map[string]string{
	reasonNoMutate: "the run has no -mutate",
	reasonNoOutput: "the run has no -output",
}

// runChecks are the checks that ran on no circuit of the run for a reason
// that is the run's: without -mutate its two checks, and with -mutate and no
// -output the one that moves a public input. outputs is how many names
// -output gave.
func runChecks(mutate bool, outputs int) []jsonCheck {
	switch {
	case !mutate:
		return []jsonCheck{
			{Check: checkFreeHint, Status: statusNotRun, Reason: reasonNoMutate},
			{Check: checkFreePublic, Status: statusNotRun, Reason: reasonNoMutate},
		}
	case outputs == 0:
		return []jsonCheck{{Check: checkFreePublic, Status: statusNotRun, Reason: reasonNoOutput}}
	}
	return nil
}

// checkLines are the lines about the entries that are not statusRan: one for
// each status and reason, in the order of the first check that has them,
// naming every check that does. notRun and inPart are how such a line starts,
// up to what the checks find, and said gives the words of a reason. A check
// that ran in part did so for one reason, which has words of its own.
func checkLines(entries []jsonCheck, notRun, inPart string, said map[string]string) []string {
	type key struct{ status, reason string }
	var order []key
	names := map[key][]string{}
	for _, e := range entries {
		if e.Status == statusRan {
			continue
		}
		k := key{e.Status, e.Reason}
		if names[k] == nil {
			order = append(order, k)
		}
		names[k] = append(names[k], checkSaid[e.Check])
	}
	var lines []string
	for _, k := range order {
		start, words := notRun, said[k.reason]
		if k.status == statusInPart {
			start, words = inPart, "another witness of it could not be used"
		}
		found := names[k]
		if n := len(found); n > 1 {
			found = []string{strings.Join(found[:n-1], ", ") + " or " + found[n-1]}
		}
		line := fmt.Sprintf("gnarkspect: %s %s: %s", start, found[0], k.reason)
		if words != "" {
			line += " (" + words + ")"
		}
		lines = append(lines, line)
	}
	return lines
}

// checkLines are the lines of a circuit about the checks that did not run on
// it, or ran in part, for a reason that is not the run's. run is what
// runChecks gave.
func (c *circuitResult) checkLines(mutate, witnessesFailed bool, run []jsonCheck) []string {
	if c.Skipped || c.Report == nil {
		return nil
	}
	ofRun := map[jsonCheck]bool{}
	for _, e := range run {
		ofRun[e] = true
	}
	var own []jsonCheck
	for _, e := range c.checks(mutate, witnessesFailed) {
		if !ofRun[e] {
			own = append(own, e)
		}
	}
	return checkLines(own, "not checked for", "checked in part for", reasonSaid)
}

// runLines are the lines a report has once, after its packages: the checks
// that ran on no circuit for a reason of the run, then notSound.
func runLines(mutate bool, outputs int) []string {
	return append(checkLines(runChecks(mutate, outputs), "no circuit was checked for", "", runSaid), notSound)
}
