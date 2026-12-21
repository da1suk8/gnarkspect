package main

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
		// Those that keep the witness are tried first, so this is about the
		// ones that move a public input.
		return statusNotRun, reasonMutateRuns
	}
	return statusNotRun, reasonNothingToTry
}
