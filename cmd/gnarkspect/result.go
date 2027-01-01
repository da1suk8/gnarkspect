package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// What the generated test hands back, and the two ways it is printed.
//
// The test of a package writes one file, a packageResult as JSON, and the
// command reads it. The types below are that file; the test template declares
// them a second time, under names of its own, and the two have to agree. The
// command and the test are made from the same source, so they do.

// packageResult is what the generated test of one package found.
type packageResult struct {
	// Errors are about the package and not about one circuit: its
	// GnarkspectCircuits could not be used, or gave a name that is none.
	Errors   []string
	Circuits []*circuitResult

	// Stale names the allow entries that matched nothing.
	Stale []staleEntry

	// Outputs are the names given with -output that a circuit of the package
	// has, among those -mutate solved.
	Outputs []string

	// What the package's GnarkspectCircuits accounts for, so that a type
	// with a Define method that is among them is not said to be passed over.
	// Given are the names it gives its circuits. GivenInTests are the types
	// of the package with a Define in a test file that it returns a circuit
	// of, told by what they are and not by name. GivenGeneric are the
	// generic types of the package it returns an instantiated circuit of,
	// by the name of the generic type, and GivenOf those of other packages,
	// each with the import path of its package.
	//
	// Asked says that the function returned, so that these are all there
	// is. Where it did not, by failing or because the test did not get that
	// far, what it accounts for is not known.
	//
	// GivenInTested is what the function of an external test package adds:
	// the types of the package it tests with a Define in a test file that
	// it returns a circuit of, told by what they are as well.
	Given         []string
	GivenInTests  []string
	GivenInTested []string
	GivenGeneric  []string
	GivenOf       []givenType
	Asked         bool

	// WitnessesFailed says that the package's GnarkspectWitnesses did not
	// return, so that no circuit of the package was solved. Errors has why.
	WitnessesFailed bool

	// mutate says that the run has -mutate, and outputs how many names
	// -output gave. The command sets them; the test does not hand them back.
	mutate  bool
	outputs int
}

// givenType names a type by the import path of its package.
type givenType struct{ Package, Name string }

// circuitResult is one circuit of a package: left out, or not checked for the
// reasons in Errors, or checked, with a report.
type circuitResult struct {
	Label   string
	Skipped bool
	Reason  string // of a circuit left out, as the allow file gives it
	Errors  []string
	Report  *reportResult

	// Stopped is the step a circuit with Errors stopped at, as the reason
	// that goes with a check that did not run; see checks.go.
	Stopped string

	// Mutations holds what -mutate found, one for each witness the package
	// gives for the circuit. It is empty for a circuit that has none.
	Mutations []*mutationResult
}

// mutationResult is the library's MutationReport of one circuit and one
// witness, or the reason there is none.
type mutationResult struct {
	// Witness is the position of the witness among those of the circuit,
	// counting from 1, and Of how many there are. Both are 0 when the package
	// gave the name of the circuit and no witness.
	Witness, Of int

	// Error says why the witness could not be used: it does not solve the
	// system, say. The rest is then empty.
	Error string

	// Summary is the line that starts what the library prints for the
	// witness, and Lines are the lines under it, as in a reportResult.
	Summary string
	Lines   []string

	Calls, GnarkCalls, Unseen                       int
	GnarkHints                                      bool
	Outputs                                         []string
	Mutations, Tried, Accepted, Rejected, Undecided int

	// Of Mutations, Tried and Undecided, the ones that move a public input
	// named with -output. They are tried after the others.
	PublicMutations, PublicTried, PublicUndecided int

	// FromConstraints is nil for a release of the library, given with -lib,
	// that makes no replacement from the constraints. So it is in each of
	// Hints.
	FromConstraints *fromConstraints

	// Hints says of each hint the solver called how far the replacements
	// went in its calls, as the library's MutatedHint does.
	Hints []hintResult

	// Findings holds what was found, the accepted findings included, in the
	// order of the lines.
	Findings []*freeResult
}

// fromConstraints counts the replacements made from the constraints, those of
// them that were tried, and those not made because a constraint is certain to
// refuse them.
type fromConstraints struct{ Mutations, Tried, Refused int }

// hintResult is the library's MutatedHint: the calls of one hint, what was
// tried of them, and what no constraint was asked about, with why.
type hintResult struct {
	Hint                                            string
	InGnark                                         bool
	Calls, Outputs, CallsTried, OutputsTried        int
	Mutations, Tried, Accepted, Rejected, Undecided int
	PublicMutations, PublicTried, PublicUndecided   int
	FromConstraints                                 *fromConstraints
	NotChecked                                      []notCheckedResult
}

// notCheckedResult is one reason why calls of a hint, or replacements of
// what they returned, were not put to the constraints. The words are the
// library's; docs/hint-mutation.md has them.
type notCheckedResult struct {
	Reason           string
	Calls, Mutations int
}

// freeResult is one finding of -mutate: outputs of a hint that took other
// values, alone or with a public input. The values are decimal numbers,
// reduced modulo the field.
type freeResult struct {
	Check, Hint, Key             string
	Outputs                      []int
	Inputs, From, To             []string
	Calls                        int
	Public, PublicFrom, PublicTo string
	Line                         int // as in a findingResult
	Allowed, InGnark             bool

	// calls are the places the hint is called at, once locate has found
	// them; see hintCalls in position.go.
	calls []position
}

// failed reports whether a witness of the circuit could not be used.
func (c *circuitResult) failed() bool {
	for _, m := range c.Mutations {
		if m.Error != "" {
			return true
		}
	}
	return false
}

// reportResult is the library's Report of one circuit, with everything the
// command would need the library for already turned into text.
type reportResult struct {
	// Summary is the first line the library prints for the report, and Lines
	// are the lines under it. A line is about one finding or about several
	// that the library puts together; with -each it is about one. The note of
	// a sparse system is a line too, and no finding is on it.
	Summary string
	Lines   []string

	Gnark        string
	Shape        string
	Constraints  int
	Public       int
	Secret       int
	HintsChecked bool
	HintOutputs  int

	// UnusedInGnark counts the unused outputs of gnark's own hints that the
	// allow file does not accept. They are in Findings only with -gnark-hints.
	UnusedInGnark int

	// Findings holds what was found, the accepted findings included. The test
	// gives them as the library has them, and read puts them in one order:
	// the inputs by wire, then the hint outputs by wire.
	Findings []*findingResult
}

// findingResult is one finding of the library.
type findingResult struct {
	Check   string
	Kind    string
	Name    string
	Key     string
	Wire    int
	Output  int
	Allowed bool
	InGnark bool

	// Line says which of the report's Lines the finding is on. It is -1 for a
	// finding that is on none, which an accepted one is.
	Line int

	// Fields are the struct fields that lead to an unconstrained input; see
	// position.go.
	Fields []fieldStep

	// at is where the input is declared, once locate has found it.
	at *position

	// calls are the places the hint of an unused output is called at, once
	// locate has found them; see hintCalls in position.go.
	calls []position
}

// staleEntry is an allow entry that matched nothing: its number, and whether
// it is the "finding" or the "circuit" that was not there.
type staleEntry struct {
	Lacks string
	ID    int
}

// readResult reads what the generated test of a package wrote. The file is
// there only if the test got to its last line.
func readResult(file string) (*packageResult, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	r := &packageResult{}
	if err := json.Unmarshal(data, r); err != nil {
		return nil, err
	}
	for _, c := range r.Circuits {
		if c.Report == nil {
			continue
		}
		f := c.Report.Findings
		sort.SliceStable(f, func(i, j int) bool {
			if hint := f[i].Check == checkHint; hint != (f[j].Check == checkHint) {
				return !hint
			}
			return f[i].Wire < f[j].Wire
		})
	}
	return r, nil
}

// locate finds where the unconstrained inputs are declared, and where the
// hints of the other findings are called.
func (r *packageResult) locate(src *sources) {
	for _, c := range r.Circuits {
		if c.Report != nil {
			for _, f := range c.Report.Findings {
				if f.Check == checkHint {
					f.calls = src.hintCalls(f.Name)
				} else if pos, ok := src.position(f.Fields); ok {
					f.at = &pos
				}
			}
		}
		for _, m := range c.Mutations {
			for _, f := range m.Findings {
				f.calls = src.hintCalls(f.Hint)
			}
		}
	}
}

// tally counts the circuits of the package the way the last line of a report
// gives them.
func (r *packageResult) tally() tally {
	n := tally{errors: len(r.Errors), circuits: len(r.Circuits)}
	for _, c := range r.Circuits {
		switch {
		case c.Skipped:
			n.skipped++
		case len(c.Errors) > 0, c.failed():
			// A circuit with a witness that could not be used is checked in
			// part, and counts with the ones that were not.
			n.errors++
		}
		var solved, freeHint, freePublic bool
		for _, m := range c.Mutations {
			solved = solved || m.Error == ""
			for _, f := range m.Findings {
				switch {
				case f.Allowed:
				case f.Check == checkFreePublic:
					// The input is a result of the circuit, whichever hint
					// it moved with.
					freePublic = true
				case !f.InGnark:
					freeHint = true
				}
			}
		}
		if solved {
			n.mutated++
		}
		if freeHint {
			n.freeHints++
		}
		if freePublic {
			n.freePublic++
		}
		if c.Report == nil {
			continue
		}
		if !c.Skipped {
			n.checked++
		}
		var input, hint bool
		for _, f := range c.Report.Findings {
			if f.Allowed || f.InGnark {
				continue
			}
			input = input || f.Check == checkInput
			hint = hint || f.Check == checkHint
		}
		if input {
			n.inputs++
		}
		if hint {
			n.hints++
		}
	}
	return n
}

// writeText prints the result as the report of a package: its error lines,
// then each circuit under a "== " line. A circuit ends with the checks that
// did not run on it for a reason of its own; see checkLines.
func (r *packageResult) writeText(w io.Writer) {
	for _, e := range r.Errors {
		fmt.Fprintf(w, "error: %s\n", e)
	}
	run := runChecks(r.mutate, r.outputs)
	for _, c := range r.Circuits {
		fmt.Fprintf(w, "== %s\n", c.Label)
		// A circuit that was left out gets the line the allow file has, so
		// that the report can be saved in that file's place.
		switch {
		case c.Skipped && c.Reason == "":
			fmt.Fprintln(w, skipWord)
		case c.Skipped:
			fmt.Fprintf(w, "%s: %s\n", skipWord, c.Reason)
		}
		for _, e := range c.Errors {
			fmt.Fprintf(w, "error: %s\n", e)
		}
		// The hints whose calls a note of this circuit has listed.
		noted := map[string]bool{}
		if c.Report != nil {
			c.Report.writeText(w, noted)
		}
		// What -mutate found comes under the report on the system, witness
		// by witness. Each starts with a summary line, which starts like the
		// one above it, so that the whole is still read as an allow file.
		for _, m := range c.Mutations {
			switch {
			case m.Error != "" && m.Of == 0:
				fmt.Fprintf(w, "error: %s\n", m.Error)
			case m.Error != "":
				fmt.Fprintf(w, "error: witness %d of %d: %s\n", m.Witness, m.Of, m.Error)
			default:
				fmt.Fprintln(w, m.Summary)
				places := make([]place, len(m.Lines))
				taken := make([]bool, len(m.Lines))
				for _, f := range m.Findings {
					if f.Line < 0 || f.Line >= len(m.Lines) || taken[f.Line] {
						continue
					}
					taken[f.Line] = true
					places[f.Line] = place{hint: f.Hint, calls: f.calls}
				}
				writeLines(w, m.Lines, places, noted)
			}
		}
		for _, line := range c.checkLines(r.mutate, r.WitnessesFailed, run) {
			fmt.Fprintln(w, line)
		}
	}
}

// writeText prints the lines the library made, each line about an input with
// the place the input is declared at in front, as a compiler writes it:
//
//	circuit.go:37: unconstrained-input: public input "Nonce" (wire 2) appears in no constraint
//
// An input whose declaration was not found has its line as the library made
// it. A line about several findings names the wire of the first of them, and
// the place in front is that of the first as well. A line about a hint is
// followed by where the source calls the hint; see writeLines.
func (r *reportResult) writeText(w io.Writer, noted map[string]bool) {
	places := make([]place, len(r.Lines))
	taken := make([]bool, len(r.Lines))
	// The inputs are in the order of their wires, so the first one met on a
	// line is the first of the line.
	for _, f := range r.Findings {
		if f.Line < 0 || f.Line >= len(r.Lines) || taken[f.Line] {
			continue
		}
		taken[f.Line] = true
		switch {
		case f.at != nil:
			places[f.Line] = place{declared: f.at}
		case f.Check == checkHint:
			places[f.Line] = place{hint: f.Name, calls: f.calls}
		}
	}
	fmt.Fprintln(w, r.Summary)
	writeLines(w, r.Lines, places, noted)
}

// place is what is known of where the finding of a line is: the declaration
// of an input, or the calls the source has of the hint the line is about.
type place struct {
	declared *position
	hint     string
	calls    []position
}

// writeLines prints the lines of a report. The line of an input has the place
// the input is declared at in front. The line of a hint is as the library
// made it, and the calls the source has of the hint come on a line of their
// own under it, once for a circuit:
//
//	unused-hint-output: output 1 of hint "example.org/zk.divMod" is read by no constraint and no other hint (wire 4)
//	note: hint "example.org/zk.divMod" is passed to NewHint at circuit.go:67 and circuit.go:94; a compiled system does not record which call a finding is about, and it may be one that is not listed
//
// The calls are not in front of the line, where the declaration of an input
// is: that place is the input's, and these are where to look. The finding may
// be about a call that hintCalls does not find, even when it finds one.
//
// An allow file skips a line that starts with "note: ", so a report with
// these lines is still one. noted holds the hints of the circuit that have
// had their line.
func writeLines(w io.Writer, lines []string, places []place, noted map[string]bool) {
	for i, line := range lines {
		at := places[i]
		if at.declared != nil {
			fmt.Fprintf(w, "%s:%d: ", at.declared.File, at.declared.Line)
		}
		fmt.Fprintln(w, line)
		if len(at.calls) == 0 || noted[at.hint] {
			continue
		}
		noted[at.hint] = true
		// Two calls on one line of the source are one place here.
		var list []string
		for _, c := range at.calls {
			if at := fmt.Sprintf("%s:%d", c.File, c.Line); len(list) == 0 || list[len(list)-1] != at {
				list = append(list, at)
			}
		}
		where := list[0]
		if n := len(list); n > 1 {
			where = strings.Join(list[:n-1], ", ") + " and " + list[n-1]
		}
		fmt.Fprintf(w, "note: hint %q is passed to NewHint at %s; a compiled system does not record which call a finding is about, and it may be one that is not listed\n", at.hint, where)
	}
}

// The JSON a run prints with -json: one document, with the packages and
// circuits in the order the text has them. docs/command.md describes the
// fields, and docs/hint-mutation.md those of a run with -mutate.
// A field that says nothing about a circuit is left out for it: a circuit
// that could not be checked has no numbers, and a checked one no errors.
type (
	jsonReport struct {
		// ExitStatus is the status the command exits with. It is in the
		// document because `go run` makes every failure a 1.
		ExitStatus int         `json:"exit_status"`
		Summary    jsonSummary `json:"summary"`
		// NotInRun are the packages of the module that the run was not
		// given and that have a type with a Define method; see outside.go.
		// The list is empty when the run looked and found none, and not in
		// the document when the run did not look.
		NotInRun *[]jsonOutside `json:"not_in_run,omitempty"`
		Packages []jsonPackage  `json:"packages"`
		Stale    []jsonStale    `json:"stale_allow_entries,omitempty"`
		// Unmoved are the names given with -output that no circuit with a
		// witness has.
		Unmoved []string `json:"outputs_not_found,omitempty"`
		// PassedOver are the types that have a Define method and that the
		// run made no circuit of; see passedOver.
		PassedOver []jsonPassed `json:"passed_over,omitempty"`
	}

	// jsonSummary counts circuits, as the last line of the text does.
	jsonSummary struct {
		Packages int `json:"packages"`
		Circuits int `json:"circuits"`
		Inputs   int `json:"with_unconstrained_inputs"`
		Hints    int `json:"with_unused_hint_outputs"`
		Errors   int `json:"not_checked"`
		Skipped  int `json:"skipped"`
		// Mutation is there in a run with -mutate.
		Mutation *jsonMutationSummary `json:"mutation,omitempty"`
	}

	jsonMutationSummary struct {
		Circuits   int `json:"circuits"`
		FreeHints  int `json:"with_free_hint_outputs"`
		FreePublic int `json:"with_free_public_outputs"`
	}

	jsonPackage struct {
		Package  string        `json:"package"` // import path
		Errors   []string      `json:"errors,omitempty"`
		Circuits []jsonCircuit `json:"circuits"`
	}

	jsonCircuit struct {
		Circuit string `json:"circuit"`
		// Checks says of each check whether it ran on the circuit; see
		// checks.go.
		Checks  []jsonCheck `json:"checks"`
		Skipped bool        `json:"skipped,omitempty"`
		Reason  string      `json:"reason,omitempty"`
		Errors  []string    `json:"errors,omitempty"`
		*jsonChecked
		// Mutations is there for a circuit -mutate had a witness for.
		Mutations []jsonMutation `json:"mutations,omitempty"`
	}

	// jsonMutation is what -mutate did with one witness of a circuit: the
	// reason it could not be used, or what was tried and found.
	jsonMutation struct {
		Witness int    `json:"witness"` // among those of the circuit, from 1
		Error   string `json:"error,omitempty"`
		*jsonMutated
	}

	jsonMutated struct {
		HintCalls      int      `json:"hint_calls"`
		GnarkHintCalls int      `json:"gnark_hint_calls"`
		GnarkHints     bool     `json:"gnark_hints_mutated"`
		Unseen         int      `json:"hint_calls_not_seen"`
		Outputs        []string `json:"outputs"`
		Mutations      int      `json:"mutations"`
		Tried          int      `json:"tried"`
		Accepted       int      `json:"accepted"`
		Rejected       int      `json:"rejected"`
		Undecided      int      `json:"undecided"`

		// The part of Mutations and Tried that was made from the constraints
		// around the calls, and how many more were not made because a
		// constraint is certain to refuse them. All three are there, unless
		// the library is a release that makes none from the constraints.
		FromConstraints      *int `json:"constraint_mutations,omitempty"`
		FromConstraintsTried *int `json:"constraint_tried,omitempty"`
		ConstraintsRefused   *int `json:"constraint_refused,omitempty"`

		// Hints says, for each hint the solver called, how far the
		// replacements went in its calls; see docs/hint-mutation.md.
		Hints    []jsonHint `json:"hints"`
		Findings []jsonFree `json:"findings"`
	}

	// jsonHint is what -mutate did with the calls of one hint, with one
	// witness.
	jsonHint struct {
		Hint            string `json:"hint"`
		InGnark         bool   `json:"in_gnark,omitempty"`
		Calls           int    `json:"calls"`
		CallsTried      int    `json:"calls_tried"`
		Outputs         int    `json:"hint_outputs"`
		OutputsTried    int    `json:"hint_outputs_tried"`
		Mutations       int    `json:"mutations"`
		Tried           int    `json:"tried"`
		Accepted        int    `json:"accepted"`
		Rejected        int    `json:"rejected"`
		Undecided       int    `json:"undecided"`
		PublicMutations int    `json:"public_mutations"`
		PublicTried     int    `json:"public_tried"`
		PublicUndecided int    `json:"public_undecided"`

		// The same three numbers as those of the witness, for the calls of
		// this hint. Each is left out when it is 0.
		FromConstraints      int `json:"constraint_mutations,omitempty"`
		FromConstraintsTried int `json:"constraint_tried,omitempty"`
		ConstraintsRefused   int `json:"constraint_refused,omitempty"`

		NotChecked []jsonNotChecked `json:"not_checked"`
	}

	// jsonNotChecked is one reason why calls of a hint, or replacements of
	// what they returned, were not put to the constraints.
	jsonNotChecked struct {
		Reason    string `json:"reason"`
		Calls     int    `json:"calls"`
		Mutations int    `json:"mutations"`
	}

	// jsonFree is a finding of -mutate. The values are strings because they
	// are field elements, which no JSON number holds.
	jsonFree struct {
		Check      string   `json:"check"`
		Hint       string   `json:"hint"`
		Outputs    []int    `json:"outputs"`
		Inputs     []string `json:"inputs"`
		Calls      int      `json:"calls"`
		From       []string `json:"from"`
		To         []string `json:"to"`
		Public     string   `json:"public_input,omitempty"`
		PublicFrom string   `json:"public_from,omitempty"`
		PublicTo   string   `json:"public_to,omitempty"`
		Key        string   `json:"key"`
		Allowed    bool     `json:"allowed"`
		InGnark    bool     `json:"in_gnark,omitempty"`
		// CallSites are the calls the source has of the hint, which the
		// finding may be about one of; see hintCalls in position.go.
		CallSites []jsonPosition `json:"call_sites,omitempty"`
	}

	// jsonChecked is what there is to say about a circuit that was checked.
	jsonChecked struct {
		Gnark         string        `json:"gnark"`
		System        string        `json:"system"`
		Constraints   int           `json:"constraints"`
		PublicInputs  int           `json:"public_inputs"`
		SecretInputs  int           `json:"secret_inputs"`
		HintsChecked  bool          `json:"hints_checked"`
		HintOutputs   int           `json:"hint_outputs"`
		UnusedInGnark int           `json:"unused_in_gnark_hints"`
		Findings      []jsonFinding `json:"findings"`
	}

	jsonFinding struct {
		Check    string        `json:"check"`
		Kind     string        `json:"kind"`
		Name     string        `json:"name"`
		Wire     int           `json:"wire"`
		Output   *int          `json:"output,omitempty"` // of a hint, where 0 is an output like any other
		Key      string        `json:"key"`
		Allowed  bool          `json:"allowed"`
		InGnark  bool          `json:"in_gnark,omitempty"`
		Position *jsonPosition `json:"position,omitempty"`
		// CallSites are the calls the source has of the hint of an unused
		// output, which the finding may be about one of.
		CallSites []jsonPosition `json:"call_sites,omitempty"`
	}

	jsonPosition struct {
		File   string `json:"file"`
		Line   int    `json:"line"`
		Column int    `json:"column"`
	}

	// jsonStale is an entry of the allow file that matched nothing.
	jsonStale struct {
		File    string `json:"file"`
		Line    int    `json:"line"`
		Message string `json:"message"`
	}
)

// json returns the result as the part of the document about one package.
func (r *packageResult) json(importPath string) jsonPackage {
	p := jsonPackage{Package: importPath, Errors: r.Errors, Circuits: []jsonCircuit{}}
	for _, c := range r.Circuits {
		jc := jsonCircuit{Circuit: c.Label, Checks: c.checks(r.mutate, r.WitnessesFailed), Skipped: c.Skipped, Reason: c.Reason, Errors: c.Errors}
		if rep := c.Report; rep != nil {
			jc.jsonChecked = &jsonChecked{
				Gnark:         rep.Gnark,
				System:        rep.Shape,
				Constraints:   rep.Constraints,
				PublicInputs:  rep.Public,
				SecretInputs:  rep.Secret,
				HintsChecked:  rep.HintsChecked,
				HintOutputs:   rep.HintOutputs,
				UnusedInGnark: rep.UnusedInGnark,
				Findings:      []jsonFinding{},
			}
			for _, f := range rep.Findings {
				jf := jsonFinding{Check: f.Check, Kind: f.Kind, Name: f.Name, Wire: f.Wire, Key: f.Key, Allowed: f.Allowed, InGnark: f.InGnark}
				if f.Check == checkHint {
					output := f.Output
					jf.Output = &output
				}
				if f.at != nil {
					// A document is read by programs, on any system: the
					// file is named with slashes.
					jf.Position = &jsonPosition{File: filepath.ToSlash(f.at.File), Line: f.at.Line, Column: f.at.Column}
				}
				jf.CallSites = jsonPositions(f.calls)
				jc.Findings = append(jc.Findings, jf)
			}
		}
		for _, m := range c.Mutations {
			jm := jsonMutation{Witness: m.Witness, Error: m.Error}
			if m.Error == "" {
				jm.jsonMutated = &jsonMutated{
					HintCalls:      m.Calls,
					GnarkHintCalls: m.GnarkCalls,
					GnarkHints:     m.GnarkHints,
					Unseen:         m.Unseen,
					Outputs:        orNone(m.Outputs),
					Mutations:      m.Mutations,
					Tried:          m.Tried,
					Accepted:       m.Accepted,
					Rejected:       m.Rejected,
					Undecided:      m.Undecided,
					Hints:          []jsonHint{},
					Findings:       []jsonFree{},
				}
				if n := m.FromConstraints; n != nil {
					jm.FromConstraints, jm.FromConstraintsTried, jm.ConstraintsRefused = &n.Mutations, &n.Tried, &n.Refused
				}
				for _, h := range m.Hints {
					jh := jsonHint{
						Hint:            h.Hint,
						InGnark:         h.InGnark,
						Calls:           h.Calls,
						CallsTried:      h.CallsTried,
						Outputs:         h.Outputs,
						OutputsTried:    h.OutputsTried,
						Mutations:       h.Mutations,
						Tried:           h.Tried,
						Accepted:        h.Accepted,
						Rejected:        h.Rejected,
						Undecided:       h.Undecided,
						PublicMutations: h.PublicMutations,
						PublicTried:     h.PublicTried,
						PublicUndecided: h.PublicUndecided,
						NotChecked:      []jsonNotChecked{},
					}
					if n := h.FromConstraints; n != nil {
						jh.FromConstraints, jh.FromConstraintsTried, jh.ConstraintsRefused = n.Mutations, n.Tried, n.Refused
					}
					for _, n := range h.NotChecked {
						jh.NotChecked = append(jh.NotChecked, jsonNotChecked(n))
					}
					jm.Hints = append(jm.Hints, jh)
				}
				for _, f := range m.Findings {
					jm.Findings = append(jm.Findings, jsonFree{
						Check:      f.Check,
						Hint:       f.Hint,
						Outputs:    f.Outputs,
						Inputs:     orNone(f.Inputs),
						Calls:      f.Calls,
						From:       f.From,
						To:         f.To,
						Public:     f.Public,
						PublicFrom: f.PublicFrom,
						PublicTo:   f.PublicTo,
						Key:        f.Key,
						Allowed:    f.Allowed,
						InGnark:    f.InGnark,
						CallSites:  jsonPositions(f.calls),
					})
				}
			}
			jc.Mutations = append(jc.Mutations, jm)
		}
		p.Circuits = append(p.Circuits, jc)
	}
	return p
}

// jsonPositions names the files of the places with slashes, as the place of
// an input is written.
func jsonPositions(at []position) []jsonPosition {
	var list []jsonPosition
	for _, p := range at {
		list = append(list, jsonPosition{File: filepath.ToSlash(p.File), Line: p.Line, Column: p.Column})
	}
	return list
}

// orNone is a list that is written as [] when it is empty, not as null.
func orNone(list []string) []string {
	if list == nil {
		return []string{}
	}
	return list
}

func (n tally) json() jsonSummary {
	s := jsonSummary{Packages: n.packages, Circuits: n.circuits, Inputs: n.inputs, Hints: n.hints, Errors: n.errors, Skipped: n.skipped}
	if n.mutate {
		s.Mutation = &jsonMutationSummary{Circuits: n.mutated, FreeHints: n.freeHints, FreePublic: n.freePublic}
	}
	return s
}

// write prints the document. The names of circuits and hints are Go, and are
// not escaped for a web page.
func (d *jsonReport) write(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "\t")
	return enc.Encode(d)
}
