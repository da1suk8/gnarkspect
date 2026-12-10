package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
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
}

// circuitResult is one circuit of a package: left out, or not checked for the
// reasons in Errors, or checked, with a report.
type circuitResult struct {
	Label   string
	Skipped bool
	Reason  string // of a circuit left out, as the allow file gives it
	Errors  []string
	Report  *reportResult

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

	// Findings holds what was found, the accepted findings included, in the
	// order of the lines.
	Findings []*freeResult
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

// locate finds where the unconstrained inputs are declared.
func (r *packageResult) locate(src *sources) {
	for _, c := range r.Circuits {
		if c.Report == nil {
			continue
		}
		for _, f := range c.Report.Findings {
			if pos, ok := src.position(f.Fields); ok {
				f.at = &pos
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
// then each circuit under a "== " line.
func (r *packageResult) writeText(w io.Writer) {
	for _, e := range r.Errors {
		fmt.Fprintf(w, "error: %s\n", e)
	}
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
		if c.Report != nil {
			c.Report.writeText(w)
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
				for _, line := range m.Lines {
					fmt.Fprintln(w, line)
				}
			}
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
// the place in front is that of the first as well. Which check the line comes
// from makes no difference here.
func (r *reportResult) writeText(w io.Writer) {
	places := make([]string, len(r.Lines))
	taken := make([]bool, len(r.Lines))
	// The inputs are in the order of their wires, so the first one met on a
	// line is the first of the line. A hint has no place.
	for _, f := range r.Findings {
		if f.Line < 0 || f.Line >= len(r.Lines) || taken[f.Line] {
			continue
		}
		taken[f.Line] = true
		if f.at != nil {
			places[f.Line] = fmt.Sprintf("%s:%d: ", f.at.File, f.at.Line)
		}
	}
	fmt.Fprintln(w, r.Summary)
	for i, line := range r.Lines {
		fmt.Fprintf(w, "%s%s\n", places[i], line)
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
		ExitStatus int           `json:"exit_status"`
		Summary    jsonSummary   `json:"summary"`
		Packages   []jsonPackage `json:"packages"`
		Stale      []jsonStale   `json:"stale_allow_entries,omitempty"`
		// Unmoved are the names given with -output that no circuit with a
		// witness has.
		Unmoved []string `json:"outputs_not_found,omitempty"`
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
		Circuit string   `json:"circuit"`
		Skipped bool     `json:"skipped,omitempty"`
		Reason  string   `json:"reason,omitempty"`
		Errors  []string `json:"errors,omitempty"`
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
		HintCalls      int        `json:"hint_calls"`
		GnarkHintCalls int        `json:"gnark_hint_calls"`
		GnarkHints     bool       `json:"gnark_hints_mutated"`
		Unseen         int        `json:"hint_calls_not_seen"`
		Outputs        []string   `json:"outputs"`
		Mutations      int        `json:"mutations"`
		Tried          int        `json:"tried"`
		Accepted       int        `json:"accepted"`
		Rejected       int        `json:"rejected"`
		Undecided      int        `json:"undecided"`
		Findings       []jsonFree `json:"findings"`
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
		jc := jsonCircuit{Circuit: c.Label, Skipped: c.Skipped, Reason: c.Reason, Errors: c.Errors}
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
					Findings:       []jsonFree{},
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
					})
				}
			}
			jc.Mutations = append(jc.Mutations, jm)
		}
		p.Circuits = append(p.Circuits, jc)
	}
	return p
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
