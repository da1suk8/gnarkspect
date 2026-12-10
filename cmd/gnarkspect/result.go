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
}

// circuitResult is one circuit of a package: left out, or not checked for the
// reasons in Errors, or checked, with a report.
type circuitResult struct {
	Label   string
	Skipped bool
	Reason  string // of a circuit left out, as the allow file gives it
	Errors  []string
	Report  *reportResult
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
		case len(c.Errors) > 0:
			n.errors++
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
// fields.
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
	}

	// jsonSummary counts circuits, as the last line of the text does.
	jsonSummary struct {
		Packages int `json:"packages"`
		Circuits int `json:"circuits"`
		Inputs   int `json:"with_unconstrained_inputs"`
		Hints    int `json:"with_unused_hint_outputs"`
		Errors   int `json:"not_checked"`
		Skipped  int `json:"skipped"`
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
		p.Circuits = append(p.Circuits, jc)
	}
	return p
}

func (n tally) json() jsonSummary {
	return jsonSummary{Packages: n.packages, Circuits: n.circuits, Inputs: n.inputs, Hints: n.hints, Errors: n.errors, Skipped: n.skipped}
}

// write prints the document. The names of circuits and hints are Go, and are
// not escaped for a web page.
func (d *jsonReport) write(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "\t")
	return enc.Encode(d)
}
