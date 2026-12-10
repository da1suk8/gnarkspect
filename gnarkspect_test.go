package gnarkspect_test

import (
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"
	"github.com/da1suk8/gnarkspect"
	"github.com/da1suk8/gnarkspect/internal/circuits"
)

// This file is compiled against every supported gnark release by
// scripts/test-gnark-versions.sh, so it sticks to the API they all share.

// builders covers both constraint shapes. gnark PR #1667 was closed for
// handling only R1CS, so every case below runs against both.
var builders = []struct {
	name    string
	compile func(frontend.Circuit) (constraint.ConstraintSystem, error)
	shape   gnarkspect.Shape
}{
	{"R1CS", circuits.CompileR1CS, gnarkspect.ShapeR1CS},
	{"SparseR1CS", circuits.CompileSparseR1CS, gnarkspect.ShapeSparseR1CS},
}

func analyze(t *testing.T, compile func(frontend.Circuit) (constraint.ConstraintSystem, error), c frontend.Circuit) *gnarkspect.Report {
	t.Helper()
	ccs, err := compile(c)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	r, err := gnarkspect.Analyze(ccs)
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	return r
}

// names returns the names of the unconstrained inputs, so assertions do not
// depend on wire numbering, which differs between the two shapes.
func names(r *gnarkspect.Report) []string {
	out := make([]string, 0, len(r.Findings))
	for _, f := range r.Findings {
		if f.Check == gnarkspect.CheckUnconstrainedInput {
			out = append(out, f.Name)
		}
	}
	return out
}

// unusedHints returns the unused hint outputs as "Function#output", with the
// package path of the function cut off.
func unusedHints(r *gnarkspect.Report) []string {
	var out []string
	for _, f := range r.Findings {
		if f.Check != gnarkspect.CheckUnusedHintOutput {
			continue
		}
		name := f.Name
		if i := strings.LastIndex(name, "."); i >= 0 {
			name = name[i+1:]
		}
		out = append(out, name+"#"+strconv.Itoa(f.Output))
	}
	return out
}

func equal(got, want []string) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range want {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}

func TestAnalyze(t *testing.T) {
	cases := []struct {
		name    string
		circuit frontend.Circuit
		want    []string // unconstrained inputs
		hints   []string // unused hint outputs
	}{
		{"unconstrained public input", &circuits.UnconstrainedPublicInput{}, []string{"Nonce"}, nil},
		{"unconstrained secret input", &circuits.UnconstrainedSecretInput{}, []string{"Unused"}, nil},
		{"fully constrained", &circuits.FullyConstrained{}, nil, nil},
		{"one added constraint is enough", &circuits.ConstrainedPublicInput{}, nil, nil},
		// The two rules below are where a naive walk and upstream's
		// CheckUnconstrainedWires could disagree. The rule for commitments is
		// a third; TestAnalyzeCommitments has it, because there the two
		// shapes differ.
		{"hint input is not a constraint", &circuits.HintInputOnly{}, []string{"Unused"}, nil},
		{"constrained through a decomposition", &circuits.Decomposed{}, nil, nil},
		// Hint outputs.
		{"hint output nobody reads", &circuits.UnusedHintOutput{}, nil, []string{"PairHint#1"}},
		{"one added constraint reads it", &circuits.UsedHintOutputs{}, nil, nil},
		{"hint output dropped on every call", &circuits.UnusedHintOutputInLoop{}, nil, []string{"PairHint#1", "PairHint#1", "PairHint#1"}},
		{"hint output read by another hint", &circuits.ChainedHints{}, nil, nil},
		{"committed hint output is read", &circuits.CommittedHintOutput{}, nil, nil},
	}

	for _, b := range builders {
		for _, tc := range cases {
			b, tc := b, tc
			t.Run(b.name+"/"+tc.name, func(t *testing.T) {
				r := analyze(t, b.compile, tc.circuit)

				if r.Shape != b.shape {
					t.Errorf("Shape = %v, want %v", r.Shape, b.shape)
				}
				if !r.HintsChecked {
					t.Error("HintsChecked = false on a system gnark compiled")
				}
				if got := names(r); !equal(got, tc.want) {
					t.Errorf("unconstrained inputs = %v, want %v", got, tc.want)
				}
				if got := unusedHints(r); !equal(got, tc.hints) {
					t.Errorf("unused hint outputs = %v, want %v", got, tc.hints)
				}
				// Err is about inputs alone, as gnark's own check is.
				if (r.Err() != nil) != (len(tc.want) > 0) {
					t.Errorf("Err() = %v, want non-nil = %v", r.Err(), len(tc.want) > 0)
				}
			})
		}
	}
}

// TestFindingKinds checks that a finding says which side of the witness the
// input is on, since the consequence differs: a free public input is a
// forgeable statement, a free secret input is dead weight.
func TestFindingKinds(t *testing.T) {
	cases := []struct {
		circuit frontend.Circuit
		want    gnarkspect.Kind
	}{
		{&circuits.UnconstrainedPublicInput{}, gnarkspect.KindPublic},
		{&circuits.UnconstrainedSecretInput{}, gnarkspect.KindSecret},
	}
	for _, b := range builders {
		for _, tc := range cases {
			r := analyze(t, b.compile, tc.circuit)
			if len(r.Findings) != 1 {
				t.Fatalf("%s: findings = %v, want exactly one", b.name, r.Findings)
			}
			if got := r.Findings[0].Kind; got != tc.want {
				t.Errorf("%s: %s reported as %v, want %v", b.name, r.Findings[0].Name, got, tc.want)
			}
		}
	}
}

// TestAnalyzeCommitments covers the wires a circuit reaches only through
// Commit. Under Groth16 the commitment constrains a public input when a
// constraint reads the commitment, and never a secret one; internal/evidence
// shows each of these with a proof. Under PLONK the builder writes a
// constraint for every committed wire, so nothing here is reported.
func TestAnalyzeCommitments(t *testing.T) {
	cases := []struct {
		name    string
		circuit frontend.Circuit
		r1cs    []string // unconstrained inputs under Groth16
	}{
		{"secret input, commitment read", &circuits.CommittedInput{}, []string{"Salt"}},
		{"secret input, also in a constraint", &circuits.ConstrainedCommittedInput{}, nil},
		{"public input, commitment read", &circuits.CommittedPublicInput{}, nil},
		{"public input, commitment discarded", &circuits.DiscardedCommitment{}, []string{"Tag"}},
		{"public input, read through a second commitment", &circuits.ChainedCommitments{}, nil},
	}
	for _, b := range builders {
		for _, tc := range cases {
			b, tc := b, tc
			t.Run(b.name+"/"+tc.name, func(t *testing.T) {
				r := analyze(t, b.compile, tc.circuit)
				var want []string
				if b.shape == gnarkspect.ShapeR1CS {
					want = tc.r1cs
				}
				if got := names(r); !equal(got, want) {
					t.Errorf("unconstrained inputs = %v, want %v", got, want)
				}
				if (r.Err() != nil) != (len(want) > 0) {
					t.Errorf("Err() = %v, want non-nil = %v", r.Err(), len(want) > 0)
				}
			})
		}
	}
}

// TestDiscardedCommitmentIsAnUnusedHintOutput is the other finding of a
// commitment nobody reads. gnark computes the commitment's value with a hint,
// and under Groth16 that output is then a wire nothing reads. The name gnark
// records for that hint differs from one release to the next, so the finding
// is recognised by its wire.
func TestDiscardedCommitmentIsAnUnusedHintOutput(t *testing.T) {
	ccs, err := circuits.CompileR1CS(&circuits.DiscardedCommitment{})
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	commitments := ccs.GetCommitments().(constraint.Groth16Commitments)
	if len(commitments) != 1 {
		t.Fatalf("%d commitments, want 1", len(commitments))
	}
	r, err := gnarkspect.Analyze(ccs)
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	var wires []int
	for _, f := range r.Findings {
		if f.Check == gnarkspect.CheckUnusedHintOutput {
			wires = append(wires, f.Wire)
		}
	}
	if len(wires) != 1 || wires[0] != commitments[0].CommitmentIndex {
		t.Errorf("unused hint outputs at wires %v, want the commitment's wire %d alone", wires, commitments[0].CommitmentIndex)
	}

	// Read by a constraint or by a later commitment, the wire is in use.
	for _, c := range []frontend.Circuit{&circuits.CommittedPublicInput{}, &circuits.ChainedCommitments{}} {
		if got := unusedHints(analyze(t, circuits.CompileR1CS, c)); len(got) != 0 {
			t.Errorf("%T: unused hint outputs = %v, want none", c, got)
		}
	}
}

// TestCommittedInputsAreOnlyInTheCommitment guards the commitment cases against
// passing for the wrong reason. In R1CS no constraint mentions the committed
// input of these circuits; it is the commitment rule alone that decides. If
// gnark started emitting a constraint for committed wires, the tests above
// would say nothing about that rule any more.
func TestCommittedInputsAreOnlyInTheCommitment(t *testing.T) {
	cases := []struct {
		circuit frontend.Circuit
		input   string
		public  bool
	}{
		{&circuits.CommittedInput{}, "Salt", false},
		{&circuits.CommittedPublicInput{}, "Tag", true},
		{&circuits.DiscardedCommitment{}, "Tag", true},
		{&circuits.ChainedCommitments{}, "Tag", true},
	}
	for _, tc := range cases {
		ccs, err := circuits.CompileR1CS(tc.circuit)
		if err != nil {
			t.Fatalf("%T: compile: %v", tc.circuit, err)
		}
		input := -1
		for w := 0; w < ccs.GetNbPublicVariables()+ccs.GetNbSecretVariables(); w++ {
			if ccs.VariableToString(w) == tc.input {
				input = w
			}
		}
		if input < 0 {
			t.Fatalf("%T: no input named %s", tc.circuit, tc.input)
		}
		if mentioned(t, ccs, input) {
			t.Fatalf("%T: a constraint mentions %s; this test no longer covers the commitment rule", tc.circuit, tc.input)
		}

		commitments := ccs.GetCommitments().(constraint.Groth16Commitments)
		committed := false
		for _, c := range commitments {
			list := c.PrivateCommitted
			if tc.public {
				list = c.PublicAndCommitmentCommitted
			}
			for _, w := range list {
				committed = committed || w == input
			}
		}
		if !committed {
			t.Fatalf("%T: %s is not listed in a Groth16 commitment", tc.circuit, tc.input)
		}
	}

	// ChainedCommitments has one more thing to be sure of: no constraint
	// mentions the first commitment either, and the second one includes it.
	// Tag is cleared by going from the second commitment to the first.
	ccs, err := circuits.CompileR1CS(&circuits.ChainedCommitments{})
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	commitments := ccs.GetCommitments().(constraint.Groth16Commitments)
	if len(commitments) != 2 {
		t.Fatalf("ChainedCommitments has %d commitments, want 2", len(commitments))
	}
	first, second := commitments[0], commitments[1]
	if mentioned(t, ccs, first.CommitmentIndex) {
		t.Fatal("a constraint mentions the first commitment; this test no longer covers a chain")
	}
	if !mentioned(t, ccs, second.CommitmentIndex) {
		t.Fatal("no constraint mentions the second commitment")
	}
	if len(second.PublicAndCommitmentCommitted) != 1 || second.PublicAndCommitmentCommitted[0] != first.CommitmentIndex {
		t.Fatalf("the second commitment includes %v, want the first commitment's wire %d", second.PublicAndCommitmentCommitted, first.CommitmentIndex)
	}
}

// mentioned reports whether an R1C of ccs has a term with a non-zero
// coefficient on the wire.
func mentioned(t *testing.T, ccs constraint.ConstraintSystem, wire int) bool {
	t.Helper()
	sys, ok := ccs.(interface {
		GetR1CIterator() constraint.R1CIterator
	})
	if !ok {
		t.Fatalf("%T has no GetR1CIterator", ccs)
	}
	it := sys.GetR1CIterator()
	for c := it.Next(); c != nil; c = it.Next() {
		for _, l := range []constraint.LinearExpression{c.L, c.R, c.O} {
			for _, term := range l {
				if !term.IsConstant() && term.WireID() == wire && term.CoeffID() != constraint.CoeffIdZero {
					return true
				}
			}
		}
	}
	return false
}

// TestPublicCountExcludesTheConstantWire pins the difference the two builders
// have over wire 0. The same circuit declares three public inputs either way,
// even though GetNbPublicVariables does not agree.
func TestPublicCountExcludesTheConstantWire(t *testing.T) {
	for _, b := range builders {
		b := b
		t.Run(b.name, func(t *testing.T) {
			ccs, err := b.compile(&circuits.UnconstrainedPublicInput{})
			if err != nil {
				t.Fatalf("compile: %v", err)
			}
			r, err := gnarkspect.Analyze(ccs)
			if err != nil {
				t.Fatalf("Analyze: %v", err)
			}
			if r.NbPublic != 3 || r.NbSecret != 1 {
				t.Errorf("NbPublic=%d NbSecret=%d, want 3 and 1 (raw GetNbPublicVariables=%d)",
					r.NbPublic, r.NbSecret, ccs.GetNbPublicVariables())
			}
			for _, f := range r.Findings {
				if f.Name == "1" {
					t.Error(`reported gnark's reserved constant wire "1" as an input`)
				}
			}
		})
	}
}

// TestFirstPublicInputOfSparseSystemIsChecked is the regression this whole
// wire-0 distinction exists for: in SCS wire 0 is a declared input, so an
// analyzer that skips it unconditionally goes blind to the first public input
// of every PLONK circuit.
func TestFirstPublicInputOfSparseSystemIsChecked(t *testing.T) {
	ccs, err := circuits.CompileSparseR1CS(&circuits.NoConstraints{})
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	if got, want := ccs.VariableToString(0), "A"; got != want {
		t.Fatalf("wire 0 = %q, want %q; this test no longer covers what it claims", got, want)
	}
	r, err := gnarkspect.Analyze(ccs)
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if got := names(r); !equal(got, []string{"A", "B"}) {
		t.Errorf("findings = %v, want [A B]", got)
	}
}

// TestNoConstraintsReportsEveryInput covers a system with nothing to walk. The
// shape, and with it the wire-0 rule, must still come out right, because it is
// read from the system and not inferred from the constraints.
func TestNoConstraintsReportsEveryInput(t *testing.T) {
	for _, b := range builders {
		b := b
		t.Run(b.name, func(t *testing.T) {
			r := analyze(t, b.compile, &circuits.NoConstraints{})
			if r.Shape != b.shape {
				t.Errorf("Shape = %v, want %v", r.Shape, b.shape)
			}
			if got := names(r); !equal(got, []string{"A", "B"}) {
				t.Errorf("findings = %v, want [A B]", got)
			}
		})
	}
}

// TestReportLines pins the output format: a summary line, then one line per
// unconstrained input giving its side of the witness and its name.
func TestReportLines(t *testing.T) {
	r := analyze(t, builders[0].compile, &circuits.UnconstrainedPublicInput{})
	lines := strings.Split(strings.TrimRight(r.String(), "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("got %d lines, want a summary and one finding:\n%s", len(lines), r)
	}
	if want := "R1CS, 4 constraints, 3 public and 1 secret inputs: 1 unconstrained; no hints"; !strings.HasSuffix(lines[0], want) {
		t.Errorf("summary = %q, want it to end with %q", lines[0], want)
	}
	if want := `unconstrained-input: public input "Nonce" (wire 3) appears in no constraint`; lines[1] != want {
		t.Errorf("finding = %q, want %q", lines[1], want)
	}

	clean := analyze(t, builders[0].compile, &circuits.FullyConstrained{})
	if got := strings.Count(clean.String(), "\n"); got != 1 {
		t.Errorf("a clean circuit must print the summary line only, got:\n%s", clean)
	}
}

// TestSparseReportSaysWhatAPublicInputMeans: a sparse R1CS system is proved
// with PLONK, whose verifier does not accept any value for a public input that
// is in no constraint, as a Groth16 verifier does
// (internal/evidence/testdata/plonk shows it). The report of a sparse system
// says so in a line of its own after the inputs. The line is there when a
// public input is listed, and not otherwise; it is not a finding.
func TestSparseReportSaysWhatAPublicInputMeans(t *testing.T) {
	const note = "note: for a public input, a PLONK verifier accepts only the value the proof was made with, but the circuit relates that value to nothing"
	for _, b := range builders {
		r := analyze(t, b.compile, &circuits.UnconstrainedPublicInput{})
		lines := strings.Split(strings.TrimRight(r.String(), "\n"), "\n")
		want := 2
		if b.shape == gnarkspect.ShapeSparseR1CS {
			want = 3
		}
		if len(lines) != want || !strings.HasPrefix(lines[1], `unconstrained-input: public input "Nonce" `) {
			t.Fatalf("%s: got %d lines, want %d, the second about Nonce:\n%s", b.name, len(lines), want, r)
		}
		wantNote := ""
		if b.shape == gnarkspect.ShapeSparseR1CS {
			wantNote = note
			if lines[2] != note {
				t.Errorf("%s: last line = %q, want %q", b.name, lines[2], note)
			}
		}
		if got := r.Note(); got != wantNote {
			t.Errorf("%s: Note() = %q, want %q", b.name, got, wantNote)
		}
		if len(r.Findings) != 1 || !strings.HasPrefix(r.Err().Error(), "1 unconstrained input(s):") {
			t.Errorf("%s: Findings = %v, Err() = %v; the note must not count as a finding", b.name, r.Findings, r.Err())
		}

		// With the input accepted there is nothing listed for the note to be
		// about.
		r.Allow("unconstrained-input:Nonce")
		if r.Note() != "" || strings.Contains(r.String(), "note: ") {
			t.Errorf("%s: the note is printed with no public input listed:\n%s", b.name, r)
		}

		// A secret input is not what the note is about.
		secret := analyze(t, b.compile, &circuits.UnconstrainedSecretInput{})
		if len(names(secret)) != 1 || secret.Note() != "" || strings.Contains(secret.String(), "note: ") {
			t.Errorf("%s: want one unconstrained secret input and no note:\n%s", b.name, secret)
		}
	}

	// The note comes after every input, the secret ones and the ones that
	// share a line as well, and before the hints. It is on none of Lines.
	r := &gnarkspect.Report{Shape: gnarkspect.ShapeSparseR1CS, HintsChecked: true, NbHintOutputs: 2, Findings: []gnarkspect.Finding{
		{Check: gnarkspect.CheckUnconstrainedInput, Kind: gnarkspect.KindPublic, Wire: 1, Name: "Nonce"},
		{Check: gnarkspect.CheckUnconstrainedInput, Kind: gnarkspect.KindPublic, Wire: 2, Name: "Keys_0"},
		{Check: gnarkspect.CheckUnconstrainedInput, Kind: gnarkspect.KindPublic, Wire: 3, Name: "Keys_1"},
		{Check: gnarkspect.CheckUnconstrainedInput, Kind: gnarkspect.KindSecret, Wire: 4, Name: "Salt"},
		{Check: gnarkspect.CheckUnusedHintOutput, Kind: gnarkspect.KindHintOutput, Wire: 11, Name: "pkg.A", Output: 1},
	}}
	inputs := []string{
		`unconstrained-input: public input "Nonce" (wire 1) appears in no constraint`,
		`unconstrained-input: 2 public inputs "Keys_*" (first at wire 2) appear in no constraint`,
		`unconstrained-input: secret input "Salt" (wire 4) appears in no constraint`,
	}
	hint := `unused-hint-output: output 1 of hint "pkg.A" is read by no constraint and no other hint (wire 11)`
	want := `gnarkspect: gnark (unknown version), SparseR1CS, 0 constraints, 0 public and 0 secret inputs: 4 unconstrained; 2 hint outputs: 1 unused` + "\n" +
		strings.Join(inputs, "\n") + "\n" + note + "\n" + hint + "\n"
	if got := r.String(); got != want {
		t.Errorf("report:\n%s\nwant:\n%s", got, want)
	}
	var texts []string
	for _, l := range r.Lines() {
		texts = append(texts, l.Text)
	}
	if got, want := strings.Join(texts, "\n"), strings.Join(append(inputs, hint), "\n"); got != want {
		t.Errorf("Lines:\n%s\nwant the lines of the findings alone:\n%s", got, want)
	}

	// With no hint to come in front of, the note is the last line. A line
	// that is not printed is no line to come in front of either: the one
	// about a hint of gnark's own, which String only counts.
	r.Findings[4].Name = "github.com/consensys/gnark/std/math/bits.nBits"
	if got := r.String(); !r.Findings[4].InGnark() || !strings.HasSuffix(got, "\n"+inputs[2]+"\n"+note+"\n") {
		t.Errorf("want the note last, after the inputs:\n%s", got)
	}
	if got := r.Verbose(); !strings.Contains(got, "\n"+inputs[2]+"\n"+note+"\nunused-hint-output: ") {
		t.Errorf("want the note between the inputs and the hint of gnark's own:\n%s", got)
	}
	r.Findings = r.Findings[:4]
	if got := r.String(); !strings.HasSuffix(got, "\n"+inputs[2]+"\n"+note+"\n") {
		t.Errorf("want the note last, after the inputs:\n%s", got)
	}
}

// TestUnusedHintOutputLines pins how hint outputs are reported: counted in the
// summary, one line for a single call, and one line for a hint that drops the
// same output on every call of a loop.
func TestUnusedHintOutputLines(t *testing.T) {
	const (
		head = `unused-hint-output: output 1 of hint "`
		body = `circuits.PairHint" is read by no constraint and no other hint `
	)

	for _, b := range builders {
		one := analyze(t, b.compile, &circuits.UnusedHintOutput{})
		lines := strings.Split(strings.TrimRight(one.String(), "\n"), "\n")
		if len(lines) != 2 {
			t.Fatalf("%s: got %d lines, want a summary and one finding:\n%s", b.name, len(lines), one)
		}
		if want := ": 0 unconstrained; 2 hint outputs: 1 unused"; !strings.HasSuffix(lines[0], want) {
			t.Errorf("%s: summary = %q, want it to end with %q", b.name, lines[0], want)
		}
		if want := body + "(wire " + strconv.Itoa(one.Findings[0].Wire) + ")"; !strings.HasPrefix(lines[1], head) || !strings.HasSuffix(lines[1], want) {
			t.Errorf("%s: finding = %q, want %q...%q", b.name, lines[1], head, want)
		}
		if lines[1] != one.Findings[0].String() {
			t.Errorf("%s: the report prints %q, the finding prints %q", b.name, lines[1], one.Findings[0])
		}

		loop := analyze(t, b.compile, &circuits.UnusedHintOutputInLoop{})
		lines = strings.Split(strings.TrimRight(loop.String(), "\n"), "\n")
		if len(lines) != 2 {
			t.Fatalf("%s: got %d lines, want the three calls folded into one:\n%s", b.name, len(lines), loop)
		}
		if want := ": 0 unconstrained; 6 hint outputs: 3 unused"; !strings.HasSuffix(lines[0], want) {
			t.Errorf("%s: summary = %q, want it to end with %q", b.name, lines[0], want)
		}
		// The wire named is the one of the first call.
		if want := body + "in 3 calls (first at wire " + strconv.Itoa(loop.Findings[0].Wire) + ")"; !strings.HasPrefix(lines[1], head) || !strings.HasSuffix(lines[1], want) {
			t.Errorf("%s: folded finding = %q, want %q...%q", b.name, lines[1], head, want)
		}

		used := analyze(t, b.compile, &circuits.UsedHintOutputs{})
		if want := ": 0 unconstrained; 2 hint outputs: 0 unused\n"; !strings.HasSuffix(used.String(), want) {
			t.Errorf("%s: a clean circuit with hints printed %q, want it to end with %q", b.name, used, want)
		}

		single := analyze(t, b.compile, &circuits.HintInputOnly{})
		if want := ": 1 unconstrained; 1 hint output: 0 unused"; !strings.Contains(single.String(), want+"\n") {
			t.Errorf("%s: report = %q, want the summary to end with %q", b.name, single, want)
		}
	}
}

// TestHintLinesFoldByCall builds the findings by hand to pin the folding: calls
// of one hint that leave the same outputs unused share a line, a call that
// leaves a different set gets its own, and lines keep the order of the first
// call they stand for.
func TestHintLinesFoldByCall(t *testing.T) {
	// unused is output number output of a hint call whose outputs start at wire start.
	unused := func(name string, start, output int) gnarkspect.Finding {
		return gnarkspect.Finding{Check: gnarkspect.CheckUnusedHintOutput, Kind: gnarkspect.KindHintOutput, Wire: start + output, Name: name, Output: output}
	}
	r := &gnarkspect.Report{HintsChecked: true, NbHintOutputs: 40, Findings: []gnarkspect.Finding{
		{Check: gnarkspect.CheckUnconstrainedInput, Kind: gnarkspect.KindPublic, Wire: 1, Name: "Nonce"},
		unused("pkg.A", 10, 1), unused("pkg.A", 10, 2), // a call of A drops outputs 1 and 2
		unused("pkg.B", 20, 0),                         // a call of B drops output 0
		unused("pkg.A", 30, 1), unused("pkg.A", 30, 2), // A again, the same two
		unused("pkg.A", 40, 2),               // A again, but only output 2
		unused("", 50, 0), unused("", 51, 0), // two calls side by side, one output each
	}}

	want := strings.Join([]string{
		`gnarkspect: gnark (unknown version), unknown, 0 constraints, 0 public and 0 secret inputs: 1 unconstrained; 40 hint outputs: 8 unused`,
		`unconstrained-input: public input "Nonce" (wire 1) appears in no constraint`,
		`unused-hint-output: outputs 1, 2 of hint "pkg.A" are read by no constraint and no other hint in 2 calls (first at wire 11)`,
		`unused-hint-output: output 0 of hint "pkg.B" is read by no constraint and no other hint (wire 20)`,
		`unused-hint-output: output 2 of hint "pkg.A" is read by no constraint and no other hint (wire 42)`,
		`unused-hint-output: output 0 of hint <unnamed> is read by no constraint and no other hint in 2 calls (first at wire 50)`,
	}, "\n") + "\n"
	if got := r.String(); got != want {
		t.Errorf("report:\n%s\nwant:\n%s", got, want)
	}
}

// TestGnarkOwnHintsAreCountedNotListed: an output that one of gnark's own hints
// leaves unused is a finding like any other, but the report only counts it,
// because nothing in the circuit can be changed about it. Verbose lists it.
func TestGnarkOwnHintsAreCountedNotListed(t *testing.T) {
	const own = `of hint "github.com/consensys/gnark/constraint/solver.InvZeroHint" is read by no constraint and no other hint`

	for _, b := range builders {
		r := analyze(t, b.compile, &circuits.GnarkHintOutputUnused{})
		if got := unusedHints(r); !equal(got, []string{"InvZeroHint#0", "PairHint#1"}) {
			t.Fatalf("%s: unused hint outputs = %v, want [InvZeroHint#0 PairHint#1]", b.name, got)
		}
		if !r.Findings[0].InGnark() || r.Findings[1].InGnark() {
			t.Errorf("%s: InGnark = %v, %v; want true, false", b.name, r.Findings[0].InGnark(), r.Findings[1].InGnark())
		}

		lines := strings.Split(strings.TrimRight(r.String(), "\n"), "\n")
		if len(lines) != 2 {
			t.Fatalf("%s: got %d lines, want a summary and the circuit's own hint:\n%s", b.name, len(lines), r)
		}
		if want := ": 0 unconstrained; 3 hint outputs: 1 unused, 1 unused in gnark's own hints"; !strings.HasSuffix(lines[0], want) {
			t.Errorf("%s: summary = %q, want it to end with %q", b.name, lines[0], want)
		}
		if !strings.Contains(lines[1], `circuits.PairHint"`) {
			t.Errorf("%s: the line listed is %q, want the one about PairHint", b.name, lines[1])
		}

		verbose := strings.Split(strings.TrimRight(r.Verbose(), "\n"), "\n")
		if len(verbose) != 3 || verbose[0] != lines[0] || !strings.Contains(verbose[1], own) || verbose[2] != lines[1] {
			t.Errorf("%s: Verbose printed:\n%s\nwant the same summary, then the line about InvZeroHint, then the one about PairHint", b.name, r.Verbose())
		}
	}

	// An input is never gnark's, whatever it is called.
	input := gnarkspect.Finding{Check: gnarkspect.CheckUnconstrainedInput, Name: "github.com/consensys/gnark/std.X"}
	if input.InGnark() {
		t.Error("an input counts as one of gnark's own hints")
	}
	// gnark-crypto is another module.
	other := gnarkspect.Finding{Check: gnarkspect.CheckUnusedHintOutput, Name: "github.com/consensys/gnark-crypto/ecc.hint"}
	if other.InGnark() {
		t.Error("a hint declared in gnark-crypto counts as one of gnark's own")
	}
}

// TestFindingKey pins the keys Allow takes. They leave the wire out on
// purpose: a list of accepted findings has to survive an edit that moves it.
func TestFindingKey(t *testing.T) {
	cases := []struct {
		f    gnarkspect.Finding
		want string
	}{
		{gnarkspect.Finding{Check: gnarkspect.CheckUnconstrainedInput, Kind: gnarkspect.KindPublic, Wire: 3, Name: "Nonce"}, "unconstrained-input:Nonce"},
		{gnarkspect.Finding{Check: gnarkspect.CheckUnconstrainedInput, Kind: gnarkspect.KindSecret, Wire: 9, Name: "Proof_Path_2"}, "unconstrained-input:Proof_Path_2"},
		{gnarkspect.Finding{Check: gnarkspect.CheckUnusedHintOutput, Kind: gnarkspect.KindHintOutput, Wire: 42, Name: "example.org/zk.divMod", Output: 1}, "unused-hint-output:example.org/zk.divMod#1"},
		{gnarkspect.Finding{Check: gnarkspect.CheckUnconstrainedInput, Wire: 4}, ""},
		{gnarkspect.Finding{Check: gnarkspect.CheckUnusedHintOutput, Wire: 4, Output: 2}, ""},
	}
	for _, tc := range cases {
		if got := tc.f.Key(); got != tc.want {
			t.Errorf("Key(%+v) = %q, want %q", tc.f, got, tc.want)
		}
	}
}

// TestAllow: an accepted finding leaves Findings and Err, stays visible as a
// count, and a key that matches nothing comes back.
func TestAllow(t *testing.T) {
	for _, b := range builders {
		r := analyze(t, b.compile, &circuits.UnconstrainedPublicInput{})
		unmatched := r.Allow("unconstrained-input:Nonce", "unconstrained-input:Gone", "unconstrained-input:Gone")
		if !equal(unmatched, []string{"unconstrained-input:Gone"}) {
			t.Errorf("%s: unmatched = %v, want the key that names no finding, once", b.name, unmatched)
		}
		if len(r.Findings) != 0 || len(r.Allowed) != 1 || r.Allowed[0].Name != "Nonce" {
			t.Errorf("%s: Findings = %v, Allowed = %v; want none, and Nonce", b.name, r.Findings, r.Allowed)
		}
		if err := r.Err(); err != nil {
			t.Errorf("%s: Err() = %v after the only finding was allowed", b.name, err)
		}
		if want := ": 0 unconstrained, 1 allowed; no hints\n"; !strings.HasSuffix(r.String(), want) || strings.Count(r.String(), "\n") != 1 {
			t.Errorf("%s: report = %q, want one line ending with %q", b.name, r, want)
		}

		// The key of a hint output covers every call that drops it.
		loop := analyze(t, b.compile, &circuits.UnusedHintOutputInLoop{})
		key := loop.Findings[0].Key()
		if !strings.HasSuffix(key, "circuits.PairHint#1") {
			t.Fatalf("%s: key = %q, want it to end with circuits.PairHint#1", b.name, key)
		}
		if unmatched := loop.Allow(key); len(unmatched) != 0 {
			t.Errorf("%s: unmatched = %v, want none", b.name, unmatched)
		}
		if len(loop.Findings) != 0 || len(loop.Allowed) != 3 {
			t.Errorf("%s: Findings = %v, Allowed = %v; want none, and the three calls", b.name, loop.Findings, loop.Allowed)
		}
		if want := ": 0 unconstrained; 6 hint outputs: 0 unused, 3 allowed\n"; !strings.HasSuffix(loop.String(), want) {
			t.Errorf("%s: report = %q, want it to end with %q", b.name, loop, want)
		}
		// Nothing is left for the same key to match.
		if unmatched := loop.Allow(key); !equal(unmatched, []string{key}) {
			t.Errorf("%s: a second Allow returned %v, want the key", b.name, unmatched)
		}
	}

	// Only the findings named are set aside, and the others keep their order.
	r := &gnarkspect.Report{HintsChecked: true, NbHintOutputs: 40, Findings: []gnarkspect.Finding{
		{Check: gnarkspect.CheckUnconstrainedInput, Kind: gnarkspect.KindPublic, Wire: 1, Name: "Nonce"},
		{Check: gnarkspect.CheckUnconstrainedInput, Kind: gnarkspect.KindSecret, Wire: 4}, // no name, so no key
		{Check: gnarkspect.CheckUnconstrainedInput, Kind: gnarkspect.KindSecret, Wire: 5, Name: "Salt"},
		{Check: gnarkspect.CheckUnusedHintOutput, Kind: gnarkspect.KindHintOutput, Wire: 11, Name: "pkg.A", Output: 1},
		{Check: gnarkspect.CheckUnusedHintOutput, Kind: gnarkspect.KindHintOutput, Wire: 12, Name: "pkg.A", Output: 2},
		{Check: gnarkspect.CheckUnusedHintOutput, Kind: gnarkspect.KindHintOutput, Wire: 20, Name: "github.com/consensys/gnark/std/math/emulated.mulHint", Output: 0},
	}}
	if unmatched := r.Allow("unconstrained-input:Salt", "unused-hint-output:pkg.A#2", ""); !equal(unmatched, []string{""}) {
		t.Errorf("unmatched = %v, want the empty key: a finding without a name cannot be allowed", unmatched)
	}
	want := strings.Join([]string{
		`gnarkspect: gnark (unknown version), unknown, 0 constraints, 0 public and 0 secret inputs: 2 unconstrained, 1 allowed; 40 hint outputs: 1 unused, 1 allowed, 1 unused in gnark's own hints`,
		`unconstrained-input: public input "Nonce" (wire 1) appears in no constraint`,
		`unconstrained-input: secret input <unnamed> (wire 4) appears in no constraint`,
		`unused-hint-output: output 1 of hint "pkg.A" is read by no constraint and no other hint (wire 11)`,
	}, "\n") + "\n"
	if got := r.String(); got != want {
		t.Errorf("report:\n%s\nwant:\n%s", got, want)
	}
}

// arrays is a circuit with arrays of inputs. It is declared here because no
// circuit of internal/circuits has one. gnark names the elements of an array
// with their index, and the lines of a report are put together by that.
//
// It adds up the first of its rows, and leaves the second row and the path
// alone.
type arrays struct {
	Root frontend.Variable `gnark:",public"`
	Path [3]frontend.Variable
	Rows [2][2]frontend.Variable
}

func (c *arrays) Define(api frontend.API) error {
	api.AssertIsEqual(api.Add(c.Rows[0][0], c.Rows[0][1]), c.Root)
	return nil
}

// TestInputsOfAnArrayShareALine: the elements of an array that are not used
// are one line of the report, which names them with a "*" for the index and
// says how many they are. Every gnark has to name them the way the line is
// made from, on both shapes.
func TestInputsOfAnArrayShareALine(t *testing.T) {
	for _, b := range builders {
		r := analyze(t, b.compile, &arrays{})
		if got := names(r); !equal(got, []string{"Path_0", "Path_1", "Path_2", "Rows_1_0", "Rows_1_1"}) {
			t.Fatalf("%s: unconstrained inputs = %v, want the path and the second row", b.name, got)
		}
		lines := strings.Split(strings.TrimRight(r.String(), "\n"), "\n")
		if len(lines) != 3 {
			t.Fatalf("%s: got %d lines, want a summary and two lines of findings:\n%s", b.name, len(lines), r)
		}
		// The summary counts the inputs, not the lines.
		if want := ", 1 public and 7 secret inputs: 5 unconstrained; no hints"; !strings.HasSuffix(lines[0], want) {
			t.Errorf("%s: summary = %q, want it to end with %q", b.name, lines[0], want)
		}
		if want := `unconstrained-input: 3 secret inputs "Path_*" (first at wire ` + strconv.Itoa(r.Findings[0].Wire) + `) appear in no constraint`; lines[1] != want {
			t.Errorf("%s: line = %q, want %q", b.name, lines[1], want)
		}
		// Only the second row is in the line, and the line says so.
		if want := `unconstrained-input: 2 secret inputs "Rows_1_*" (first at wire ` + strconv.Itoa(r.Findings[3].Wire) + `) appear in no constraint`; lines[2] != want {
			t.Errorf("%s: line = %q, want %q", b.name, lines[2], want)
		}

		// The error puts them together the same way, under the same names.
		wantErr := "5 unconstrained input(s):" +
			"\n\tPath_* (secret, 3 inputs, first at wire " + strconv.Itoa(r.Findings[0].Wire) + ")" +
			"\n\tRows_1_* (secret, 2 inputs, first at wire " + strconv.Itoa(r.Findings[3].Wire) + ")"
		if err := r.Err(); err == nil || err.Error() != wantErr {
			t.Errorf("%s: Err() = %v, want %q", b.name, err, wantErr)
		}

		// A key with a "*" stands for the inputs of such a line. The first row
		// is used, so nothing is left for the key that names it.
		unmatched := r.Allow("unconstrained-input:Path_*", "unconstrained-input:Rows_0_*", "unconstrained-input:Rows_*_1")
		if !equal(unmatched, []string{"unconstrained-input:Rows_0_*"}) {
			t.Errorf("%s: unmatched = %v, want the key of the row that is used", b.name, unmatched)
		}
		if got := names(r); !equal(got, []string{"Rows_1_0"}) || len(r.Allowed) != 4 {
			t.Errorf("%s: Findings = %v, Allowed = %v; want Rows_1_0 left and four accepted", b.name, got, r.Allowed)
		}
		// What is left has a line to itself again, with its own name.
		if want := ": 1 unconstrained, 4 allowed; no hints\n" + r.Findings[0].String() + "\n"; !strings.HasSuffix(r.String(), want) || strings.Contains(r.String(), "*") {
			t.Errorf("%s: report = %q, want it to end with %q", b.name, r, want)
		}
		wantErr = "1 unconstrained input(s):\n\tRows_1_0 (secret, wire " + strconv.Itoa(r.Findings[0].Wire) + ")"
		if err := r.Err(); err == nil || err.Error() != wantErr {
			t.Errorf("%s: Err() = %v, want %q", b.name, err, wantErr)
		}
	}
}

// input is an unconstrained input, for the tests that build findings by hand.
func input(kind gnarkspect.Kind, wire int, name string) gnarkspect.Finding {
	return gnarkspect.Finding{Check: gnarkspect.CheckUnconstrainedInput, Kind: kind, Wire: wire, Name: name}
}

// TestInputLinesFoldByIndex builds the findings by hand to pin which inputs
// share a line and what the line says.
func TestInputLinesFoldByIndex(t *testing.T) {
	const public, secret = gnarkspect.KindPublic, gnarkspect.KindSecret
	r := &gnarkspect.Report{HintsChecked: true, Findings: []gnarkspect.Finding{
		input(public, 1, "Root"),
		input(public, 2, "Keys_0"), // public, and not with the secret ones
		input(secret, 3, "Keys_1"),
		input(secret, 4, "Keys_2"),
		input(secret, 5, "Path_0_Left"), // a line is where the first of its inputs is
		input(secret, 6, "Alone_7"),     // one input keeps its name
		input(secret, 7, "Path_1_Left"),
		input(secret, 8, "Rows_1_0_Limbs_0"), // the index that is the same in all stays
		input(secret, 9, "Rows_1_2_Limbs_0"),
		input(secret, 10, "Rows_1_2_Limbs_3"),
		input(secret, 11, "Path_0_Right"), // another field, another line
		input(secret, 12, "Path_5_Right"),
		input(secret, 13, "x_*_0"), // a "*" that is in the name: left alone
		input(secret, 14, "x_*_1"),
		input(secret, 15, ""), // without a name
		input(secret, 16, ""),
		input(secret, 17, "Round_1"), // a field of that name is taken for an element
		input(secret, 18, "Round_2"),
		input(secret, 19, "A1_x"), // not an index: digits and nothing else are one
		input(secret, 20, "A2_x"),
		{Check: gnarkspect.CheckUnusedHintOutput, Kind: gnarkspect.KindHintOutput, Wire: 31, Name: "pkg.h_1", Output: 1},
		{Check: gnarkspect.CheckUnusedHintOutput, Kind: gnarkspect.KindHintOutput, Wire: 41, Name: "pkg.h_2", Output: 1},
	}, NbHintOutputs: 4}

	want := []string{
		`gnarkspect: gnark (unknown version), unknown, 0 constraints, 0 public and 0 secret inputs: 20 unconstrained; 4 hint outputs: 2 unused`,
		`unconstrained-input: public input "Root" (wire 1) appears in no constraint`,
		`unconstrained-input: public input "Keys_0" (wire 2) appears in no constraint`,
		`unconstrained-input: 2 secret inputs "Keys_*" (first at wire 3) appear in no constraint`,
		`unconstrained-input: 2 secret inputs "Path_*_Left" (first at wire 5) appear in no constraint`,
		`unconstrained-input: secret input "Alone_7" (wire 6) appears in no constraint`,
		`unconstrained-input: 3 secret inputs "Rows_1_*_Limbs_*" (first at wire 8) appear in no constraint`,
		`unconstrained-input: 2 secret inputs "Path_*_Right" (first at wire 11) appear in no constraint`,
		`unconstrained-input: secret input "x_*_0" (wire 13) appears in no constraint`,
		`unconstrained-input: secret input "x_*_1" (wire 14) appears in no constraint`,
		`unconstrained-input: secret input <unnamed> (wire 15) appears in no constraint`,
		`unconstrained-input: secret input <unnamed> (wire 16) appears in no constraint`,
		`unconstrained-input: 2 secret inputs "Round_*" (first at wire 17) appear in no constraint`,
		`unconstrained-input: secret input "A1_x" (wire 19) appears in no constraint`,
		`unconstrained-input: secret input "A2_x" (wire 20) appears in no constraint`,
		// The name of a hint is the name of a function, which has no index.
		`unused-hint-output: output 1 of hint "pkg.h_1" is read by no constraint and no other hint (wire 31)`,
		`unused-hint-output: output 1 of hint "pkg.h_2" is read by no constraint and no other hint (wire 41)`,
	}
	if got := r.String(); got != strings.Join(want, "\n")+"\n" {
		t.Errorf("report:\n%s\nwant:\n%s", got, strings.Join(want, "\n"))
	}

	// Lines has the same lines, each with the findings it is about. Every
	// finding is on one line, and the findings of a line are in wire order.
	lines := r.Lines()
	if len(lines) != len(want)-1 {
		t.Fatalf("Lines() has %d lines, want %d", len(lines), len(want)-1)
	}
	wires := [][]int{{1}, {2}, {3, 4}, {5, 7}, {6}, {8, 9, 10}, {11, 12}, {13}, {14}, {15}, {16}, {17, 18}, {19}, {20}, {31}, {41}}
	for i, l := range lines {
		var got []int
		for _, f := range l.Findings {
			got = append(got, f.Wire)
		}
		if l.Text != want[i+1] || len(got) != len(wires[i]) {
			t.Errorf("line %d = %q with the findings at wires %v, want %q with %v", i, l.Text, got, want[i+1], wires[i])
			continue
		}
		for j := range got {
			if got[j] != wires[i][j] {
				t.Errorf("line %d has the findings at wires %v, want %v", i, got, wires[i])
				break
			}
		}
	}
}

// TestLinesHaveGnarkOwnHints: Lines is what Verbose prints. The lines about
// gnark's own hints are among them, for the caller to leave out as String
// does, and the calls of a hint that share a line are all in its findings.
func TestLinesHaveGnarkOwnHints(t *testing.T) {
	unused := func(name string, start, output int) gnarkspect.Finding {
		return gnarkspect.Finding{Check: gnarkspect.CheckUnusedHintOutput, Kind: gnarkspect.KindHintOutput, Wire: start + output, Name: name, Output: output}
	}
	const own = "github.com/consensys/gnark/std/math/emulated.mulHint"
	r := &gnarkspect.Report{HintsChecked: true, NbHintOutputs: 40, Findings: []gnarkspect.Finding{
		input(gnarkspect.KindSecret, 1, "Path_0"),
		input(gnarkspect.KindSecret, 2, "Path_1"),
		unused("pkg.A", 10, 1), unused("pkg.A", 10, 2),
		unused(own, 20, 1),
		unused("pkg.A", 30, 1), unused("pkg.A", 30, 2),
		unused(own, 40, 1),
	}}
	var text, listed []string
	total := 0
	for _, l := range r.Lines() {
		if len(l.Findings) == 0 {
			t.Fatalf("the line %q has no findings", l.Text)
		}
		total += len(l.Findings)
		text = append(text, l.Text)
		if !l.Findings[0].InGnark() {
			listed = append(listed, l.Text)
		}
	}
	if total != len(r.Findings) {
		t.Errorf("the lines have %d findings, the report %d", total, len(r.Findings))
	}
	summary := strings.SplitN(r.String(), "\n", 2)[0]
	if got, want := summary+"\n"+strings.Join(text, "\n")+"\n", r.Verbose(); got != want {
		t.Errorf("the summary and the lines:\n%s\nVerbose:\n%s", got, want)
	}
	if got, want := summary+"\n"+strings.Join(listed, "\n")+"\n", r.String(); got != want {
		t.Errorf("the summary and the lines that are not about gnark's own hints:\n%s\nString:\n%s", got, want)
	}
	want := []string{
		`unconstrained-input: 2 secret inputs "Path_*" (first at wire 1) appear in no constraint`,
		`unused-hint-output: outputs 1, 2 of hint "pkg.A" are read by no constraint and no other hint in 2 calls (first at wire 11)`,
		`unused-hint-output: output 1 of hint "` + own + `" is read by no constraint and no other hint in 2 calls (first at wire 21)`,
	}
	if !equal(text, want) {
		t.Errorf("lines:\n%s\nwant:\n%s", strings.Join(text, "\n"), strings.Join(want, "\n"))
	}
	if lines := r.Lines(); len(lines) == 3 && (len(lines[1].Findings) != 4 || len(lines[2].Findings) != 2) {
		t.Errorf("the lines about hints have %d and %d findings, want the 4 of the two calls of pkg.A and the 2 of gnark's hint", len(lines[1].Findings), len(lines[2].Findings))
	}
}

// TestAllowKeysWithAnyIndex pins what a key with a "*" stands for: the inputs
// that have an index where the key has the "*", and are the same everywhere
// else.
func TestAllowKeysWithAnyIndex(t *testing.T) {
	const secret = gnarkspect.KindSecret
	findings := []gnarkspect.Finding{
		input(secret, 1, "Path_0"),
		input(secret, 2, "Path_1"),
		input(secret, 3, "Path_10"),
		input(secret, 4, "Path_0_Left"),
		input(secret, 5, "Path_x"),
		input(secret, 6, "Rows_0_1"),
		input(secret, 7, "Rows_1_0"),
		input(secret, 8, "Rows_1_1"),
		input(secret, 9, "x_*_0"), // named so by the tag of its field
		input(secret, 10, "x_3_0"),
		input(secret, 11, "0_Top"),
		input(secret, 12, ""),
		{Check: gnarkspect.CheckUnusedHintOutput, Kind: gnarkspect.KindHintOutput, Wire: 21, Name: "pkg.h_1", Output: 1},
		{Check: gnarkspect.CheckUnusedHintOutput, Kind: gnarkspect.KindHintOutput, Wire: 22, Name: "pkg.h_1", Output: 2},
	}
	const in, hint = gnarkspect.CheckUnconstrainedInput + ":", gnarkspect.CheckUnusedHintOutput + ":"
	cases := []struct {
		name      string
		keys      []string
		allowed   []int // wires
		unmatched []string
	}{
		{"an index of any length", []string{in + "Path_*"}, []int{1, 2, 3}, nil},
		{"the index named, and the others left", []string{in + "Rows_1_*"}, []int{7, 8}, nil},
		{"any index in two places", []string{in + "Rows_*_*"}, []int{6, 7, 8}, nil},
		{"any index in the first place alone", []string{in + "Rows_*_1"}, []int{6, 8}, nil},
		{"an index at the start of the name", []string{in + "*_Top"}, []int{11}, nil},
		{"what is no index is not matched", []string{in + "Path_*_Left", in + "*_x", in + "Path_*_*"}, []int{4}, []string{in + "*_x", in + "Path_*_*"}},
		{"a \"*\" beside something else is not one", []string{in + "Path_1*", in + "Pa*_0", in + "*"}, nil, []string{in + "Path_1*", in + "Pa*_0", in + "*"}},
		{"another check", []string{"other-check:Path_*", "Path_*"}, nil, []string{"other-check:Path_*", "Path_*"}},
		// Both keys stand for Path_1, and neither comes back.
		{"a finding under two keys", []string{in + "Path_1", in + "Path_*", in + "Path_*"}, []int{1, 2, 3}, nil},
		{"a key given twice comes back once", []string{in + "Gone_*", in + "Gone_*"}, nil, []string{in + "Gone_*"}},
		// The key is that of the input with the "*" in its name, and stands
		// for the input with an index there as well.
		{"a \"*\" that is in a name", []string{in + "x_*_0"}, []int{9, 10}, nil},
		{"the output of a hint stays part of the key", []string{hint + "pkg.h_*#1", hint + "pkg.h_*#3", hint + "pkg.h_*"}, []int{21}, []string{hint + "pkg.h_*#3", hint + "pkg.h_*"}},
	}
	for _, tc := range cases {
		r := &gnarkspect.Report{Findings: append([]gnarkspect.Finding(nil), findings...)}
		unmatched := r.Allow(tc.keys...)
		if !equal(unmatched, tc.unmatched) {
			t.Errorf("%s: unmatched = %q, want %q", tc.name, unmatched, tc.unmatched)
		}
		var got []int
		for _, f := range r.Allowed {
			got = append(got, f.Wire)
		}
		ok := len(got) == len(tc.allowed) && len(r.Findings)+len(r.Allowed) == len(findings)
		for i := 0; ok && i < len(got); i++ {
			ok = got[i] == tc.allowed[i]
		}
		if !ok {
			t.Errorf("%s: allowed the findings at wires %v and left %d, want %v and %d", tc.name, got, len(r.Findings), tc.allowed, len(findings)-len(tc.allowed))
		}
	}
}

// opaque is a compiled system behind a type that is not laid out the way gnark
// lays one out. Its constraints can be walked; its instructions cannot be
// reached.
type opaque struct {
	inner constraint.ConstraintSystem
}

func (o opaque) GetNbPublicVariables() int              { return o.inner.GetNbPublicVariables() }
func (o opaque) GetNbSecretVariables() int              { return o.inner.GetNbSecretVariables() }
func (o opaque) GetNbInternalVariables() int            { return o.inner.GetNbInternalVariables() }
func (o opaque) GetNbConstraints() int                  { return o.inner.GetNbConstraints() }
func (o opaque) VariableToString(id int) string         { return o.inner.VariableToString(id) }
func (o opaque) GetCommitments() constraint.Commitments { return o.inner.GetCommitments() }
func (o opaque) GetR1CIterator() constraint.R1CIterator {
	return o.inner.(interface {
		GetR1CIterator() constraint.R1CIterator
	}).GetR1CIterator()
}

// TestHintsNotCheckedIsSaid: when the hints cannot be read, the inputs are
// still checked, no hint is reported, and the report says so. Printing "0
// unused" there would read as a clean result.
func TestHintsNotCheckedIsSaid(t *testing.T) {
	ccs, err := circuits.CompileR1CS(&circuits.UnusedHintOutput{})
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	if direct := analyze(t, circuits.CompileR1CS, &circuits.UnusedHintOutput{}); len(unusedHints(direct)) != 1 {
		t.Fatalf("the circuit has no unused hint output to hide: %v", direct.Findings)
	}

	r, err := gnarkspect.Analyze(opaque{ccs})
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if r.HintsChecked || r.NbHintOutputs != 0 || len(r.Findings) != 0 {
		t.Errorf("HintsChecked=%v NbHintOutputs=%d Findings=%v, want false, 0 and none", r.HintsChecked, r.NbHintOutputs, r.Findings)
	}
	if want := ": 0 unconstrained; hints not checked\n"; !strings.HasSuffix(r.String(), want) {
		t.Errorf("report = %q, want it to end with %q", r, want)
	}

	// The input check does not depend on reaching the hints.
	ccs, err = circuits.CompileR1CS(&circuits.UnconstrainedPublicInput{})
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	r, err = gnarkspect.Analyze(opaque{ccs})
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if got := names(r); !equal(got, []string{"Nonce"}) {
		t.Errorf("unconstrained inputs = %v, want [Nonce]", got)
	}
}

// TestErrIgnoresHintOutputs: Err stands in for gnark's compile error, which is
// about inputs. A report holding only hint findings must not turn into one.
func TestErrIgnoresHintOutputs(t *testing.T) {
	r := &gnarkspect.Report{HintsChecked: true, NbHintOutputs: 2, Findings: []gnarkspect.Finding{
		{Check: gnarkspect.CheckUnusedHintOutput, Kind: gnarkspect.KindHintOutput, Wire: 7, Name: "pkg.Hint", Output: 1},
	}}
	if err := r.Err(); err != nil {
		t.Errorf("Err() = %v, want nil", err)
	}

	r.Findings = append(r.Findings, gnarkspect.Finding{Check: gnarkspect.CheckUnconstrainedInput, Kind: gnarkspect.KindPublic, Wire: 1, Name: "Nonce"})
	want := "1 unconstrained input(s):\n\tNonce (public, wire 1)"
	if err := r.Err(); err == nil || err.Error() != want {
		t.Errorf("Err() = %v, want %q", err, want)
	}
}

// TestErrFoldsByIndex: the error is what a failing test prints, so the inputs
// that share a line of the report share a line of the error, each such line at
// the place of its first input. An input with a line to itself is written as
// it always was, and the first line still counts inputs.
func TestErrFoldsByIndex(t *testing.T) {
	r := &gnarkspect.Report{HintsChecked: true, NbHintOutputs: 2, Findings: []gnarkspect.Finding{
		input(gnarkspect.KindPublic, 1, "Nonce"),
		// Of two kinds, so not of one line.
		input(gnarkspect.KindPublic, 2, "Pub_0"),
		input(gnarkspect.KindSecret, 3, "Pub_1"),
		input(gnarkspect.KindSecret, 4, "Rows_1_0"),
		input(gnarkspect.KindSecret, 5, "Rows_1_1"),
		{Check: gnarkspect.CheckUnconstrainedInput, Kind: gnarkspect.KindSecret, Wire: 6},
		{Check: gnarkspect.CheckUnusedHintOutput, Kind: gnarkspect.KindHintOutput, Wire: 9, Name: "pkg.Hint", Output: 1},
		input(gnarkspect.KindSecret, 10, "Path_0"),
		input(gnarkspect.KindSecret, 12, "Path_2"),
		input(gnarkspect.KindSecret, 15, "Path_5"),
		// Far from the rest of its row, and on their line all the same.
		input(gnarkspect.KindSecret, 20, "Rows_1_3"),
	}}

	want := "10 unconstrained input(s):" +
		"\n\tNonce (public, wire 1)" +
		"\n\tPub_0 (public, wire 2)" +
		"\n\tPub_1 (secret, wire 3)" +
		"\n\tRows_1_* (secret, 3 inputs, first at wire 4)" +
		"\n\t<unnamed> (secret, wire 6)" +
		"\n\tPath_* (secret, 3 inputs, first at wire 10)"
	if err := r.Err(); err == nil || err.Error() != want {
		t.Errorf("Err() = %v, want %q", err, want)
	}
}

// TestUnnamedInputIsPrintedTheSameWay: an input the system has no name for must
// not come out as an empty string in one output and a placeholder in the other.
func TestUnnamedInputIsPrintedTheSameWay(t *testing.T) {
	r := &gnarkspect.Report{Findings: []gnarkspect.Finding{
		{Check: gnarkspect.CheckUnconstrainedInput, Kind: gnarkspect.KindSecret, Wire: 4},
		{Check: gnarkspect.CheckUnconstrainedInput, Kind: gnarkspect.KindPublic, Wire: 1, Name: "Nonce"},
	}}

	want := "2 unconstrained input(s):\n\t<unnamed> (secret, wire 4)\n\tNonce (public, wire 1)"
	if got := r.Err().Error(); got != want {
		t.Errorf("Err() = %q, want %q", got, want)
	}
	if want := "unconstrained-input: secret input <unnamed> (wire 4) appears in no constraint"; r.Findings[0].String() != want {
		t.Errorf("Finding.String() = %q, want %q", r.Findings[0], want)
	}
}

// unknownSystem is not a gnark constraint system: its commitments say nothing
// about its shape.
type unknownSystem struct{}

func (unknownSystem) GetNbPublicVariables() int              { return 1 }
func (unknownSystem) GetNbSecretVariables() int              { return 1 }
func (unknownSystem) GetNbInternalVariables() int            { return 0 }
func (unknownSystem) GetNbConstraints() int                  { return 0 }
func (unknownSystem) VariableToString(int) string            { return "x" }
func (unknownSystem) GetCommitments() constraint.Commitments { return nil }

// TestUnknownSystemIsAnError: a system that cannot be walked must not come back
// as a report. An empty report would read as "nothing unconstrained".
func TestUnknownSystemIsAnError(t *testing.T) {
	r, err := gnarkspect.Analyze(unknownSystem{})
	if err == nil {
		t.Fatalf("Analyze returned %v and no error", r)
	}
	if r != nil {
		t.Errorf("Analyze returned a report alongside the error: %v", r)
	}
}

// TestGnarkVersion checks that the version in the report is the one the test
// binary was really built against. scripts/test-gnark-versions.sh sets
// GNARKSPECT_WANT_GNARK so that a run meant for one release cannot silently
// test another.
func TestGnarkVersion(t *testing.T) {
	got := gnarkspect.GnarkVersion()
	if !strings.HasPrefix(got, "v") {
		t.Fatalf("GnarkVersion() = %q, want a module version", got)
	}
	t.Logf("built against gnark %s", got)
	if want := os.Getenv("GNARKSPECT_WANT_GNARK"); want != "" && got != want {
		t.Fatalf("built against gnark %s, but this run is meant to test %s", got, want)
	}
	if r := analyze(t, builders[0].compile, &circuits.FullyConstrained{}); r.Gnark != got {
		t.Errorf("Report.Gnark = %q, want %q", r.Gnark, got)
	}
}
