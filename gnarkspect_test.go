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
		// The three rules below are where a naive walk and upstream's
		// CheckUnconstrainedWires could disagree.
		{"hint input is not a constraint", &circuits.HintInputOnly{}, []string{"Unused"}, nil},
		{"constrained through a decomposition", &circuits.Decomposed{}, nil, nil},
		{"committed input is constrained", &circuits.CommittedInput{}, nil, nil},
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

// TestCommittedInputIsOnlyInTheCommitment guards the commitment case against
// passing for the wrong reason. In R1CS no constraint mentions Salt; it is the
// commitment rule alone that clears it. If gnark started emitting a constraint
// for committed wires, TestAnalyze would keep passing without that rule.
func TestCommittedInputIsOnlyInTheCommitment(t *testing.T) {
	ccs, err := circuits.CompileR1CS(&circuits.CommittedInput{})
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	salt := -1
	for w := 0; w < ccs.GetNbPublicVariables()+ccs.GetNbSecretVariables(); w++ {
		if ccs.VariableToString(w) == "Salt" {
			salt = w
		}
	}
	if salt < 0 {
		t.Fatal("no input named Salt")
	}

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
				if !term.IsConstant() && term.WireID() == salt && term.CoeffID() != constraint.CoeffIdZero {
					t.Fatal("a constraint mentions Salt; this test no longer covers the commitment rule")
				}
			}
		}
	}

	committed := false
	for _, c := range ccs.GetCommitments().(constraint.Groth16Commitments) {
		for _, w := range c.PrivateCommitted {
			committed = committed || w == salt
		}
	}
	if !committed {
		t.Fatal("Salt is not listed in a Groth16 commitment")
	}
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
