package analysis_test

import (
	"os"
	"strings"
	"testing"

	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"
	"github.com/da1suk8/gnarkspect/analysis"
	"github.com/da1suk8/gnarkspect/internal/circuits"
)

// This file is compiled against every supported gnark release by
// scripts/test-gnark-versions.sh, so it sticks to the API they all share.

// builders covers both constraint shapes. gnark PR #1667 was closed for
// handling only R1CS, so every case below runs against both.
var builders = []struct {
	name    string
	compile func(frontend.Circuit) (constraint.ConstraintSystem, error)
	shape   analysis.Shape
}{
	{"R1CS", circuits.CompileR1CS, analysis.ShapeR1CS},
	{"SparseR1CS", circuits.CompileSparseR1CS, analysis.ShapeSparseR1CS},
}

func analyze(t *testing.T, compile func(frontend.Circuit) (constraint.ConstraintSystem, error), c frontend.Circuit) *analysis.Report {
	t.Helper()
	ccs, err := compile(c)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	r, err := analysis.Analyze(ccs)
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	return r
}

// names returns the reported input names, so assertions do not depend on wire
// numbering, which differs between the two shapes.
func names(r *analysis.Report) []string {
	out := make([]string, 0, len(r.Findings))
	for _, f := range r.Findings {
		out = append(out, f.Name)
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
		want    []string
	}{
		{"unconstrained public input", &circuits.UnconstrainedPublicInput{}, []string{"Nonce"}},
		{"unconstrained secret input", &circuits.UnconstrainedSecretInput{}, []string{"Unused"}},
		{"fully constrained", &circuits.FullyConstrained{}, nil},
		{"one added constraint is enough", &circuits.ConstrainedPublicInput{}, nil},
		// The three rules below are where a naive walk and upstream's
		// CheckUnconstrainedWires could disagree.
		{"hint input is not a constraint", &circuits.HintInputOnly{}, []string{"Unused"}},
		{"constrained through a decomposition", &circuits.Decomposed{}, nil},
		{"committed input is constrained", &circuits.CommittedInput{}, nil},
	}

	for _, b := range builders {
		for _, tc := range cases {
			b, tc := b, tc
			t.Run(b.name+"/"+tc.name, func(t *testing.T) {
				r := analyze(t, b.compile, tc.circuit)

				if r.Shape != b.shape {
					t.Errorf("Shape = %v, want %v", r.Shape, b.shape)
				}
				if got := names(r); !equal(got, tc.want) {
					t.Errorf("findings = %v, want %v", got, tc.want)
				}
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
		want    analysis.Kind
	}{
		{&circuits.UnconstrainedPublicInput{}, analysis.KindPublic},
		{&circuits.UnconstrainedSecretInput{}, analysis.KindSecret},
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
			r, err := analysis.Analyze(ccs)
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
	r, err := analysis.Analyze(ccs)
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
	if want := "R1CS, 4 constraints, 3 public and 1 secret inputs: 1 unconstrained"; !strings.HasSuffix(lines[0], want) {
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

// TestUnnamedInputIsPrintedTheSameWay: an input the system has no name for must
// not come out as an empty string in one output and a placeholder in the other.
func TestUnnamedInputIsPrintedTheSameWay(t *testing.T) {
	r := &analysis.Report{Findings: []analysis.Finding{
		{Check: analysis.CheckUnconstrainedInput, Kind: analysis.KindSecret, Wire: 4},
		{Check: analysis.CheckUnconstrainedInput, Kind: analysis.KindPublic, Wire: 1, Name: "Nonce"},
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
	r, err := analysis.Analyze(unknownSystem{})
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
	got := analysis.GnarkVersion()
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
