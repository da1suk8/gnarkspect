package analysis_test

import (
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/consensys/gnark/frontend/cs/scs"
	"github.com/da1suk8/gnarkspect/analysis"
	"github.com/da1suk8/gnarkspect/internal/circuits"
)

// builders covers both constraint shapes. gnark PR #1667 was closed for
// handling only R1CS, so every case below runs against both.
var builders = []struct {
	name    string
	compile func(frontend.Circuit) (constraint.ConstraintSystem, error)
	shape   analysis.Shape
}{
	{"R1CS", func(c frontend.Circuit) (constraint.ConstraintSystem, error) {
		return frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, c)
	}, analysis.ShapeR1CS},
	{"SparseR1CS", func(c frontend.Circuit) (constraint.ConstraintSystem, error) {
		return frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, c)
	}, analysis.ShapeSparseR1CS},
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
	}

	for _, b := range builders {
		for _, tc := range cases {
			t.Run(b.name+"/"+tc.name, func(t *testing.T) {
				ccs, err := b.compile(tc.circuit)
				if err != nil {
					t.Fatalf("compile: %v", err)
				}
				r := analysis.Analyze(ccs)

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

// TestPublicCountExcludesTheConstantWire pins the difference the two builders
// have over wire 0. The same circuit declares three public inputs either way,
// even though GetNbPublicVariables does not agree.
func TestPublicCountExcludesTheConstantWire(t *testing.T) {
	for _, b := range builders {
		t.Run(b.name, func(t *testing.T) {
			ccs, err := b.compile(&circuits.UnconstrainedPublicInput{})
			if err != nil {
				t.Fatalf("compile: %v", err)
			}
			r := analysis.Analyze(ccs)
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
	ccs, err := frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, &circuits.NoConstraints{})
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	if got, want := ccs.VariableToString(0), "A"; got != want {
		t.Fatalf("wire 0 = %q, want %q; this test no longer covers what it claims", got, want)
	}
	if got := names(analysis.Analyze(ccs)); !equal(got, []string{"A", "B"}) {
		t.Errorf("findings = %v, want [A B]", got)
	}
}

// TestNoConstraintsReportsEveryInput covers the case where the constraint walk
// cannot infer the shape, so the wire-0 rule falls back to the reserved name.
func TestNoConstraintsReportsEveryInput(t *testing.T) {
	for _, b := range builders {
		t.Run(b.name, func(t *testing.T) {
			ccs, err := b.compile(&circuits.NoConstraints{})
			if err != nil {
				t.Fatalf("compile: %v", err)
			}
			r := analysis.Analyze(ccs)
			if r.Shape != analysis.ShapeUnknown {
				t.Errorf("Shape = %v, want unknown", r.Shape)
			}
			if got := names(r); !equal(got, []string{"A", "B"}) {
				t.Errorf("findings = %v, want [A B]", got)
			}
		})
	}
}
