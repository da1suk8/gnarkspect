package example

import (
	"fmt"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/consensys/gnark/frontend/cs/scs"
	"github.com/da1suk8/gnarkspect/analysis"
)

// pinnedGnark is the gnark release this module's go.mod requires. Adding
// gnarkspect to the module must not move it.
const pinnedGnark = "v0.10.0"

// TestGnarkspect compiles each circuit with this module's own gnark and prints
// what gnarkspect reports. Run it with -v to see the reports.
//
// In somebody else's module the loop and the assertions are not needed: compile
// the circuit the way that project does, call analysis.Analyze, print the
// report.
func TestGnarkspect(t *testing.T) {
	// The builders are passed straight to frontend.Compile rather than stored
	// in a variable first: from gnark v0.13 on they are generic functions, and
	// an argument position is where Go infers their type argument.
	builders := []struct {
		name    string
		compile func(frontend.Circuit) (constraint.ConstraintSystem, error)
	}{
		{"groth16", func(c frontend.Circuit) (constraint.ConstraintSystem, error) {
			return frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, c)
		}},
		{"plonk", func(c frontend.Circuit) (constraint.ConstraintSystem, error) {
			return frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, c)
		}},
	}
	circuits := []struct {
		circuit frontend.Circuit
		want    []string // names of the inputs expected to be reported
	}{
		{&AllInputsUsed{}, nil},
		{&OneInputUnused{}, []string{"Nonce"}},
	}

	for _, b := range builders {
		for _, c := range circuits {
			ccs, err := b.compile(c.circuit)
			if err != nil {
				t.Fatalf("%T (%s): compile: %v", c.circuit, b.name, err)
			}
			report, err := analysis.Analyze(ccs)
			if err != nil {
				t.Fatalf("%T (%s): %v", c.circuit, b.name, err)
			}
			fmt.Printf("%T (%s)\n%s", c.circuit, b.name, report)

			if report.Gnark != pinnedGnark {
				t.Errorf("%T (%s): compiled with gnark %s, but this module pins %s",
					c.circuit, b.name, report.Gnark, pinnedGnark)
			}
			var got []string
			for _, f := range report.Findings {
				if f.Kind != analysis.KindPublic {
					t.Errorf("%T (%s): %s reported as %s, want public", c.circuit, b.name, f.Name, f.Kind)
				}
				got = append(got, f.Name)
			}
			if fmt.Sprint(got) != fmt.Sprint(c.want) {
				t.Errorf("%T (%s): reported %v, want %v", c.circuit, b.name, got, c.want)
			}
		}
	}
}
