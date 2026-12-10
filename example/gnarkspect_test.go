package example

import (
	"fmt"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/consensys/gnark/frontend/cs/scs"
	"github.com/da1suk8/gnarkspect"
)

// pinnedGnark is the gnark release this module's go.mod requires. Adding
// gnarkspect to the module must not move it.
const pinnedGnark = "v0.10.0"

// TestGnarkspect compiles each circuit with this module's own gnark and prints
// what gnarkspect reports. Run it with -v to see the reports.
//
// In somebody else's module the loop and the assertions are not needed: compile
// the circuit the way that project does, call gnarkspect.Analyze, print the
// report.
func TestGnarkspect(t *testing.T) {
	// The builders are passed straight to frontend.Compile rather than stored
	// in a variable first: from gnark v0.13 on they are generic functions, and
	// an argument position is where Go infers their type argument.
	//
	// IgnoreUnconstrainedInputs is for a gnark that checks for unconstrained
	// inputs itself: there Compile would fail on OneInputUnused and leave no
	// system to report on. On a gnark without the check it changes nothing.
	builders := []struct {
		name    string
		compile func(frontend.Circuit) (constraint.ConstraintSystem, error)
	}{
		{"groth16", func(c frontend.Circuit) (constraint.ConstraintSystem, error) {
			return frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, c, frontend.IgnoreUnconstrainedInputs())
		}},
		{"plonk", func(c frontend.Circuit) (constraint.ConstraintSystem, error) {
			return frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, c, frontend.IgnoreUnconstrainedInputs())
		}},
	}
	circuits := []struct {
		circuit frontend.Circuit
		inputs  []string // names of the inputs expected to be reported
		hints   int      // number of hint outputs expected to be reported
	}{
		{&AllInputsUsed{}, nil, 0},
		{&OneInputUnused{}, []string{"Nonce"}, 0},
		{&OneHintOutputUnused{}, nil, 1},
		// What is wrong with it is not in the compiled system; see
		// GnarkspectWitnesses in circuits_test.go.
		{&RemainderNotBounded{}, nil, 0},
		{GnarkspectCircuits()["SliceOfInputs"], nil, 0},
	}

	for _, b := range builders {
		for _, c := range circuits {
			ccs, err := b.compile(c.circuit)
			if err != nil {
				t.Fatalf("%T (%s): compile: %v", c.circuit, b.name, err)
			}
			report, err := gnarkspect.Analyze(ccs)
			if err != nil {
				t.Fatalf("%T (%s): %v", c.circuit, b.name, err)
			}
			fmt.Printf("%T (%s)\n%s", c.circuit, b.name, report)

			if report.Gnark != pinnedGnark {
				t.Errorf("%T (%s): compiled with gnark %s, but this module pins %s",
					c.circuit, b.name, report.Gnark, pinnedGnark)
			}
			if !report.HintsChecked {
				t.Errorf("%T (%s): the hints were not checked", c.circuit, b.name)
			}
			var (
				inputs []string
				hints  int
			)
			for _, f := range report.Findings {
				switch f.Check {
				case gnarkspect.CheckUnconstrainedInput:
					if f.Kind != gnarkspect.KindPublic {
						t.Errorf("%T (%s): %s reported as %s, want public", c.circuit, b.name, f.Name, f.Kind)
					}
					inputs = append(inputs, f.Name)
				case gnarkspect.CheckUnusedHintOutput:
					if f.Output != 1 {
						t.Errorf("%T (%s): output %d of the hint reported, want the remainder, output 1", c.circuit, b.name, f.Output)
					}
					hints++
				}
			}
			if fmt.Sprint(inputs) != fmt.Sprint(c.inputs) {
				t.Errorf("%T (%s): reported inputs %v, want %v", c.circuit, b.name, inputs, c.inputs)
			}
			if hints != c.hints {
				t.Errorf("%T (%s): reported %d hint outputs, want %d", c.circuit, b.name, hints, c.hints)
			}
			// Err is what a test in somebody else's module fails on. It is
			// about inputs only.
			if (report.Err() != nil) != (len(c.inputs) > 0) {
				t.Errorf("%T (%s): Err() = %v", c.circuit, b.name, report.Err())
			}
		}
	}
}
