package gnarkspect_test

import (
	"bytes"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/backend/plonk"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"
	"github.com/da1suk8/gnarkspect"
	"github.com/da1suk8/gnarkspect/internal/circuits"
)

// TestAnalyzeLoadedSystem covers a system that was written out and read back by
// the same gnark, which is how a project that ships prebuilt circuits has them.
// Everything Analyze relies on has to survive the trip: the commitment
// container that gives the shape away, the committed wires, the input names,
// and the hint instructions with the names of their functions.
func TestAnalyzeLoadedSystem(t *testing.T) {
	cases := []frontend.Circuit{
		&circuits.UnconstrainedPublicInput{},
		&circuits.UnconstrainedSecretInput{},
		&circuits.FullyConstrained{},
		&circuits.CommittedInput{},
		&circuits.CommittedPublicInput{},
		&circuits.DiscardedCommitment{},
		&circuits.ChainedCommitments{},
		&circuits.NoConstraints{},
		&circuits.UnusedHintOutput{},
		&circuits.UnusedHintOutputInLoop{},
		&circuits.ChainedHints{},
		&circuits.CommittedHintOutput{},
	}
	for _, b := range builders {
		for _, circuit := range cases {
			compiled, err := b.compile(circuit)
			if err != nil {
				t.Fatalf("%s %T: compile: %v", b.name, circuit, err)
			}
			want, err := gnarkspect.Analyze(compiled)
			if err != nil {
				t.Fatalf("%s %T: Analyze: %v", b.name, circuit, err)
			}

			var buf bytes.Buffer
			if _, err := compiled.WriteTo(&buf); err != nil {
				t.Fatalf("%s %T: WriteTo: %v", b.name, circuit, err)
			}
			var loaded constraint.ConstraintSystem
			if b.shape == gnarkspect.ShapeR1CS {
				loaded = groth16.NewCS(ecc.BN254)
			} else {
				loaded = plonk.NewCS(ecc.BN254)
			}
			if _, err := loaded.ReadFrom(&buf); err != nil {
				t.Fatalf("%s %T: ReadFrom: %v", b.name, circuit, err)
			}

			got, err := gnarkspect.Analyze(loaded)
			if err != nil {
				t.Fatalf("%s %T: Analyze after loading: %v", b.name, circuit, err)
			}
			if got.String() != want.String() {
				t.Errorf("%s %T: report changed after loading\nbefore:\n%safter:\n%s", b.name, circuit, want, got)
			}
		}
	}
}
