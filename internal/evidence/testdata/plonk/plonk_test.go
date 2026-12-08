// Package plonkevidence shows what PLONK does with a public input that appears
// in no constraint. It goes with internal/evidence, which shows what Groth16
// does: there a proof verifies against every value of such an input, here only
// against the value the proof was made with.
//
// It is not a package of this module. gnark v0.10.0 changed how a PLONK setup
// is written: the SRS comes from another package, and plonk.Setup takes one
// more argument. No source file compiles on both sides of that, so the setup
// is written twice, in v0.9/setup.go and in v0.10/setup.go.
// scripts/test-gnark-versions.sh copies this file and the one of the two that
// fits into a throwaway module for each gnark release, and runs the test
// there. The directory is under testdata so that `go test ./...` passes it
// over.
package plonkevidence

import (
	"fmt"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/plonk"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/scs"
)

// unconstrainedPublicInput is UnconstrainedPublicInput of internal/circuits,
// which a package outside the module cannot import. Preimage is secret, Square
// and Cube are constrained to it, and Nonce appears in no constraint.
type unconstrainedPublicInput struct {
	Square   frontend.Variable `gnark:",public"`
	Cube     frontend.Variable `gnark:",public"`
	Nonce    frontend.Variable `gnark:",public"`
	Preimage frontend.Variable `gnark:",secret"`
}

func (c *unconstrainedPublicInput) Define(api frontend.API) error {
	square := api.Mul(c.Preimage, c.Preimage)
	api.AssertIsEqual(square, c.Square)
	api.AssertIsEqual(api.Mul(square, c.Preimage), c.Cube)
	return nil
}

// The honest assignment, the one internal/evidence uses.
const (
	preimage = 3
	square   = preimage * preimage
	cube     = square * preimage
	nonce    = 111
)

// TestUnconstrainedPublicInputIsFixedByTheProof is what the README says about
// PLONK, in two halves.
//
// The verifier computes PI(ζ) from all the public inputs and uses it in the
// equation it checks, so Nonce reaches the check though no constraint mentions
// it: a proof made with one nonce is rejected for every other. Groth16 accepts
// them all.
//
// The circuit still says nothing about the nonce. A proof can be made with any
// value of it, which is what gnarkspect reports on both systems.
//
// The tampered-Square case is the control, as it is in internal/evidence.
func TestUnconstrainedPublicInputIsFixedByTheProof(t *testing.T) {
	// A gnark that checks for unconstrained inputs itself would refuse this
	// circuit; the option turns that check off.
	ccs, err := frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, &unconstrainedPublicInput{}, frontend.IgnoreUnconstrainedInputs())
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	t.Logf("constraints=%d public=%d secret=%d",
		ccs.GetNbConstraints(), ccs.GetNbPublicVariables(), ccs.GetNbSecretVariables())

	pk, vk, err := setup(ccs)
	if err != nil {
		t.Fatalf("setup: %v", err)
	}

	prove := func(t *testing.T, withNonce int) plonk.Proof {
		t.Helper()
		full, err := frontend.NewWitness(&unconstrainedPublicInput{
			Square: square, Cube: cube, Nonce: withNonce, Preimage: preimage,
		}, ecc.BN254.ScalarField())
		if err != nil {
			t.Fatalf("witness: %v", err)
		}
		proof, err := plonk.Prove(ccs, pk, full)
		if err != nil {
			t.Fatalf("prove: %v", err)
		}
		return proof
	}
	verify := func(t *testing.T, proof plonk.Proof, assignment *unconstrainedPublicInput) error {
		t.Helper()
		public, err := frontend.NewWitness(assignment, ecc.BN254.ScalarField(), frontend.PublicOnly())
		if err != nil {
			t.Fatalf("public witness: %v", err)
		}
		return plonk.Verify(proof, vk, public)
	}

	proof := prove(t, nonce)

	t.Run("honest witness verifies", func(t *testing.T) {
		if err := verify(t, proof, &unconstrainedPublicInput{Square: square, Cube: cube, Nonce: nonce}); err != nil {
			t.Fatalf("the honest public witness must verify; the rest of this test means nothing otherwise: %v", err)
		}
	})

	// The control: Square is constrained, so forging it must fail.
	t.Run("tampered Square is rejected", func(t *testing.T) {
		if verify(t, proof, &unconstrainedPublicInput{Square: square + 1, Cube: cube, Nonce: nonce}) == nil {
			t.Fatal("a constrained public input was forgeable; the harness is not detecting tampering")
		}
	})

	for _, other := range []int{0, 222, 999999} {
		other := other

		// The first half. Nonce is in no constraint, and the proof still
		// holds for its own nonce alone.
		t.Run(fmt.Sprintf("tampered Nonce %d is rejected", other), func(t *testing.T) {
			err := verify(t, proof, &unconstrainedPublicInput{Square: square, Cube: cube, Nonce: other})
			if err == nil {
				t.Fatalf("Nonce=%d was accepted: this gnark's PLONK no longer does what the README says it does", other)
			}
			t.Logf("proof made with Nonce=%d does not verify against Nonce=%d: %v", nonce, other, err)
		})

		// The second half. Nothing in the circuit stands in the way of a
		// proof with another nonce.
		t.Run(fmt.Sprintf("a proof can be made with Nonce %d", other), func(t *testing.T) {
			if err := verify(t, prove(t, other), &unconstrainedPublicInput{Square: square, Cube: cube, Nonce: other}); err != nil {
				t.Fatalf("a proof made with Nonce=%d was rejected: %v", other, err)
			}
		})
	}
}
