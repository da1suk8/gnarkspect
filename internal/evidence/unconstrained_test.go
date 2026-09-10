// Package evidence holds end-to-end demonstrations that a defect gnarkspect
// reports is exploitable, not merely untidy.
//
// These tests run a real Groth16 setup, prove and verify. They are the reason
// to trust the analyzer's findings: each one shows that removing a single
// constraint lets a forged public input pass verification, and that adding it
// back stops that. They pin the behaviour of the gnark version in go.mod, so a
// failure here means gnark changed, not that gnarkspect did.
package evidence

import (
	"fmt"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/da1suk8/gnarkspect/internal/circuits"
)

// preimage and its square and cube, the honest assignment shared by every case
// below.
const (
	preimage = 3
	square   = preimage * preimage
	cube     = square * preimage
	nonce    = 111
)

// TestUnconstrainedPublicInputIsFree is the whole premise of this project: on
// gnark v0.16.3 a public input that appears in no constraint is accepted at
// any value, and the compiler says nothing about it.
//
// The tampered-Square case is the control. Without it a passing test would
// only prove that the harness never detects tampering at all.
func TestUnconstrainedPublicInputIsFree(t *testing.T) {
	ccs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &circuits.UnconstrainedPublicInput{})
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	t.Logf("compiled without error or warning: constraints=%d public=%d secret=%d",
		ccs.GetNbConstraints(), ccs.GetNbPublicVariables()-1, ccs.GetNbSecretVariables())

	pk, vk, err := groth16.Setup(ccs)
	if err != nil {
		t.Fatalf("setup: %v", err)
	}

	full, err := frontend.NewWitness(&circuits.UnconstrainedPublicInput{
		Square: square, Cube: cube, Nonce: nonce, Preimage: preimage,
	}, ecc.BN254.ScalarField())
	if err != nil {
		t.Fatalf("witness: %v", err)
	}
	proof, err := groth16.Prove(ccs, pk, full)
	if err != nil {
		t.Fatalf("prove: %v", err)
	}

	verifies := func(t *testing.T, assignment *circuits.UnconstrainedPublicInput) bool {
		t.Helper()
		public, err := frontend.NewWitness(assignment, ecc.BN254.ScalarField(), frontend.PublicOnly())
		if err != nil {
			t.Fatalf("public witness: %v", err)
		}
		return groth16.Verify(proof, vk, public) == nil
	}

	t.Run("honest witness verifies", func(t *testing.T) {
		if !verifies(t, &circuits.UnconstrainedPublicInput{Square: square, Cube: cube, Nonce: nonce}) {
			t.Fatal("the honest public witness must verify; the rest of this test means nothing otherwise")
		}
	})

	// The control: Square is constrained, so forging it must fail. This is
	// what the Nonce cases are being compared against.
	t.Run("tampered Square is rejected", func(t *testing.T) {
		if verifies(t, &circuits.UnconstrainedPublicInput{Square: square + 1, Cube: cube, Nonce: nonce}) {
			t.Fatal("a constrained public input was forgeable; the harness is not detecting tampering")
		}
	})

	// The defect. Nonce is in no constraint, so every value is accepted.
	for _, forged := range []int{0, 222, 999999} {
		t.Run(fmt.Sprintf("tampered Nonce %d is accepted", forged), func(t *testing.T) {
			if !verifies(t, &circuits.UnconstrainedPublicInput{Square: square, Cube: cube, Nonce: forged}) {
				t.Fatalf("Nonce=%d was rejected: gnark no longer exhibits the defect this project targets", forged)
			}
			t.Logf("proof made with Nonce=%d verifies against Nonce=%d", nonce, forged)
		})
	}
}

// TestConstrainedPublicInputIsBound is the same circuit with one line added.
// It shows the fix is a fix, and that the tampering above was not being
// stopped by something else in the pipeline.
func TestConstrainedPublicInputIsBound(t *testing.T) {
	ccs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &circuits.ConstrainedPublicInput{})
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	t.Logf("one AssertIsDifferent added: constraints=%d public=%d secret=%d",
		ccs.GetNbConstraints(), ccs.GetNbPublicVariables()-1, ccs.GetNbSecretVariables())

	pk, vk, err := groth16.Setup(ccs)
	if err != nil {
		t.Fatalf("setup: %v", err)
	}
	full, err := frontend.NewWitness(&circuits.ConstrainedPublicInput{
		Square: square, Cube: cube, Nonce: nonce, Preimage: preimage,
	}, ecc.BN254.ScalarField())
	if err != nil {
		t.Fatalf("witness: %v", err)
	}
	proof, err := groth16.Prove(ccs, pk, full)
	if err != nil {
		t.Fatalf("prove: %v", err)
	}

	verifies := func(t *testing.T, assignment *circuits.ConstrainedPublicInput) bool {
		t.Helper()
		public, err := frontend.NewWitness(assignment, ecc.BN254.ScalarField(), frontend.PublicOnly())
		if err != nil {
			t.Fatalf("public witness: %v", err)
		}
		return groth16.Verify(proof, vk, public) == nil
	}

	if !verifies(t, &circuits.ConstrainedPublicInput{Square: square, Cube: cube, Nonce: nonce}) {
		t.Fatal("the honest public witness must verify")
	}
	for _, forged := range []int{0, 222, 999999} {
		if verifies(t, &circuits.ConstrainedPublicInput{Square: square, Cube: cube, Nonce: forged}) {
			t.Errorf("Nonce=%d still accepted after the fix", forged)
		}
	}
}
