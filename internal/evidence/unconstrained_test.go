// Package evidence holds end-to-end demonstrations that a defect gnarkspect
// reports is exploitable, not merely untidy.
//
// These tests run a real Groth16 setup, prove and verify. They are the reason
// to trust the analyzer's findings: each one shows that removing a single
// constraint lets a forged public input pass verification, and that adding it
// back stops that. They pin the behaviour of whichever gnark the build selects,
// so a failure here means gnark changed, not that gnarkspect did.
// scripts/test-gnark-versions.sh runs them against every supported release.
//
// commitment_test.go does the same for an input a circuit only commits to,
// which is what the rule for Groth16 commitments rests on.
//
// What PLONK does with the same circuit is in testdata/plonk: there the forged
// value is rejected. That test is not part of this package, because its setup
// cannot be written in one file for every supported gnark. The same script
// runs it.
package evidence

import (
	"fmt"
	"strings"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/frontend"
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

// TestUnconstrainedPublicInputIsFree is the whole premise of this project: from
// gnark v0.9.0 to at least v0.16.5 a public input that appears in no constraint
// is accepted at any value, and the compiler says nothing about it.
//
// A gnark that implements CheckUnconstrainedWires refuses this circuit when it
// is compiled with no option. The test then says so and goes on with that
// check turned off, which shows what the check is there to prevent: the proof
// system itself still accepts any value.
//
// The tampered-Square case is the control. Without it a passing test would
// only prove that the harness never detects tampering at all.
func TestUnconstrainedPublicInputIsFree(t *testing.T) {
	// First the way a project compiles when it passes no option. Any error
	// other than gnark's own finding of the unconstrained input is a failure.
	if _, err := circuits.CompileR1CSAsIs(&circuits.UnconstrainedPublicInput{}); err == nil {
		t.Log("compiled without error or warning")
	} else if strings.Contains(err.Error(), "unconstrained input") {
		t.Logf("this gnark refuses the circuit when it is compiled: %v", err)
		t.Log("going on with that check turned off, to show what it prevents")
	} else {
		t.Fatalf("compile: %v", err)
	}

	ccs, err := circuits.CompileR1CS(&circuits.UnconstrainedPublicInput{})
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	t.Logf("constraints=%d public=%d secret=%d",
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
	ccs, err := circuits.CompileR1CS(&circuits.ConstrainedPublicInput{})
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
