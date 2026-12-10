package evidence

import (
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	curve "github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark/backend/groth16"
	groth16_bn254 "github.com/consensys/gnark/backend/groth16/bn254"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"
	"github.com/da1suk8/gnarkspect/internal/circuits"
)

// The tests in this file are what the rule for Groth16 commitments rests on.
// A wire a circuit only commits to is in no constraint, and whether the
// commitment binds it depends on which side of the witness it is on and on
// whether anything reads the commitment.

// tag is the honest value of the committed public input.
const tag = 111

// proveCommitted compiles circuit to R1CS, runs a setup and proves assignment.
// It returns a function that says whether the proof verifies against the
// public part of another assignment.
func proveCommitted(t *testing.T, circuit, assignment frontend.Circuit) func(frontend.Circuit) bool {
	t.Helper()
	ccs, err := circuits.CompileR1CS(circuit)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	pk, vk, err := groth16.Setup(ccs)
	if err != nil {
		t.Fatalf("setup: %v", err)
	}
	full, err := frontend.NewWitness(assignment, ecc.BN254.ScalarField())
	if err != nil {
		t.Fatalf("witness: %v", err)
	}
	proof, err := groth16.Prove(ccs, pk, full)
	if err != nil {
		t.Fatalf("prove: %v", err)
	}
	return func(assignment frontend.Circuit) bool {
		t.Helper()
		public, err := frontend.NewWitness(assignment, ecc.BN254.ScalarField(), frontend.PublicOnly())
		if err != nil {
			t.Fatalf("public witness: %v", err)
		}
		return groth16.Verify(proof, vk, public) == nil
	}
}

// TestDiscardedCommitmentLeavesItsPublicInputFree is the case gnarkspect
// reports: Tag is committed and nothing reads the commitment. The verifier
// hashes Tag into the value of the commitment wire, but that wire is in no
// constraint, so its value changes nothing and neither does Tag's.
//
// The tampered-Square case is the control, as in
// TestUnconstrainedPublicInputIsFree.
func TestDiscardedCommitmentLeavesItsPublicInputFree(t *testing.T) {
	verifies := proveCommitted(t, &circuits.DiscardedCommitment{},
		&circuits.DiscardedCommitment{Square: square, Tag: tag, Preimage: preimage})

	if !verifies(&circuits.DiscardedCommitment{Square: square, Tag: tag}) {
		t.Fatal("the honest public witness must verify; the rest of this test means nothing otherwise")
	}
	if verifies(&circuits.DiscardedCommitment{Square: square + 1, Tag: tag}) {
		t.Fatal("a constrained public input was forgeable; the harness is not detecting tampering")
	}
	for _, forged := range []int{0, 222, 999999} {
		if !verifies(&circuits.DiscardedCommitment{Square: square, Tag: forged}) {
			t.Fatalf("Tag=%d was rejected: this gnark binds a public input to a commitment nothing reads", forged)
		}
		t.Logf("proof made with Tag=%d verifies against Tag=%d", tag, forged)
	}
}

// TestReadCommitmentBindsItsPublicInput is the same circuit with the one line
// that reads the commitment, and then with a second commitment between Tag and
// that line. gnarkspect reports neither, and neither is forgeable.
func TestReadCommitmentBindsItsPublicInput(t *testing.T) {
	t.Run("commitment read by a constraint", func(t *testing.T) {
		verifies := proveCommitted(t, &circuits.CommittedPublicInput{},
			&circuits.CommittedPublicInput{Square: square, Tag: tag, Preimage: preimage})
		if !verifies(&circuits.CommittedPublicInput{Square: square, Tag: tag}) {
			t.Fatal("the honest public witness must verify")
		}
		for _, forged := range []int{0, 222, 999999} {
			if verifies(&circuits.CommittedPublicInput{Square: square, Tag: forged}) {
				t.Errorf("Tag=%d accepted although a constraint reads the commitment", forged)
			}
		}
	})
	t.Run("commitment read through a second one", func(t *testing.T) {
		verifies := proveCommitted(t, &circuits.ChainedCommitments{},
			&circuits.ChainedCommitments{Square: square, Tag: tag, Preimage: preimage})
		if !verifies(&circuits.ChainedCommitments{Square: square, Tag: tag}) {
			t.Fatal("the honest public witness must verify")
		}
		for _, forged := range []int{0, 222, 999999} {
			if verifies(&circuits.ChainedCommitments{Square: square, Tag: forged}) {
				t.Errorf("Tag=%d accepted although a constraint reads the second commitment", forged)
			}
		}
	})
}

// TestCommittedSecretInputIsNotInTheCommitment is the other case gnarkspect
// reports: Salt is committed, a constraint reads the commitment, and no
// constraint mentions Salt. The proof's commitment is a sum over the committed
// wires, each value times a point of the proving key. For Salt that point is
// the point at infinity, so the commitment is the same for every Salt, and so
// is the challenge a circuit takes from it.
//
// With one constraint on Salt added the point is an ordinary one. That is the
// control: it shows the test can tell the two apart.
//
// The test reads the key instead of comparing the commitments of two proofs,
// because from gnark v0.11.0 on the builder adds a random value to everything
// a circuit commits to, and no two proofs carry the same commitment.
func TestCommittedSecretInputIsNotInTheCommitment(t *testing.T) {
	// weight commits to the vector that is 1 at Salt and 0 everywhere else,
	// which is the point Salt's value is multiplied by.
	weight := func(t *testing.T, circuit frontend.Circuit) curve.G1Affine {
		t.Helper()
		ccs, err := circuits.CompileR1CS(circuit)
		if err != nil {
			t.Fatalf("compile: %v", err)
		}
		salt := -1
		for w := 0; w < ccs.GetNbPublicVariables()+ccs.GetNbSecretVariables(); w++ {
			if ccs.VariableToString(w) == "Salt" {
				salt = w
			}
		}
		commitments := ccs.GetCommitments().(constraint.Groth16Commitments)
		if len(commitments) != 1 {
			t.Fatalf("%d commitments, want 1", len(commitments))
		}
		values := make([]fr.Element, len(commitments[0].PrivateCommitted))
		found := false
		for i, w := range commitments[0].PrivateCommitted {
			if w == salt {
				values[i].SetOne()
				found = true
			}
		}
		if !found {
			t.Fatalf("Salt (wire %d) is not among the committed wires %v", salt, commitments[0].PrivateCommitted)
		}

		pk, _, err := groth16.Setup(ccs)
		if err != nil {
			t.Fatalf("setup: %v", err)
		}
		key, ok := pk.(*groth16_bn254.ProvingKey)
		if !ok {
			t.Fatalf("proving key is a %T", pk)
		}
		if len(key.CommitmentKeys) != 1 {
			t.Fatalf("proving key has %d commitment keys, want 1", len(key.CommitmentKeys))
		}
		point, err := key.CommitmentKeys[0].Commit(values)
		if err != nil {
			t.Fatalf("commit: %v", err)
		}
		return point
	}

	if point := weight(t, &circuits.CommittedInput{}); !point.IsInfinity() {
		t.Fatal("Salt has a point of its own in the commitment: this gnark binds a secret input that is only committed")
	}
	if point := weight(t, &circuits.ConstrainedCommittedInput{}); point.IsInfinity() {
		t.Fatal("a constrained Salt has no point in the commitment either; the test is not telling the two apart")
	}
}
