// Package circuits provides gnark circuits with known constraint defects.
//
// They serve two purposes: as evidence that a defect is real on the pinned
// gnark version, and as fixtures with a known expected finding for the
// analyzer's tests. Every defective circuit is paired with a corrected one
// that differs by as little as possible, so a test can attribute a change in
// behaviour to exactly one missing constraint.
package circuits

import (
	"errors"
	"math/big"

	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
)

// UnconstrainedPublicInput is the minimal shape of a bug found in a real
// circuit: a public input that exists to bind a proof to one session, which
// the circuit then never references.
//
// Preimage is secret; Square and Cube are constrained to it. Nonce appears in
// no constraint, so its QAP polynomials are identically zero, its Groth16
// IC point is the point at infinity, and the verifier accepts any value for
// it. See docs/motivation.md.
type UnconstrainedPublicInput struct {
	Square   frontend.Variable `gnark:",public"`
	Cube     frontend.Variable `gnark:",public"`
	Nonce    frontend.Variable `gnark:",public"`
	Preimage frontend.Variable `gnark:",secret"`
}

func (c *UnconstrainedPublicInput) Define(api frontend.API) error {
	square := api.Mul(c.Preimage, c.Preimage)
	api.AssertIsEqual(square, c.Square)
	api.AssertIsEqual(api.Mul(square, c.Preimage), c.Cube)
	return nil
}

// ConstrainedPublicInput is UnconstrainedPublicInput plus the one line that
// fixes it. Requiring the nonce to be non-zero is enough to put it in a
// constraint, which is all the verifier needs to start checking it.
type ConstrainedPublicInput struct {
	Square   frontend.Variable `gnark:",public"`
	Cube     frontend.Variable `gnark:",public"`
	Nonce    frontend.Variable `gnark:",public"`
	Preimage frontend.Variable `gnark:",secret"`
}

func (c *ConstrainedPublicInput) Define(api frontend.API) error {
	square := api.Mul(c.Preimage, c.Preimage)
	api.AssertIsEqual(square, c.Square)
	api.AssertIsEqual(api.Mul(square, c.Preimage), c.Cube)
	api.AssertIsDifferent(c.Nonce, 0)
	return nil
}

// UnconstrainedSecretInput leaves a secret input dangling. The consequence
// differs from the public case — a secret wire absent from every constraint
// cannot be forged by a verifier, because nothing checks it either way — but
// it is the same defect: the circuit does not mean what its declaration says.
type UnconstrainedSecretInput struct {
	Square   frontend.Variable `gnark:",public"`
	Preimage frontend.Variable `gnark:",secret"`
	Unused   frontend.Variable `gnark:",secret"`
}

func (c *UnconstrainedSecretInput) Define(api frontend.API) error {
	api.AssertIsEqual(api.Mul(c.Preimage, c.Preimage), c.Square)
	return nil
}

// FullyConstrained references every input it declares. An analyzer that
// reports anything here is producing false positives.
type FullyConstrained struct {
	Square   frontend.Variable `gnark:",public"`
	Cube     frontend.Variable `gnark:",public"`
	Preimage frontend.Variable `gnark:",secret"`
}

func (c *FullyConstrained) Define(api frontend.API) error {
	square := api.Mul(c.Preimage, c.Preimage)
	api.AssertIsEqual(square, c.Square)
	api.AssertIsEqual(api.Mul(square, c.Preimage), c.Cube)
	return nil
}

// NoConstraints declares inputs and constrains none of them. It is degenerate,
// but it is the one case where the constraint walk cannot infer which shape it
// is looking at, so the wire-0 rule has to be decided some other way.
type NoConstraints struct {
	A frontend.Variable `gnark:",public"`
	B frontend.Variable `gnark:",secret"`
}

func (c *NoConstraints) Define(api frontend.API) error { return nil }

// IdentityHint copies its input to its output. It is not registered with
// gnark: most fixtures are only ever compiled, and a test that solves one
// passes the hint to the solver itself.
func IdentityHint(_ *big.Int, inputs, outputs []*big.Int) error {
	outputs[0].Set(inputs[0])
	return nil
}

// HintInputOnly feeds Unused to a hint and constrains the hint's output. A hint
// is computed by the solver and enforced by nothing, so reading a wire as hint
// input does not constrain it: Unused is as free as if it were never mentioned.
type HintInputOnly struct {
	Square   frontend.Variable `gnark:",public"`
	Preimage frontend.Variable `gnark:",secret"`
	Unused   frontend.Variable `gnark:",secret"`
}

func (c *HintInputOnly) Define(api frontend.API) error {
	api.AssertIsEqual(api.Mul(c.Preimage, c.Preimage), c.Square)
	out, err := api.Compiler().NewHint(IdentityHint, 1, c.Unused)
	if err != nil {
		return err
	}
	api.AssertIsDifferent(out[0], 0)
	return nil
}

// PairHint returns its input twice. Like IdentityHint it is not registered.
func PairHint(_ *big.Int, inputs, outputs []*big.Int) error {
	outputs[0].Set(inputs[0])
	outputs[1].Set(inputs[0])
	return nil
}

// UnusedHintOutput asks a hint for two values and constrains only the first.
// The second is computed outside the circuit and then dropped: nothing reads
// it, so whatever the circuit was meant to do with it is missing.
type UnusedHintOutput struct {
	Square   frontend.Variable `gnark:",public"`
	Preimage frontend.Variable `gnark:",secret"`
}

func (c *UnusedHintOutput) Define(api frontend.API) error {
	api.AssertIsEqual(api.Mul(c.Preimage, c.Preimage), c.Square)
	out, err := api.Compiler().NewHint(PairHint, 2, c.Preimage)
	if err != nil {
		return err
	}
	api.AssertIsDifferent(out[0], 0)
	return nil
}

// GnarkHintOutputUnused drops the output of one of gnark's own hint functions,
// and the second output of PairHint. gnark's gadgets leave outputs of their
// hints unused from inside the library; calling such a function directly is
// the smallest way to get the same finding on every supported release. The
// circuit has one finding about a hint of gnark's and one about a hint of its
// own, so a test can tell the two apart.
type GnarkHintOutputUnused struct {
	Square   frontend.Variable `gnark:",public"`
	Preimage frontend.Variable `gnark:",secret"`
}

func (c *GnarkHintOutputUnused) Define(api frontend.API) error {
	api.AssertIsEqual(api.Mul(c.Preimage, c.Preimage), c.Square)
	if _, err := api.Compiler().NewHint(solver.InvZeroHint, 1, c.Preimage); err != nil {
		return err
	}
	out, err := api.Compiler().NewHint(PairHint, 2, c.Preimage)
	if err != nil {
		return err
	}
	api.AssertIsDifferent(out[0], 0)
	return nil
}

// UsedHintOutputs is UnusedHintOutput plus the one line that reads the second
// value.
type UsedHintOutputs struct {
	Square   frontend.Variable `gnark:",public"`
	Preimage frontend.Variable `gnark:",secret"`
}

func (c *UsedHintOutputs) Define(api frontend.API) error {
	api.AssertIsEqual(api.Mul(c.Preimage, c.Preimage), c.Square)
	out, err := api.Compiler().NewHint(PairHint, 2, c.Preimage)
	if err != nil {
		return err
	}
	api.AssertIsDifferent(out[0], 0)
	api.AssertIsDifferent(out[1], 0)
	return nil
}

// UnusedHintOutputInLoop makes the mistake of UnusedHintOutput three times
// over, the way a hint called in a loop does.
type UnusedHintOutputInLoop struct {
	Square   frontend.Variable `gnark:",public"`
	Preimage frontend.Variable `gnark:",secret"`
}

func (c *UnusedHintOutputInLoop) Define(api frontend.API) error {
	api.AssertIsEqual(api.Mul(c.Preimage, c.Preimage), c.Square)
	for i := 0; i < 3; i++ {
		out, err := api.Compiler().NewHint(PairHint, 2, c.Preimage)
		if err != nil {
			return err
		}
		api.AssertIsDifferent(out[0], 0)
	}
	return nil
}

// ChainedHints passes the output of one hint to a second hint and constrains
// only what the second returns. No constraint mentions the first output, but
// it is in use: the solver needs it to compute a value that is constrained.
type ChainedHints struct {
	Square   frontend.Variable `gnark:",public"`
	Preimage frontend.Variable `gnark:",secret"`
}

func (c *ChainedHints) Define(api frontend.API) error {
	api.AssertIsEqual(api.Mul(c.Preimage, c.Preimage), c.Square)
	first, err := api.Compiler().NewHint(IdentityHint, 1, c.Preimage)
	if err != nil {
		return err
	}
	second, err := api.Compiler().NewHint(IdentityHint, 1, first[0])
	if err != nil {
		return err
	}
	api.AssertIsDifferent(second[0], 0)
	return nil
}

// CommittedHintOutput reaches the output of a hint only through a commitment.
// It is the hint counterpart of CommittedInput. In Groth16 no R1C mentions the
// wire, and the commitment reads it twice over: the wire is in the commitment's
// list, and the builder also passes it to the hint that computes the
// commitment's value. Either one is enough for it to count as read. Read is
// all it is: the commitment binds it no more than it binds Salt there.
type CommittedHintOutput struct {
	Square   frontend.Variable `gnark:",public"`
	Preimage frontend.Variable `gnark:",secret"`
}

func (c *CommittedHintOutput) Define(api frontend.API) error {
	api.AssertIsEqual(api.Mul(c.Preimage, c.Preimage), c.Square)
	out, err := api.Compiler().NewHint(IdentityHint, 1, c.Preimage)
	if err != nil {
		return err
	}
	committer, ok := api.(frontend.Committer)
	if !ok {
		return errors.New("builder does not support commitments")
	}
	commitment, err := committer.Commit(out[0])
	if err != nil {
		return err
	}
	api.AssertIsDifferent(commitment, 0)
	return nil
}

// Decomposed reaches Value only through api.ToBinary, which is a hint plus the
// constraints that tie the bits back to the wire. It is the counterpart of
// HintInputOnly: feeding a hint must not hide the constraints that follow.
type Decomposed struct {
	Value frontend.Variable `gnark:",public"`
	Low   frontend.Variable `gnark:",public"`
}

func (c *Decomposed) Define(api frontend.API) error {
	bits := api.ToBinary(c.Value, 8)
	api.AssertIsEqual(bits[0], c.Low)
	return nil
}

// CommittedInput reaches Salt only through a commitment, and a constraint reads
// that commitment. In Groth16 no R1C mentions Salt, and the commitment does not
// bind it: the place Salt has in the Pedersen commitment carries the
// coefficients Salt has in the constraints, and it has none, so the commitment
// is the same for every Salt. In PLONK the builder ties each committed wire to
// the commitment with a constraint of its own.
type CommittedInput struct {
	Square   frontend.Variable `gnark:",public"`
	Preimage frontend.Variable `gnark:",secret"`
	Salt     frontend.Variable `gnark:",secret"`
}

func (c *CommittedInput) Define(api frontend.API) error {
	api.AssertIsEqual(api.Mul(c.Preimage, c.Preimage), c.Square)
	committer, ok := api.(frontend.Committer)
	if !ok {
		return errors.New("builder does not support commitments")
	}
	commitment, err := committer.Commit(c.Salt)
	if err != nil {
		return err
	}
	api.AssertIsDifferent(commitment, 0)
	return nil
}

// ConstrainedCommittedInput is CommittedInput with one line added, a constraint
// that mentions Salt. Now Salt has a coefficient in the constraints, its place
// in the Pedersen commitment is not the point at infinity, and the commitment
// changes with it.
type ConstrainedCommittedInput struct {
	Square   frontend.Variable `gnark:",public"`
	Preimage frontend.Variable `gnark:",secret"`
	Salt     frontend.Variable `gnark:",secret"`
}

func (c *ConstrainedCommittedInput) Define(api frontend.API) error {
	api.AssertIsEqual(api.Mul(c.Preimage, c.Preimage), c.Square)
	commitment, err := commit(api, c.Salt)
	if err != nil {
		return err
	}
	api.AssertIsDifferent(commitment, 0)
	api.AssertIsDifferent(c.Salt, 0)
	return nil
}

// CommittedPublicInput reaches the public input Tag only through a commitment,
// and a constraint reads that commitment. In Groth16 no R1C mentions Tag, yet
// it is bound: the verifier hashes Tag into the value of the commitment wire,
// and the constraint depends on that wire.
type CommittedPublicInput struct {
	Square   frontend.Variable `gnark:",public"`
	Tag      frontend.Variable `gnark:",public"`
	Preimage frontend.Variable `gnark:",secret"`
}

func (c *CommittedPublicInput) Define(api frontend.API) error {
	api.AssertIsEqual(api.Mul(c.Preimage, c.Preimage), c.Square)
	commitment, err := commit(api, c.Tag)
	if err != nil {
		return err
	}
	api.AssertIsDifferent(commitment, 0)
	return nil
}

// DiscardedCommitment is CommittedPublicInput with one line removed, the
// constraint that reads the commitment. In Groth16 nothing depends on the
// commitment wire now, so nothing depends on Tag: a proof verifies against any
// value of it. In PLONK the constraint the builder writes for each committed
// wire is still there.
type DiscardedCommitment struct {
	Square   frontend.Variable `gnark:",public"`
	Tag      frontend.Variable `gnark:",public"`
	Preimage frontend.Variable `gnark:",secret"`
}

func (c *DiscardedCommitment) Define(api frontend.API) error {
	api.AssertIsEqual(api.Mul(c.Preimage, c.Preimage), c.Square)
	_, err := commit(api, c.Tag)
	return err
}

// ChainedCommitments commits to Tag, commits to that commitment, and reads the
// second one. In Groth16 no R1C mentions Tag or the first commitment. Tag is
// bound all the same: it is hashed into the first commitment's value, which is
// hashed into the second's, which a constraint reads.
type ChainedCommitments struct {
	Square   frontend.Variable `gnark:",public"`
	Tag      frontend.Variable `gnark:",public"`
	Preimage frontend.Variable `gnark:",secret"`
}

func (c *ChainedCommitments) Define(api frontend.API) error {
	api.AssertIsEqual(api.Mul(c.Preimage, c.Preimage), c.Square)
	first, err := commit(api, c.Tag)
	if err != nil {
		return err
	}
	second, err := commit(api, first)
	if err != nil {
		return err
	}
	api.AssertIsDifferent(second, 0)
	return nil
}

// commit calls Commit on the builder, which both of gnark's builders have.
func commit(api frontend.API, v ...frontend.Variable) (frontend.Variable, error) {
	committer, ok := api.(frontend.Committer)
	if !ok {
		return nil, errors.New("builder does not support commitments")
	}
	return committer.Commit(v...)
}
