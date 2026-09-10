// Package circuits provides gnark circuits with known constraint defects.
//
// They serve two purposes: as evidence that a defect is real on the pinned
// gnark version, and as fixtures with a known expected finding for the
// analyzer's tests. Every defective circuit is paired with a corrected one
// that differs by as little as possible, so a test can attribute a change in
// behaviour to exactly one missing constraint.
package circuits

import "github.com/consensys/gnark/frontend"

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
