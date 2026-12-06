// Package example stands in for somebody else's module: it has its own go.mod,
// pins a gnark release older than the one gnarkspect is developed against, and
// defines circuits gnarkspect knows nothing about.
//
// gnarkspect_test.go in this directory is the one file that has to be added to
// such a module to check its circuits. See the README.
package example

import "github.com/consensys/gnark/frontend"

// AllInputsUsed proves knowledge of a preimage and binds the proof to a
// session: every declared input appears in a constraint.
type AllInputsUsed struct {
	Square   frontend.Variable `gnark:",public"`
	Nonce    frontend.Variable `gnark:",public"`
	Preimage frontend.Variable `gnark:",secret"`
}

func (c *AllInputsUsed) Define(api frontend.API) error {
	api.AssertIsEqual(api.Mul(c.Preimage, c.Preimage), c.Square)
	api.AssertIsDifferent(c.Nonce, 0)
	return nil
}

// OneInputUnused is the same circuit with the line that mentions Nonce left
// out. It compiles, proves and verifies as before; the verifier now accepts any
// nonce.
type OneInputUnused struct {
	Square   frontend.Variable `gnark:",public"`
	Nonce    frontend.Variable `gnark:",public"`
	Preimage frontend.Variable `gnark:",secret"`
}

func (c *OneInputUnused) Define(api frontend.API) error {
	api.AssertIsEqual(api.Mul(c.Preimage, c.Preimage), c.Square)
	return nil
}
