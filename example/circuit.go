// Package example stands in for somebody else's module: it has its own go.mod,
// pins a gnark release older than the one gnarkspect is developed against, and
// defines circuits gnarkspect knows nothing about.
//
// gnarkspect_test.go in this directory is the one file that has to be added to
// such a module to check its circuits. See docs/test-file.md.
//
// cmd/gnarkspect checks the same circuits and adds no file. What it cannot find
// out by itself, a size or a witness, it reads from circuits_test.go.
package example

import (
	"math/big"

	"github.com/consensys/gnark/frontend"
)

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

// OneInputUnused is the same circuit without the line that mentions Nonce. It
// compiles, proves and verifies as before; a Groth16 verifier now accepts any
// nonce, and a PLONK verifier still only the one the proof was made with.
type OneInputUnused struct {
	Square   frontend.Variable `gnark:",public"`
	Nonce    frontend.Variable `gnark:",public"`
	Preimage frontend.Variable `gnark:",secret"`
}

func (c *OneInputUnused) Define(api frontend.API) error {
	api.AssertIsEqual(api.Mul(c.Preimage, c.Preimage), c.Square)
	return nil
}

// divMod is a hint: it computes a quotient and a remainder outside the circuit.
// Nothing in a proof enforces what a hint returns, so the circuit has to
// constrain every value it takes from one.
func divMod(_ *big.Int, inputs, outputs []*big.Int) error {
	outputs[0].DivMod(inputs[0], inputs[1], outputs[1])
	return nil
}

// OneHintOutputUnused asks the hint for a quotient and a remainder and then
// forgets the remainder: the line that should read
//
//	api.AssertIsEqual(api.Add(api.Mul(out[0], c.Parts), out[1]), c.Total)
//
// was written without out[1]. Every input is still in a constraint, so the
// input check has nothing to say. The dropped value is what gives it away.
type OneHintOutputUnused struct {
	Total frontend.Variable `gnark:",public"`
	Parts frontend.Variable `gnark:",public"`
}

func (c *OneHintOutputUnused) Define(api frontend.API) error {
	out, err := api.Compiler().NewHint(divMod, 2, c.Total, c.Parts)
	if err != nil {
		return err
	}
	api.AssertIsEqual(api.Mul(out[0], c.Parts), c.Total)
	return nil
}

// RemainderNotBounded publishes the quotient of Total by Parts. It takes the
// quotient and the remainder from the hint and checks that they add up to
// Total, and it holds both to 8 bits. What it leaves out is the line that
// holds the remainder below Parts:
//
//	api.AssertIsLessOrEqual(out[1], api.Sub(c.Parts, 1))
//
// With Total 17 and Parts 5 the hint returns 3 and 2, and 2 and 7 add up to 17
// as well: the same proof system accepts 2 as the quotient. Every input is in
// a constraint and every output of the hint is read, so neither check on the
// compiled system has anything to say. It takes solving the circuit with other
// values to see it; see circuits_test.go.
type RemainderNotBounded struct {
	Total    frontend.Variable `gnark:",public"`
	Parts    frontend.Variable `gnark:",public"`
	Quotient frontend.Variable `gnark:",public"`
}

func (c *RemainderNotBounded) Define(api frontend.API) error {
	out, err := api.Compiler().NewHint(divMod, 2, c.Total, c.Parts)
	if err != nil {
		return err
	}
	api.AssertIsEqual(api.Add(api.Mul(out[0], c.Parts), out[1]), c.Total)
	api.ToBinary(out[0], 8)
	api.ToBinary(out[1], 8)
	api.AssertIsEqual(out[0], c.Quotient)
	return nil
}

// SliceOfInputs proves that its secret terms add up to the public total. How
// many terms there are is not in the type: the slice has to be made before the
// circuit is compiled. gnark compiles the zero value without complaint, as a
// circuit that has no terms, and that is not a circuit anybody runs.
type SliceOfInputs struct {
	Total frontend.Variable   `gnark:",public"`
	Terms []frontend.Variable `gnark:",secret"`
}

func (c *SliceOfInputs) Define(api frontend.API) error {
	sum := frontend.Variable(0)
	for _, term := range c.Terms {
		sum = api.Add(sum, term)
	}
	api.AssertIsEqual(sum, c.Total)
	return nil
}
