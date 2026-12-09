package circuits

import (
	"errors"
	"math/big"

	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
)

// The circuits in this file are there to be solved, not only compiled: they
// are fixtures for gnarkspect.MutateHints, which runs their hints and changes
// what the hints return. Each comes with the witness its test uses, in the
// comment, because what a mutation does depends on the values.

// DivModHint returns the quotient and the remainder of its first input by its
// second.
func DivModHint(_ *big.Int, inputs, outputs []*big.Int) error {
	if inputs[1].Sign() == 0 {
		return errors.New("division by zero")
	}
	outputs[0].DivMod(inputs[0], inputs[1], outputs[1])
	return nil
}

// UnboundedRemainder takes a quotient and a remainder from a hint and checks
// that they add up to the dividend. Both are held to 8 bits, and the remainder
// is not held below the divisor. That is the classic way to get a division
// wrong: with Dividend 17 and Divisor 5 the hint returns 3 and 2, and 2 and 7
// satisfy every constraint as well.
//
// Neither value is free on its own. Changing one breaks the sum, so it takes
// changing both to see it.
type UnboundedRemainder struct {
	Dividend frontend.Variable `gnark:",public"`
	Divisor  frontend.Variable `gnark:",public"`
}

func (c *UnboundedRemainder) Define(api frontend.API) error {
	out, err := api.Compiler().NewHint(DivModHint, 2, c.Dividend, c.Divisor)
	if err != nil {
		return err
	}
	api.AssertIsEqual(api.Add(api.Mul(out[0], c.Divisor), out[1]), c.Dividend)
	api.ToBinary(out[0], 8)
	api.ToBinary(out[1], 8)
	return nil
}

// BoundedRemainder is UnboundedRemainder plus the one line that fixes it.
type BoundedRemainder struct {
	Dividend frontend.Variable `gnark:",public"`
	Divisor  frontend.Variable `gnark:",public"`
}

func (c *BoundedRemainder) Define(api frontend.API) error {
	out, err := api.Compiler().NewHint(DivModHint, 2, c.Dividend, c.Divisor)
	if err != nil {
		return err
	}
	api.AssertIsEqual(api.Add(api.Mul(out[0], c.Divisor), out[1]), c.Dividend)
	api.ToBinary(out[0], 8)
	api.ToBinary(out[1], 8)
	api.AssertIsLessOrEqual(out[1], api.Sub(c.Divisor, 1))
	return nil
}

// HintOutputInDeadEnd multiplies what a hint returned by an input and drops
// the product. The multiplication is a constraint, and the output is in it, so
// by the rules of Analyze the output is read. But that constraint only says
// what the product is, and nothing says anything about the product: the output
// is as free as one that nothing reads.
type HintOutputInDeadEnd struct {
	Square   frontend.Variable `gnark:",public"`
	Preimage frontend.Variable `gnark:",secret"`
}

func (c *HintOutputInDeadEnd) Define(api frontend.API) error {
	api.AssertIsEqual(api.Mul(c.Preimage, c.Preimage), c.Square)
	out, err := api.Compiler().NewHint(IdentityHint, 1, c.Preimage)
	if err != nil {
		return err
	}
	api.Mul(out[0], c.Preimage)
	return nil
}

// OnlyThreeHint returns its input, and fails on any input but 3. It stands for
// a hint that cannot compute on every value, as a square root or an inverse
// cannot.
func OnlyThreeHint(_ *big.Int, inputs, outputs []*big.Int) error {
	if inputs[0].Cmp(big.NewInt(3)) != 0 {
		return errors.New("not 3")
	}
	outputs[0].Set(inputs[0])
	return nil
}

// HintFeedingHint passes the output of IdentityHint to OnlyThreeHint and
// requires what that returns to be non-zero. With Preimage 3, any other value
// for the first output makes the second hint fail. That is the honest hint
// giving up, not a constraint objecting, so it decides nothing about the first
// output. The second output is free: any value but 0 will do.
type HintFeedingHint struct {
	Square   frontend.Variable `gnark:",public"`
	Preimage frontend.Variable `gnark:",secret"`
}

func (c *HintFeedingHint) Define(api frontend.API) error {
	api.AssertIsEqual(api.Mul(c.Preimage, c.Preimage), c.Square)
	first, err := api.Compiler().NewHint(IdentityHint, 1, c.Preimage)
	if err != nil {
		return err
	}
	second, err := api.Compiler().NewHint(OnlyThreeHint, 1, first[0])
	if err != nil {
		return err
	}
	api.AssertIsDifferent(second[0], 0)
	return nil
}

// LooseHints requires three hint outputs to be non-zero and nothing else, so
// each is free. One comes from a hint of gnark's own, which gnarkspect reports
// apart from the circuit's; the other two come from one call of PairHint, so
// that changing the two together is accepted as well and has to be left out of
// the report.
type LooseHints struct {
	Square   frontend.Variable `gnark:",public"`
	Preimage frontend.Variable `gnark:",secret"`
}

func (c *LooseHints) Define(api frontend.API) error {
	api.AssertIsEqual(api.Mul(c.Preimage, c.Preimage), c.Square)
	inverse, err := api.Compiler().NewHint(solver.InvZeroHint, 1, c.Preimage)
	if err != nil {
		return err
	}
	api.AssertIsDifferent(inverse[0], 0)
	pair, err := api.Compiler().NewHint(PairHint, 2, c.Preimage)
	if err != nil {
		return err
	}
	api.AssertIsDifferent(pair[0], 0)
	api.AssertIsDifferent(pair[1], 0)
	return nil
}

// PublishedQuotient is UnboundedRemainder with its quotient published: a third
// public input that the circuit asserts equal to the hint's quotient, which is
// how a gnark circuit returns a result. Under a witness that is kept as it is,
// that pins the quotient and with it the remainder: with Dividend 17, Divisor
// 5 and Quotient 3, no mutation of the hint alone is accepted. The circuit is
// as wrong as UnboundedRemainder: it proves Quotient 2 for the same 17 and 5,
// with the hint returning 2 and 7, and only a mutation that moves Quotient
// along with the hint sees that.
type PublishedQuotient struct {
	Dividend frontend.Variable `gnark:",public"`
	Divisor  frontend.Variable `gnark:",public"`
	Quotient frontend.Variable `gnark:",public"`
}

func (c *PublishedQuotient) Define(api frontend.API) error {
	out, err := api.Compiler().NewHint(DivModHint, 2, c.Dividend, c.Divisor)
	if err != nil {
		return err
	}
	api.AssertIsEqual(api.Add(api.Mul(out[0], c.Divisor), out[1]), c.Dividend)
	api.ToBinary(out[0], 8)
	api.ToBinary(out[1], 8)
	api.AssertIsEqual(c.Quotient, out[0])
	return nil
}

// PublishedHintOutput asserts a public input equal to what a hint made of a
// secret input, and nothing else: a result taken from the hint on trust. With
// Seed 3 and Score 3 the output cannot move alone, Score pins it; moved
// together, the two take any value.
type PublishedHintOutput struct {
	Score frontend.Variable `gnark:",public"`
	Seed  frontend.Variable `gnark:",secret"`
}

func (c *PublishedHintOutput) Define(api frontend.API) error {
	out, err := api.Compiler().NewHint(IdentityHint, 1, c.Seed)
	if err != nil {
		return err
	}
	api.AssertIsEqual(c.Score, out[0])
	return nil
}

// InverseHint returns the inverse of its input in the field, or 0 for 0. It
// does what solver.InvZeroHint does, and is declared here so that it counts
// as the circuit's own.
func InverseHint(field *big.Int, inputs, outputs []*big.Int) error {
	if inputs[0].Sign() == 0 {
		outputs[0].SetUint64(0)
		return nil
	}
	outputs[0].ModInverse(inputs[0], field)
	return nil
}

// PublishedZeroFlag publishes whether Value is zero, computed from an inverse
// the way api.IsZero computes it, less the constraint that pins the inverse
// when Value is not zero: Value⋅(1 - Value⋅inv) == 0. With Value 1 and
// Blocked 0 the inverse is 1 and cannot move alone, Blocked pins it. With
// Blocked moved to 1 the inverse can be 0: the circuit proves that 1 is zero.
type PublishedZeroFlag struct {
	Value   frontend.Variable `gnark:",public"`
	Blocked frontend.Variable `gnark:",public"`
}

func (c *PublishedZeroFlag) Define(api frontend.API) error {
	inv, err := api.Compiler().NewHint(InverseHint, 1, c.Value)
	if err != nil {
		return err
	}
	api.AssertIsEqual(c.Blocked, api.Sub(1, api.Mul(c.Value, inv[0])))
	return nil
}
