package circuits

import (
	"errors"
	"math/big"

	"github.com/consensys/gnark/frontend"
)

// The circuits in this file tie the outputs of one hint call to each other, or
// to a public input, by constants of the circuit that the hint is not given.
// They are fixtures for the mutations gnarkspect.MutateHints makes from the
// constraints, as the ones in solved.go are for the others, and come with the
// witness their test uses in the comment. Each has one bound missing, and a
// twin that has it and under which the outputs have one value.

// LimbsHint returns its input divided by 2^32, and the rest.
func LimbsHint(_ *big.Int, inputs, outputs []*big.Int) error {
	outputs[0].DivMod(inputs[0], new(big.Int).Lsh(big.NewInt(1), 32), outputs[1])
	return nil
}

// limbs takes a high and a low limb of x from LimbsHint, checks that they add
// up to x, and holds each to a number of bits, or to none for 0.
func limbs(api frontend.API, x frontend.Variable, highBits, lowBits int) error {
	out, err := api.Compiler().NewHint(LimbsHint, 2, x)
	if err != nil {
		return err
	}
	api.AssertIsEqual(api.Add(api.Mul(out[0], uint64(1)<<32), out[1]), x)
	for i, n := range []int{highBits, lowBits} {
		if n > 0 {
			api.ToBinary(out[i], n)
		}
	}
	return nil
}

// WideLowLimb splits X into a high limb of 32 bits and a low one that is held
// to 40 bits where 32 are meant. With X 3⋅2^32 + 5 the hint returns 3 and 5,
// and 2 and 2^32 + 5 satisfy every constraint as well. 2^32 is a constant of
// the circuit and no input of the hint.
type WideLowLimb struct {
	X frontend.Variable `gnark:",public"`
}

func (c *WideLowLimb) Define(api frontend.API) error { return limbs(api, c.X, 32, 40) }

// FreeHighLimb holds the low limb to its 32 bits and the high one to nothing.
// With X 3⋅2^32 + 5, any low limb has a high one: 3 - 1/2^32 goes with 6.
type FreeHighLimb struct {
	X frontend.Variable `gnark:",public"`
}

func (c *FreeHighLimb) Define(api frontend.API) error { return limbs(api, c.X, 0, 32) }

// HeldLimbs holds both limbs to 32 bits: WideLowLimb and FreeHighLimb with the
// bound they miss.
type HeldLimbs struct {
	X frontend.Variable `gnark:",public"`
}

func (c *HeldLimbs) Define(api frontend.API) error { return limbs(api, c.X, 32, 32) }

// doubled publishes twice the quotient of a division made by DivModHint.
func doubled(api frontend.API, dividend, divisor, twice frontend.Variable, bounded bool) error {
	out, err := api.Compiler().NewHint(DivModHint, 2, dividend, divisor)
	if err != nil {
		return err
	}
	api.AssertIsEqual(api.Add(api.Mul(out[0], divisor), out[1]), dividend)
	api.ToBinary(out[0], 8)
	api.ToBinary(out[1], 8)
	if bounded {
		api.AssertIsLessOrEqual(out[1], api.Sub(divisor, 1))
	}
	api.AssertIsEqual(twice, api.Mul(out[0], 2))
	return nil
}

// DoubledQuotient is PublishedQuotient with twice the quotient published. With
// Dividend 17, Divisor 5 and Twice 6, the hint can return 2 and 7, and the
// circuit then proves Twice 4.
type DoubledQuotient struct {
	Dividend frontend.Variable `gnark:",public"`
	Divisor  frontend.Variable `gnark:",public"`
	Twice    frontend.Variable `gnark:",public"`
}

func (c *DoubledQuotient) Define(api frontend.API) error {
	return doubled(api, c.Dividend, c.Divisor, c.Twice, false)
}

// BoundedDoubledQuotient is DoubledQuotient with the remainder held below the
// divisor.
type BoundedDoubledQuotient struct {
	Dividend frontend.Variable `gnark:",public"`
	Divisor  frontend.Variable `gnark:",public"`
	Twice    frontend.Variable `gnark:",public"`
}

func (c *BoundedDoubledQuotient) Define(api frontend.API) error {
	return doubled(api, c.Dividend, c.Divisor, c.Twice, true)
}

// CoinsHint returns how many coins of 100, of 10 and of 1 make up its first
// input when their number is the second: the way with the most coins of 100.
func CoinsHint(_ *big.Int, inputs, outputs []*big.Int) error {
	amount, count := inputs[0].Int64(), inputs[1].Int64()
	for hundreds := amount / 100; hundreds >= 0; hundreds-- {
		// tens + ones and 10⋅tens + ones are known.
		coins, rest := count-hundreds, amount-100*hundreds
		if tens := (rest - coins) / 9; rest >= coins && (rest-coins)%9 == 0 && tens <= coins {
			outputs[0].SetInt64(hundreds)
			outputs[1].SetInt64(tens)
			outputs[2].SetInt64(coins - tens)
			return nil
		}
	}
	return errors.New("no such coins")
}

// coins takes the coins of an amount from CoinsHint, and checks the amount and
// their number.
func coins(api frontend.API, amount, count frontend.Variable, bounded bool) error {
	out, err := api.Compiler().NewHint(CoinsHint, 3, amount, count)
	if err != nil {
		return err
	}
	api.AssertIsEqual(api.Add(api.Mul(out[0], 100), api.Mul(out[1], 10), out[2]), amount)
	api.AssertIsEqual(api.Add(out[0], out[1], out[2]), count)
	for _, o := range out {
		api.ToBinary(o, 8)
	}
	if bounded {
		api.AssertIsLessOrEqual(out[1], 10)
	}
	return nil
}

// AnyCoins takes three outputs that two constraints tie together, so that none
// moves without the two others. With Amount 223 and Count 16 the hint returns
// 2, 1 and 13, and 1, 12 and 3 are as many coins of the same value.
type AnyCoins struct {
	Amount frontend.Variable `gnark:",public"`
	Count  frontend.Variable `gnark:",public"`
}

func (c *AnyCoins) Define(api frontend.API) error { return coins(api, c.Amount, c.Count, false) }

// FewestTens is AnyCoins with at most 10 coins of 10. Two ways to make up an
// amount with as many coins differ by 11 of them, or more.
type FewestTens struct {
	Amount frontend.Variable `gnark:",public"`
	Count  frontend.Variable `gnark:",public"`
}

func (c *FewestTens) Define(api frontend.API) error { return coins(api, c.Amount, c.Count, true) }
