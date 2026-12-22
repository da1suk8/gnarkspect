package gnarkspect_test

import (
	"math/big"
	"reflect"
	"strings"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/witness"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
	"github.com/da1suk8/gnarkspect"
	"github.com/da1suk8/gnarkspect/internal/circuits"
)

// Like mutate_test.go, this file is compiled against every supported gnark
// release, and every case runs on both constraint shapes. It is about the
// mutations MutateHints makes from the constraints around a call.

// quads returns its first input divided by 4, and the rest. The 4 is not an
// input, so no fixed kind of mutation moves an output by it.
func quads(_ *big.Int, inputs, outputs []*big.Int) error {
	outputs[0].DivMod(inputs[0], big.NewInt(4), outputs[1])
	return nil
}

// remDiv returns the remainder of its inputs first, then the quotient.
func remDiv(_ *big.Int, inputs, outputs []*big.Int) error {
	outputs[1].DivMod(inputs[0], inputs[1], outputs[0])
	return nil
}

// firstDigits returns the first digits of its input in base 4, one for each
// output, and what is left in the last.
func firstDigits(_ *big.Int, inputs, outputs []*big.Int) error {
	rest := new(big.Int).Set(inputs[0])
	last := len(outputs) - 1
	for _, o := range outputs[:last] {
		rest.DivMod(rest, big.NewInt(4), o)
	}
	outputs[last].Set(rest)
	return nil
}

// multiples returns its input times 1, 2, 3 and so on.
func multiples(_ *big.Int, inputs, outputs []*big.Int) error {
	for i, o := range outputs {
		o.Mul(inputs[0], big.NewInt(int64(i+1)))
	}
	return nil
}

func constraintHints() []solver.Hint {
	return append([]solver.Hint{
		quads, remDiv, firstDigits, multiples, copyAll, circuits.LimbsHint, circuits.CoinsHint,
	}, fixtureHints...)
}

// quartered takes a quotient and a remainder by 4 from quads and has ask put
// its constraints on them. again is a second call with the same input, made
// when twice is set, and the first call otherwise.
type quartered struct {
	X     frontend.Variable `gnark:",public"`
	K     frontend.Variable `gnark:",public"`
	twice bool
	ask   func(api frontend.API, c *quartered, out, again []frontend.Variable) error
}

func (c *quartered) Define(api frontend.API) error {
	api.AssertIsEqual(c.K, api.Mul(c.K, 1))
	out, err := api.Compiler().NewHint(quads, 2, c.X)
	if err != nil {
		return err
	}
	again := out
	if c.twice {
		if again, err = api.Compiler().NewHint(quads, 2, c.X); err != nil {
			return err
		}
	}
	return c.ask(api, c, out, again)
}

// adds asserts that out are the quotient and the remainder of X by 4.
func adds(api frontend.API, x, quotient, remainder frontend.Variable) {
	api.AssertIsEqual(api.Add(api.Mul(quotient, 4), remainder), x)
}

// digits takes n digits of X in base 4 from firstDigits, of which the last is
// what is left, and asserts that they add up to X. Every digit is held to 3
// bits.
type digits struct {
	X frontend.Variable `gnark:",public"`
	n int
}

func (c *digits) Define(api frontend.API) error {
	out, err := api.Compiler().NewHint(firstDigits, c.n, c.X)
	if err != nil {
		return err
	}
	var sum frontend.Variable = 0
	for i := c.n - 1; i >= 0; i-- {
		sum = api.Add(api.Mul(sum, 4), out[i])
		api.ToBinary(out[i], 3)
	}
	api.AssertIsEqual(sum, c.X)
	return nil
}

// inStep takes n outputs of which the one at i is i+1 times the first, and
// nothing says what the first is.
type inStep struct {
	X frontend.Variable
	n int
}

func (c *inStep) Define(api frontend.API) error {
	out, err := api.Compiler().NewHint(multiples, c.n, c.X)
	if err != nil {
		return err
	}
	for i, o := range out {
		api.AssertIsEqual(o, api.Mul(out[0], i+1))
	}
	return nil
}

// swapped is a division whose hint returns the remainder first and whose
// quotient is held to nothing.
type swapped struct {
	Dividend, Divisor frontend.Variable
}

func (c *swapped) Define(api frontend.API) error {
	out, err := api.Compiler().NewHint(remDiv, 2, c.Dividend, c.Divisor)
	if err != nil {
		return err
	}
	api.AssertIsEqual(api.Add(api.Mul(out[1], c.Divisor), out[0]), c.Dividend)
	api.ToBinary(out[0], 8)
	return nil
}

// publishedTwice publishes what a hint returns, and twice that.
type publishedTwice struct {
	Once  frontend.Variable `gnark:",public"`
	Twice frontend.Variable `gnark:",public"`
	Seed  frontend.Variable
}

func (c *publishedTwice) Define(api frontend.API) error {
	out, err := api.Compiler().NewHint(circuits.IdentityHint, 1, c.Seed)
	if err != nil {
		return err
	}
	api.AssertIsEqual(out[0], c.Once)
	api.AssertIsEqual(api.Mul(out[0], 2), c.Twice)
	return nil
}

// sumOfTwo gives each of its inputs to a hint and holds the outputs to their
// sum alone.
type sumOfTwo struct {
	A, B frontend.Variable
}

func (c *sumOfTwo) Define(api frontend.API) error {
	a, err := api.Compiler().NewHint(circuits.IdentityHint, 1, c.A)
	if err != nil {
		return err
	}
	b, err := api.Compiler().NewHint(circuits.IdentityHint, 1, c.B)
	if err != nil {
		return err
	}
	api.AssertIsEqual(api.Add(a[0], b[0]), api.Add(c.A, c.B))
	return nil
}

// givenEach gives each of its inputs to a call of a hint. It asserts that the
// quotient of the first is 3, and what the second returns it takes for the
// quotient and the remainder of A.
type givenEach struct {
	A frontend.Variable `gnark:",public"`
	B frontend.Variable
}

func (c *givenEach) Define(api frontend.API) error {
	first, err := api.Compiler().NewHint(quads, 2, c.A)
	if err != nil {
		return err
	}
	api.AssertIsEqual(first[0], 3)
	out, err := api.Compiler().NewHint(quads, 2, c.B)
	if err != nil {
		return err
	}
	adds(api, c.A, out[0], out[1])
	return nil
}

// tight is a division whose remainder is held to 2 bits, fewer than it takes
// to add the divisor 5 to it, and whose quotient is given to take.
type tight struct {
	Dividend, Divisor frontend.Variable
	take              func(api frontend.API, quotient frontend.Variable) error
}

func (c *tight) Define(api frontend.API) error {
	out, err := api.Compiler().NewHint(circuits.DivModHint, 2, c.Dividend, c.Divisor)
	if err != nil {
		return err
	}
	api.AssertIsEqual(api.Add(api.Mul(out[0], c.Divisor), out[1]), c.Dividend)
	api.ToBinary(out[1], 2)
	return c.take(api, out[0])
}

// farRelation asks for 200 copies of X, gives their sum to a chain of
// constraints, and only then asserts that the first two add up to 2⋅X.
type farRelation struct {
	X, K   frontend.Variable
	length int
}

func (c *farRelation) Define(api frontend.API) error {
	out, err := api.Compiler().NewHint(copyAll, 200, c.X)
	if err != nil {
		return err
	}
	var sum frontend.Variable = 0
	for _, o := range out {
		sum = api.Add(sum, o)
	}
	for i := 0; i < c.length; i++ {
		sum = api.Mul(sum, c.K)
	}
	api.AssertIsEqual(api.Add(out[0], api.Mul(out[1], 3)), api.Mul(c.X, 4))
	return nil
}

func TestMutateHintsMakesMutationsFromTheConstraints(t *testing.T) {
	reason := func(word string) gnarkspect.NotChecked { return gnarkspect.NotChecked{Reason: word, NbCalls: 1} }
	x := uint64(3<<32 + 5)
	quarter := func(ask func(api frontend.API, c *quartered, out, again []frontend.Variable) error) *quartered {
		return &quartered{ask: ask}
	}
	loose := func(frontend.API, frontend.Variable) error { return nil }
	cases := []struct {
		name                string
		circuit, assignment frontend.Circuit
		outputs             []string
		// The mutations of the circuit's own hints, how many of them were made
		// from the constraints, and how many were accepted.
		mutations, made, accepted int
		want                      []string
		notChecked                []gnarkspect.NotChecked
	}{
		{
			// 5 values for each output and 4 pairs that X moves. The
			// constraint that adds the limbs up leaves one direction, which
			// moves the low limb by 2^32 for 1 of the high one: 4 more, with
			// 1 or -1 for either.
			name:    "a low limb that is held to too many bits",
			circuit: &circuits.WideLowLimb{}, assignment: &circuits.WideLowLimb{X: x},
			mutations: 18, made: 4, accepted: 1,
			want: []string{"LimbsHint[0 1] [3 5] -> [2 4294967301]"},
		},
		{
			// The low limb can be 6 or 4.
			name:    "a high limb that is held to nothing",
			circuit: &circuits.FreeHighLimb{}, assignment: &circuits.FreeHighLimb{X: x},
			mutations: 18, made: 4, accepted: 2,
			want: []string{"LimbsHint[0 1] [3 5] -> [" + minusFraction(3, 1<<32) + " 6]"},
		},
		{
			name:    "both limbs held to their bits",
			circuit: &circuits.HeldLimbs{}, assignment: &circuits.HeldLimbs{X: x},
			mutations: 18, made: 4,
		},
		{
			// The 17 of PublishedQuotient, and 57 that move Twice: no value
			// they set it to is the 6 it has. From the constraints, the
			// quotient by 1 with the remainder by 5 and Twice by 2, the
			// other way round, and with 1 for the remainder or for Twice.
			name:    "a result that is twice an output",
			circuit: &circuits.DoubledQuotient{}, assignment: &circuits.DoubledQuotient{Dividend: 17, Divisor: 5, Twice: 6},
			outputs:   []string{"Twice"},
			mutations: 80, made: 6, accepted: 1,
			want: []string{"DivModHint[0 1] [3 2] -> [2 7], Twice 6 -> 4"},
		},
		{
			name:    "the same with the remainder held below the divisor",
			circuit: &circuits.BoundedDoubledQuotient{}, assignment: &circuits.BoundedDoubledQuotient{Dividend: 17, Divisor: 5, Twice: 6},
			outputs:   []string{"Twice"},
			mutations: 80, made: 6,
		},
		{
			// Dividend is an input of the call, which is made with another
			// value when it moves. Nothing is made for it.
			name:    "a named input that the call is given",
			circuit: &circuits.DoubledQuotient{}, assignment: &circuits.DoubledQuotient{Dividend: 17, Divisor: 5, Twice: 6},
			outputs:    []string{"Dividend"},
			mutations:  74,
			notChecked: []gnarkspect.NotChecked{{Reason: gnarkspect.NotCheckedCallNotMade, NbCalls: 1, NbMutations: 57}},
		},
		{
			// Both calls get 13. With another A the first is made with that
			// value and has the quotient 3 for 12 to 15, and the second still
			// returns what it is made to. Without the constraints there are 8
			// values, 4 pairs, and with A 8, 8 and 29; of them the remainder 2
			// or 0 with 14 or 12 for A is accepted. With A as it is the
			// quotient has to be 3, and nothing is made. With another A the
			// relation gives 4: the quotient by 1 with A by 4, which the first
			// call does not allow, and by 1/4 with A by 1.
			name:    "a named input that one of two equal calls is given",
			circuit: &givenEach{}, assignment: &givenEach{A: 13, B: 13},
			outputs:   []string{"A"},
			mutations: 61, made: 4, accepted: 4,
			want: []string{
				"quads[1] [1] -> [2], A 13 -> 14",
				"quads[0] [3] -> [" + minusFraction(3, -4) + "], A 13 -> 14",
			},
		},
		{
			// 12 values for the outputs 2, 1 and 13 and 24 pairs. One coin of
			// 100 less is 11 of 10 more and 10 of 1 less.
			name:    "three outputs that move together",
			circuit: &circuits.AnyCoins{}, assignment: &circuits.AnyCoins{Amount: 223, Count: 16},
			mutations: 42, made: 6, accepted: 1,
			want: []string{"CoinsHint[0 1 2] [2 1 13] -> [1 12 3]"},
		},
		{
			name:    "the same with the coins of 10 held to 10",
			circuit: &circuits.FewestTens{}, assignment: &circuits.FewestTens{Amount: 223, Count: 16},
			mutations: 42, made: 6,
		},
		{
			// 13 = 3⋅4 + 1 = 2⋅4 + 5, asked as K⋅(3⋅4 + 1 - 13) = 0. Of the
			// outputs 3 and 1, 5 and 3 values, and 4 pairs.
			name: "a relation that is multiplied by an input",
			circuit: quarter(func(api frontend.API, c *quartered, out, _ []frontend.Variable) error {
				api.AssertIsEqual(api.Mul(c.K, api.Sub(api.Add(api.Mul(out[0], 4), out[1]), c.X)), 0)
				api.ToBinary(out[0], 4)
				api.ToBinary(out[1], 4)
				return nil
			}),
			assignment: &quartered{X: 13, K: 7},
			mutations:  16, made: 4, accepted: 1,
			want: []string{"quads[0 1] [3 1] -> [2 5]"},
		},
		{
			// The solver gives both calls the same outputs, and one relation
			// has the quotient of the first and the remainder of the second.
			name: "two calls with the same input",
			circuit: &quartered{twice: true, ask: func(api frontend.API, c *quartered, out, again []frontend.Variable) error {
				adds(api, c.X, out[0], again[1])
				for _, o := range []frontend.Variable{out[0], out[1], again[0], again[1]} {
					api.ToBinary(o, 4)
				}
				return nil
			}},
			assignment: &quartered{X: 13, K: 0},
			mutations:  16, made: 4, accepted: 1,
			want: []string{"quads[0 1] [3 1] -> [2 5]"},
		},
		{
			// What copyAll makes of the remainder is for the hint to say. Its
			// output is held to the remainder: 3 values, all rejected.
			name: "a later call that is given an output",
			circuit: quarter(func(api frontend.API, c *quartered, out, _ []frontend.Variable) error {
				adds(api, c.X, out[0], out[1])
				api.ToBinary(out[0], 4)
				copied, err := api.Compiler().NewHint(copyAll, 1, out[1])
				if err != nil {
					return err
				}
				api.ToBinary(copied[0], 4)
				api.AssertIsEqual(copied[0], out[1])
				return nil
			}),
			assignment: &quartered{X: 13, K: 0},
			mutations:  19, made: 4, accepted: 1,
			want: []string{"quads[0 1] [3 1] -> [2 5]"},
		},
		{
			// The sum of the outputs and 0 times what another hint returns of
			// the remainder. That may move as it likes: the relation is read,
			// and its 4 steps are made and accepted, as are the 3 values for
			// the other hint.
			name: "a relation with a value of another hint that is multiplied by 0",
			circuit: quarter(func(api frontend.API, c *quartered, out, _ []frontend.Variable) error {
				copied, err := api.Compiler().NewHint(copyAll, 1, out[1])
				if err != nil {
					return err
				}
				adds(api, c.X, out[0], api.Add(out[1], api.Mul(copied[0], c.K)))
				return nil
			}),
			assignment: &quartered{X: 13, K: 0},
			mutations:  19, made: 4, accepted: 7,
			want: []string{"copyAll[0] [1] -> [2]", "quads[0 1] [3 1] -> [4 " + minus(3) + "]"},
		},
		{
			// A commitment to the outputs adds rows to a SparseR1CS that the
			// solver does not check. They ask nothing of the outputs.
			name: "outputs that are committed to",
			circuit: quarter(func(api frontend.API, c *quartered, out, _ []frontend.Variable) error {
				if _, err := api.Compiler().(frontend.Committer).Commit(out[0], out[1]); err != nil {
					return err
				}
				adds(api, c.X, out[0], out[1])
				return nil
			}),
			assignment: &quartered{X: 13, K: 0},
			mutations:  16, made: 4, accepted: 4,
			want: []string{"quads[0 1] [3 1] -> [4 " + minus(3) + "]"},
		},
		{
			// 5 = 1⋅4 + 1. Each output is held to 0 and 1 by one constraint,
			// that it times itself less 1 is 0, which refuses all 4 steps
			// along the relation: they are not made. 3 values for each output
			// and 4 pairs are left.
			name: "outputs held to one bit",
			circuit: quarter(func(api frontend.API, c *quartered, out, _ []frontend.Variable) error {
				adds(api, c.X, out[0], out[1])
				api.AssertIsBoolean(out[0])
				api.AssertIsBoolean(out[1])
				return nil
			}),
			assignment: &quartered{X: 5, K: 0},
			mutations:  10,
		},
		{
			// 4 = 1⋅4 + 0. Held to one bit and to a sum of 1, the two can
			// change places. The same step the other way gives 2 and -1, which
			// are no bits and are not made.
			name: "outputs held to one bit that can change places",
			circuit: quarter(func(api frontend.API, _ *quartered, out, _ []frontend.Variable) error {
				api.AssertIsBoolean(out[0])
				api.AssertIsBoolean(out[1])
				api.AssertIsEqual(api.Add(out[0], out[1]), 1)
				return nil
			}),
			assignment: &quartered{X: 4, K: 0},
			mutations:  10, made: 1, accepted: 1,
			want: []string{"quads[0 1] [1 0] -> [0 1]"},
		},
		{
			// 13 = 3⋅4 + 1, and 3⋅1 is 3. The product is a wire of its own, and
			// what holds that wire is not read: the 4 are made, and rejected.
			name: "a product of two outputs",
			circuit: quarter(func(api frontend.API, c *quartered, out, _ []frontend.Variable) error {
				adds(api, c.X, out[0], out[1])
				api.AssertIsEqual(api.Mul(out[0], out[1]), 3)
				return nil
			}),
			assignment: &quartered{X: 13, K: 0},
			mutations:  16, made: 4,
		},
		{
			// 2⋅3 + 3⋅1 = 9 = 2⋅0 + 3⋅3. That step moves neither output by
			// 1, so it is not among the 4, which move the other one by 2/3
			// or 3/2.
			name: "a relation with no step that moves an output by 1",
			circuit: quarter(func(api frontend.API, c *quartered, out, _ []frontend.Variable) error {
				api.AssertIsEqual(api.Add(api.Mul(out[0], 2), api.Mul(out[1], 3)), 9)
				api.ToBinary(out[0], 4)
				api.ToBinary(out[1], 4)
				return nil
			}),
			assignment: &quartered{X: 13, K: 0},
			mutations:  16, made: 4,
		},
		{
			// Each of the two is moved with the output, and never both: 5
			// values of the output, 21 more with Once and 23 with Twice.
			name:    "two results of one output",
			circuit: &publishedTwice{}, assignment: &publishedTwice{Seed: 3, Once: 3, Twice: 6},
			outputs:   []string{"Once", "Twice"},
			mutations: 49,
		},
		{
			// 13 + 7 is 12 + 8, which takes an output of each call. The calls
			// have different inputs and are replaced one at a time: 5 values
			// each, and the constraint holds one while the other stays.
			name:    "outputs of two calls in one relation",
			circuit: &sumOfTwo{}, assignment: &sumOfTwo{A: 13, B: 7},
			mutations: 10,
		},
		{
			// The catalogue moves the quotient by 1 and the remainder by the
			// divisor, and has the remainder second. The constraints give the
			// remainder by 1 as well, accepted for the same two outputs: 7
			// and 2, 3 and 3 less 1/5, 1 and 3 plus 1/5.
			name:    "outputs the catalogue has free in the other order",
			circuit: &swapped{}, assignment: &swapped{Dividend: 17, Divisor: 5},
			mutations: 19, made: 2, accepted: 3,
			want: []string{"remDiv[1 0] [3 2] -> [2 7]"},
		},
		// Two bits do not hold 2+5 or 2-5, and the quotient is what decides
		// whether the constraints give 2 more: with 1 or -1 for the
		// remainder, and 1/5 for the quotient.
		{
			name:    "a quotient that nothing holds",
			circuit: &tight{take: loose}, assignment: &tight{Dividend: 17, Divisor: 5},
			mutations: 19, made: 2, accepted: 2,
			want: []string{"DivModHint[0 1] [3 2] -> [" + minusFraction(3, 5) + " 3]"},
		},
		{
			name: "a quotient that is held to 8 bits",
			circuit: &tight{take: func(api frontend.API, q frontend.Variable) error {
				api.ToBinary(q, 8)
				return nil
			}},
			assignment: &tight{Dividend: 17, Divisor: 5},
			mutations:  17,
		},
		{
			// The fraction does not fit in 200 bits either, but it could in
			// that many of the field's 254, so the 2 are made, and rejected.
			name: "a quotient that is held to 200 bits",
			circuit: &tight{take: func(api frontend.API, q frontend.Variable) error {
				api.ToBinary(q, 200)
				return nil
			}},
			assignment: &tight{Dividend: 17, Divisor: 5},
			mutations:  19, made: 2,
		},
		{
			name: "a quotient that is asked whether it is 0",
			circuit: &tight{take: func(api frontend.API, q frontend.Variable) error {
				api.AssertIsEqual(api.IsZero(q), 0)
				return nil
			}},
			assignment: &tight{Dividend: 17, Divisor: 5},
			mutations:  19, made: 2, accepted: 2,
			want: []string{"DivModHint[0 1] [3 2] -> [" + minusFraction(3, 5) + " 3]"},
		},
		{
			name: "a quotient that is taken apart whole",
			circuit: &tight{take: func(api frontend.API, q frontend.Variable) error {
				api.ToBinary(q)
				return nil
			}},
			assignment: &tight{Dividend: 17, Divisor: 5},
			mutations:  19, made: 2, accepted: 2,
			want: []string{"DivModHint[0 1] [3 2] -> [" + minusFraction(3, 5) + " 3]"},
		},
		{
			// copyAll holds nothing by itself: its 2 outputs, 5 values each,
			// can be anything.
			name: "a quotient that a hint of the circuit's own takes",
			circuit: &tight{take: func(api frontend.API, q frontend.Variable) error {
				_, err := api.Compiler().NewHint(copyAll, 2, q)
				return err
			}},
			assignment: &tight{Dividend: 17, Divisor: 5},
			mutations:  33, made: 2, accepted: 16,
			want: []string{
				"DivModHint[0 1] [3 2] -> [" + minusFraction(3, 5) + " 3]",
				"copyAll[0] [3] -> [4]", "copyAll[1] [3] -> [4]",
			},
		},
		{
			// 1365 is 1 six times in base 4. Of the 15 pairs of digits, each a
			// direction, 4 mutations; 3 values for each digit. One digit can
			// be 5 with the next at 0.
			name:    "six outputs in one relation",
			circuit: &digits{n: 6}, assignment: &digits{X: 1365},
			mutations: 78, made: 60, accepted: 5,
			want: []string{
				"firstDigits[0 1] [1 1] -> [5 0]", "firstDigits[1 2] [1 1] -> [5 0]", "firstDigits[2 3] [1 1] -> [5 0]",
				"firstDigits[3 4] [1 1] -> [5 0]", "firstDigits[4 5] [1 1] -> [5 0]",
			},
			notChecked: []gnarkspect.NotChecked{reason(gnarkspect.NotCheckedManyOutputs)},
		},
		{
			// With seven, each digit but the first moves with the one before
			// it alone: 6 directions of 21.
			name:    "seven outputs in one relation",
			circuit: &digits{n: 7}, assignment: &digits{X: 5461},
			mutations: 45, made: 24, accepted: 6,
			want: []string{
				"firstDigits[0 1] [1 1] -> [5 0]", "firstDigits[1 2] [1 1] -> [5 0]", "firstDigits[2 3] [1 1] -> [5 0]",
				"firstDigits[3 4] [1 1] -> [5 0]", "firstDigits[4 5] [1 1] -> [5 0]", "firstDigits[5 6] [1 1] -> [5 0]",
			},
			notChecked: []gnarkspect.NotChecked{reason(gnarkspect.NotCheckedManyOutputs), reason(gnarkspect.NotCheckedManyDirections)},
		},
		{
			// X is 3, so the outputs are 3, 6, 9 and so on, with 5 values
			// each. They move together, by 1, 2, 3 and so on, and each of 16
			// can be the one that moves by 1.
			name:    "sixteen outputs in one direction",
			circuit: &inStep{n: 16}, assignment: &inStep{X: 3},
			mutations: 112, made: 32, accepted: 32,
			want:       []string{"multiples" + stepsOfThree(16)},
			notChecked: []gnarkspect.NotChecked{reason(gnarkspect.NotCheckedManyOutputs)},
		},
		{
			name:    "seventeen outputs in one direction",
			circuit: &inStep{n: 17}, assignment: &inStep{X: 3},
			mutations: 117, made: 32, accepted: 32,
			want:       []string{"multiples" + stepsOfThree(17)},
			notChecked: []gnarkspect.NotChecked{reason(gnarkspect.NotCheckedManyOutputs), reason(gnarkspect.NotCheckedManyDirections)},
		},
	}
	for _, b := range builders {
		for _, c := range cases {
			t.Run(b.name+"/"+c.name, func(t *testing.T) {
				_, r := mutateCompiled(t, b.compile, c.circuit, c.assignment, gnarkspect.MutateOptions{Hints: constraintHints(), Outputs: c.outputs})
				made, tried := 0, 0
				notChecked := []gnarkspect.NotChecked{}
				for _, h := range r.Hints {
					if h.InGnark() {
						continue
					}
					made += h.NbFromConstraints
					tried += h.NbFromConstraintsTried
					notChecked = append(notChecked, h.NotChecked...)
				}
				if r.NbMutations != c.mutations || r.NbTried != c.mutations || made != c.made || tried != c.made {
					t.Errorf("%d of %d mutations tried, %d of %d made from the constraints; want %d, and %d made from the constraints",
						r.NbTried, r.NbMutations, tried, made, c.mutations, c.made)
				}
				if r.NbAccepted != c.accepted {
					t.Errorf("%d accepted, want %d", r.NbAccepted, c.accepted)
				}
				if got := free(r); !equal(got, c.want) {
					t.Errorf("findings = %q, want %q", got, c.want)
				}
				if len(notChecked) != len(c.notChecked) || len(notChecked) > 0 && !reflect.DeepEqual(notChecked, c.notChecked) {
					t.Errorf("NotChecked = %+v, want %+v", notChecked, c.notChecked)
				}
			})
		}
	}
}

// minus returns -v in the field, the way a finding holds it.
func minus(v int64) string {
	return new(big.Int).Sub(ecc.BN254.ScalarField(), big.NewInt(v)).String()
}

// minusFraction returns v - 1/d in the field, the way a finding holds it.
func minusFraction(v, d int64) string {
	p := ecc.BN254.ScalarField()
	f := new(big.Int).ModInverse(big.NewInt(d), p)
	f.Sub(big.NewInt(v), f)
	return f.Mod(f, p).String()
}

// stepsOfThree is what free prints of n outputs that are 3, 6, 9 and so on and
// that a mutation makes 4, 8, 12 and so on.
func stepsOfThree(n int) string {
	var at, from, to []string
	for i := int64(0); i < int64(n); i++ {
		at = append(at, big.NewInt(i).String())
		from = append(from, big.NewInt(3*i+3).String())
		to = append(to, big.NewInt(4*i+4).String())
	}
	list := func(s []string) string { return "[" + strings.Join(s, " ") + "]" }
	return list(at) + " " + list(from) + " -> " + list(to)
}

// Everything there is without the constraints comes first, then what they give
// for the witness as it is, then what they give that moves a public input. The
// 74 of DoubledQuotient without them and the 6 with them are those of the
// test above, and the one accepted is the second of the 6.
func TestMutateHintsTriesTheMutationsFromTheConstraintsLast(t *testing.T) {
	for _, b := range builders {
		for _, c := range []struct{ maxRuns, tried, accepted int }{{74, 0, 0}, {75, 1, 0}, {76, 2, 1}, {80, 6, 1}} {
			_, r := mutateCompiled(t, b.compile, &circuits.DoubledQuotient{},
				&circuits.DoubledQuotient{Dividend: 17, Divisor: 5, Twice: 6},
				gnarkspect.MutateOptions{Hints: fixtureHints, Outputs: []string{"Twice"}, MaxRuns: c.maxRuns})
			for _, h := range r.Hints {
				if h.InGnark() {
					continue
				}
				if h.NbFromConstraints != 6 || h.NbFromConstraintsTried != c.tried || r.NbAccepted != c.accepted {
					t.Errorf("%s, %d runs: %d of %d from the constraints tried, %d accepted; want %d of 6 and %d",
						b.name, c.maxRuns, h.NbFromConstraintsTried, h.NbFromConstraints, r.NbAccepted, c.tried, c.accepted)
				}
			}
		}
		// Without a named input, the 14 there are without the constraints
		// come first as well.
		_, r := mutateCompiled(t, b.compile, &circuits.WideLowLimb{}, &circuits.WideLowLimb{X: uint64(3<<32 + 5)},
			gnarkspect.MutateOptions{Hints: constraintHints(), MaxRuns: 14})
		if r.NbMutations != 18 || r.NbAccepted != 0 {
			t.Errorf("%s: %d accepted in 14 of %d mutations, want none in 14 of 18", b.name, r.NbAccepted, r.NbMutations)
		}
	}
}

// Each constraint of the chain has one wire that moves with 200 outputs, so
// 24,500 of them are under 5,000,000 terms and 25,100 are over. The relation
// after the chain gives 4 mutations when it is reached.
func TestMutateHintsReadsUpToALimit(t *testing.T) {
	for _, b := range builders {
		for _, c := range []struct {
			length, made int
			cut          bool
		}{{24500, 4, false}, {25100, 0, true}} {
			_, r := mutateCompiled(t, b.compile, &farRelation{length: c.length}, &farRelation{X: 9, K: 1},
				gnarkspect.MutateOptions{Hints: constraintHints(), MaxRuns: 1})
			cut := false
			for _, n := range r.Hints[0].NotChecked {
				cut = cut || n.Reason == gnarkspect.NotCheckedManyConstraints
			}
			if r.Hints[0].NbFromConstraints != c.made || cut != c.cut {
				t.Errorf("%s, %d constraints: %d made from the constraints and cut %v, want %d and %v",
					b.name, c.length, r.Hints[0].NbFromConstraints, cut, c.made, c.cut)
			}
		}
	}
}

// onlySolves hides everything of a system but whether it is solved.
type onlySolves struct{ cs constraint.ConstraintSystem }

func (s onlySolves) IsSolved(w witness.Witness, opts ...solver.Option) error {
	return s.cs.IsSolved(w, opts...)
}

// noValues has the layout of a compiled system and gives a solution without
// the values of the wires.
type noValues struct{ constraint.ConstraintSystem }

func (s noValues) Solve(w witness.Witness, opts ...solver.Option) (interface{}, error) {
	return struct{}{}, s.ConstraintSystem.IsSolved(w, opts...)
}

func TestMutateHintsSaysWhenTheConstraintsWereNotRead(t *testing.T) {
	for _, b := range builders {
		ccs, err := b.compile(&circuits.WideLowLimb{})
		if err != nil {
			t.Fatalf("%s: compile: %v", b.name, err)
		}
		w, err := frontend.NewWitness(&circuits.WideLowLimb{X: uint64(3<<32 + 5)}, ecc.BN254.ScalarField())
		if err != nil {
			t.Fatalf("%s: witness: %v", b.name, err)
		}
		for name, cs := range map[string]gnarkspect.Solvable{"only IsSolved": onlySolves{ccs}, "no values": noValues{ccs}} {
			r, err := gnarkspect.MutateHints(cs, w, gnarkspect.MutateOptions{Hints: constraintHints()})
			if err != nil {
				t.Fatalf("%s, %s: MutateHints: %v", b.name, name, err)
			}
			// The 14 there are without the constraints are tried as before.
			if r.NbMutations != 14 || r.NbTried != 14 || r.NbAccepted != 0 {
				t.Errorf("%s, %s: %d of %d mutations tried, %d accepted; want 14 of 14 and none", b.name, name, r.NbTried, r.NbMutations, r.NbAccepted)
			}
			for _, h := range r.Hints {
				want := []gnarkspect.NotChecked{{Reason: gnarkspect.NotCheckedNotRead, NbCalls: 1}}
				if h.InGnark() {
					want = []gnarkspect.NotChecked{{Reason: gnarkspect.NotCheckedGnarkHints, NbCalls: h.NbCalls}}
				}
				if !reflect.DeepEqual(h.NotChecked, want) || h.NbFromConstraints != 0 {
					t.Errorf("%s, %s: %s: NotChecked = %+v with %d from the constraints, want %+v and none",
						b.name, name, h.Hint, h.NotChecked, h.NbFromConstraints, want)
				}
			}
		}
	}
}
