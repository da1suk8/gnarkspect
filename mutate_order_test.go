package gnarkspect_test

import (
	"reflect"
	"testing"

	"github.com/consensys/gnark/frontend"
	"github.com/da1suk8/gnarkspect"
	"github.com/da1suk8/gnarkspect/internal/circuits"
)

// Like mutate_test.go, this file is compiled against every supported gnark
// release, and every case runs on both constraint shapes.
//
// MaxRuns cuts short the mutations there are for every call. With GnarkHints
// those of gnark's own hints are among them, and a circuit that decomposes a
// few values into bits has more of those than DefaultMaxRuns. The mutations
// of the hints that are not gnark's are tried before them.

// divideAmongBits divides with DivModHint and holds the quotient and the
// remainder to 8 bits each, and not the remainder below the divisor: of what
// there is for every call, the one mutation that is accepted moves the two
// together. Each of wide is decomposed into 100 bits by a hint of gnark's own.
func divideAmongBits(api frontend.API, dividend, divisor frontend.Variable, wide []frontend.Variable) (quotient frontend.Variable, err error) {
	out, err := api.Compiler().NewHint(circuits.DivModHint, 2, dividend, divisor)
	if err != nil {
		return nil, err
	}
	api.AssertIsEqual(api.Add(api.Mul(out[0], divisor), out[1]), dividend)
	api.ToBinary(out[0], 8)
	api.ToBinary(out[1], 8)
	for _, w := range wide {
		api.ToBinary(w, 100)
	}
	return out[0], nil
}

// divisionAmongBits keeps the quotient to itself.
type divisionAmongBits struct {
	Dividend, Divisor frontend.Variable `gnark:",public"`
	Wide              []frontend.Variable
}

func (c *divisionAmongBits) Define(api frontend.API) error {
	_, err := divideAmongBits(api, c.Dividend, c.Divisor, c.Wide)
	return err
}

// quotientAmongBits publishes the quotient, as circuits.PublishedQuotient
// does.
type quotientAmongBits struct {
	Dividend, Divisor, Quotient frontend.Variable `gnark:",public"`
	Wide                        []frontend.Variable
}

func (c *quotientAmongBits) Define(api frontend.API) error {
	quotient, err := divideAmongBits(api, c.Dividend, c.Divisor, c.Wide)
	if err != nil {
		return err
	}
	api.AssertIsEqual(quotient, c.Quotient)
	return nil
}

// wideValues are n values of 100 bits or fewer.
func wideValues(n int) []frontend.Variable {
	out := make([]frontend.Variable, n)
	for i := range out {
		out[i] = 1000*i + 11
	}
	return out
}

// amongBits are the two circuits with n values decomposed, each with its
// witness, the public inputs to name as outputs, how many mutations there
// are for every call of DivModHint, and the finding when all of them are
// tried.
func amongBits(n int) []struct {
	name                string
	circuit, assignment frontend.Circuit
	outputs             []string
	own                 int
	want                []string
} {
	return []struct {
		name                string
		circuit, assignment frontend.Circuit
		outputs             []string
		own                 int
		want                []string
	}{
		{
			// The 17 of circuits.UnboundedRemainder.
			name:       "the quotient kept",
			circuit:    &divisionAmongBits{Wide: make([]frontend.Variable, n)},
			assignment: &divisionAmongBits{Dividend: 17, Divisor: 5, Wide: wideValues(n)},
			own:        17,
			want:       []string{"DivModHint[0 1] [3 2] -> [2 7]"},
		},
		{
			// The 17 and the 54 that move Quotient of
			// circuits.PublishedQuotient.
			name:       "the quotient published",
			circuit:    &quotientAmongBits{Wide: make([]frontend.Variable, n)},
			assignment: &quotientAmongBits{Dividend: 17, Divisor: 5, Quotient: 3, Wide: wideValues(n)},
			outputs:    []string{"Quotient"},
			own:        71,
			want:       []string{"DivModHint[0 1] [3 2] -> [2 7], Quotient 3 -> 2"},
		},
	}
}

// catalogued is how many of the mutations of a hint, and of those that were
// tried, are the ones there are for every call: all but the ones made from
// the constraints.
func catalogued(h gnarkspect.MutatedHint) (mutations, tried int) {
	return h.NbMutations - h.NbFromConstraints, h.NbTried - h.NbFromConstraintsTried
}

// With GnarkHints, a run that MaxRuns cuts short tries the mutations of the
// hints that are not gnark's before any of gnark's own: of DivModHint it
// reports what it reports without GnarkHints, and no mutation of a hint of
// gnark's own is tried while one of DivModHint is left.
func TestMutateHintsTriesOtherHintsBeforeGnarksOwn(t *testing.T) {
	const divMod = "github.com/da1suk8/gnarkspect/internal/circuits.DivModHint"
	for _, b := range builders {
		for _, c := range amongBits(8) {
			for _, maxRuns := range []int{0, 1, 9, 10, 16, 17, 18, 40, 70, 71, 72, 200} {
				limit := maxRuns
				if limit == 0 {
					limit = gnarkspect.DefaultMaxRuns
				}
				run := func(gnarkHints bool) (*gnarkspect.MutationReport, gnarkspect.MutatedHint) {
					r, err := mutate(t, b.compile, c.circuit, c.assignment,
						gnarkspect.MutateOptions{Hints: fixtureHints, GnarkHints: gnarkHints, Outputs: c.outputs, MaxRuns: maxRuns})
					if err != nil {
						t.Fatalf("%s, %s, %d runs: MutateHints: %v", b.name, c.name, maxRuns, err)
					}
					for _, h := range r.Hints {
						if h.Hint == divMod {
							return r, h
						}
					}
					t.Fatalf("%s, %s, %d runs: no hint %s among %+v", b.name, c.name, maxRuns, divMod, r.Hints)
					return nil, gnarkspect.MutatedHint{}
				}
				with, own := run(true)
				without, alone := run(false)

				// The run is one that MaxRuns cuts short.
				all, tried, gnarks := 0, 0, 0
				for _, h := range with.Hints {
					m, n := catalogued(h)
					all, tried = all+m, tried+n
					if h.InGnark() {
						gnarks += n
					}
				}
				if all <= limit || tried != limit {
					t.Fatalf("%s, %s, %d runs: %d of %d mutations there are for every call were tried, want %d of more than %d",
						b.name, c.name, maxRuns, tried, all, limit, limit)
				}

				if !reflect.DeepEqual(own, alone) {
					t.Errorf("%s, %s, %d runs: with GnarkHints the hint has\n%+v\nand without\n%+v", b.name, c.name, maxRuns, own, alone)
				}
				if got, want := free(with), free(without); !equal(got, want) {
					t.Errorf("%s, %s, %d runs: findings with GnarkHints = %q, without %q", b.name, c.name, maxRuns, got, want)
				}
				ownAll, ownTried := catalogued(own)
				want := c.own
				if want > limit {
					want = limit
				}
				if ownAll != c.own || ownTried != want {
					t.Errorf("%s, %s, %d runs: %d of %d mutations of the hint tried, want %d of %d", b.name, c.name, maxRuns, ownTried, ownAll, want, c.own)
				}
				if ownTried < ownAll && gnarks != 0 {
					t.Errorf("%s, %s, %d runs: %d mutations of gnark's own hints tried, and %d of %d of the hint",
						b.name, c.name, maxRuns, gnarks, ownTried, ownAll)
				}
				if ownTried == ownAll {
					if got := free(with); !equal(got, c.want) {
						t.Errorf("%s, %s, %d runs: findings = %q, want %q", b.name, c.name, maxRuns, got, c.want)
					}
					if len(own.NotChecked) != 0 {
						t.Errorf("%s, %s, %d runs: NotChecked = %+v, want nothing", b.name, c.name, maxRuns, own.NotChecked)
					}
				}
			}
		}
	}
}

// A run that MaxRuns does not cut short tries every mutation, those of
// gnark's own hints among them, and finds what the run without GnarkHints
// finds. The decompositions of 3 and 2 into 8 bits and of 11 into 100 have
// 238 mutations that keep the witness, 2 for a bit that is 0 and 3 for one
// that is 1, and 1068 more that move Quotient.
func TestMutateHintsTriesEveryMutationWithinMaxRuns(t *testing.T) {
	for _, b := range builders {
		for i, c := range amongBits(1) {
			all := c.own + []int{238, 238 + 1068}[i]
			for _, maxRuns := range []int{all, all + 1, 2 * all} {
				r, err := mutate(t, b.compile, c.circuit, c.assignment,
					gnarkspect.MutateOptions{Hints: fixtureHints, GnarkHints: true, Outputs: c.outputs, MaxRuns: maxRuns})
				if err != nil {
					t.Fatalf("%s, %s, %d runs: MutateHints: %v", b.name, c.name, maxRuns, err)
				}
				mutations, tried := 0, 0
				for _, h := range r.Hints {
					m, n := catalogued(h)
					mutations, tried = mutations+m, tried+n
					for _, n := range h.NotChecked {
						if n.Reason == gnarkspect.NotCheckedMaxRuns {
							t.Errorf("%s, %s, %d runs: %s has %+v", b.name, c.name, maxRuns, h.Hint, n)
						}
					}
				}
				if mutations != all || tried != all || r.NbTried != r.NbMutations {
					t.Errorf("%s, %s, %d runs: %d of %d mutations there are for every call tried, %d of %d in all; want %d of %d, and all",
						b.name, c.name, maxRuns, tried, mutations, r.NbTried, r.NbMutations, all, all)
				}
				if got := free(r); !equal(got, c.want) {
					t.Errorf("%s, %s, %d runs: findings = %q, want %q", b.name, c.name, maxRuns, got, c.want)
				}
			}
		}
	}
}
