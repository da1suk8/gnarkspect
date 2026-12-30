package gnarkspect_test

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
	"github.com/da1suk8/gnarkspect"
	"github.com/da1suk8/gnarkspect/internal/circuits"
)

// Like mutate_test.go, this file is compiled against every supported gnark
// release, and every case runs on both constraint shapes.
//
// MaxRuns cuts short the mutations there are for every call. With GnarkHints
// those of gnark's own hints are among them, and a circuit that decomposes a
// few values into bits has more of those than DefaultMaxRuns. They have
// MaxRuns runs of their own, and so have the mutations of the other hints.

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

// sides adds up, for the hints that are not gnark's own and for gnark's own,
// the mutations there are for every call and how many of them were tried.
func sides(r *gnarkspect.MutationReport) (all, tried [2]int) {
	for _, h := range r.Hints {
		side := 0
		if h.InGnark() {
			side = 1
		}
		m, n := catalogued(h)
		all[side], tried[side] = all[side]+m, tried[side]+n
	}
	return all, tried
}

// eachSideWithinMaxRuns checks that a run with GnarkHints tried, of the
// mutations there are for every call, the first limit of the hints that are
// not gnark's own and the first limit of gnark's own, or all there are of a
// side that has no more.
func eachSideWithinMaxRuns(t *testing.T, what string, r *gnarkspect.MutationReport, limit int) (all, tried [2]int) {
	t.Helper()
	all, tried = sides(r)
	for side, name := range []string{"the hints that are not gnark's own", "gnark's own hints"} {
		want := all[side]
		if want > limit {
			want = limit
		}
		if tried[side] != want {
			t.Errorf("%s: %d of the %d mutations there are for every call of %s were tried, want %d", what, tried[side], all[side], name, want)
		}
	}
	if got, want := r.NbTried-r.NbFromConstraintsTried, tried[0]+tried[1]; got != want {
		t.Errorf("%s: %d mutations tried that are not made from the constraints, and %d hint by hint", what, got, want)
	}
	return all, tried
}

// With GnarkHints, a run that MaxRuns cuts short gives the mutations of
// gnark's own hints MaxRuns runs of their own: of DivModHint it reports what
// it reports without GnarkHints, and finds what that run finds, however many
// mutations the decompositions have.
func TestMutateHintsGivesGnarksOwnHintsRunsOfTheirOwn(t *testing.T) {
	const divMod = "github.com/da1suk8/gnarkspect/internal/circuits.DivModHint"
	for _, b := range builders {
		for _, c := range amongBits(8) {
			for _, maxRuns := range []int{0, 1, 9, 10, 16, 17, 18, 40, 70, 71, 72, 200} {
				limit := maxRuns
				if limit == 0 {
					limit = gnarkspect.DefaultMaxRuns
				}
				what := fmt.Sprintf("%s, %s, %d runs", b.name, c.name, maxRuns)
				run := func(gnarkHints bool) (*gnarkspect.MutationReport, gnarkspect.MutatedHint) {
					r, err := mutate(t, b.compile, c.circuit, c.assignment,
						gnarkspect.MutateOptions{Hints: fixtureHints, GnarkHints: gnarkHints, Outputs: c.outputs, MaxRuns: maxRuns})
					if err != nil {
						t.Fatalf("%s: MutateHints: %v", what, err)
					}
					for _, h := range r.Hints {
						if h.Hint == divMod {
							return r, h
						}
					}
					t.Fatalf("%s: no hint %s among %+v", what, divMod, r.Hints)
					return nil, gnarkspect.MutatedHint{}
				}
				with, own := run(true)
				without, alone := run(false)

				// The run is one that MaxRuns cuts short: gnark's own hints
				// have more mutations than that.
				all, tried := eachSideWithinMaxRuns(t, what, with, limit)
				if all[1] <= limit {
					t.Fatalf("%s: gnark's own hints have %d mutations for every call, want more than %d", what, all[1], limit)
				}

				if !reflect.DeepEqual(own, alone) {
					t.Errorf("%s: with GnarkHints the hint has\n%+v\nand without\n%+v", what, own, alone)
				}
				if got, want := free(with), free(without); !equal(got, want) {
					t.Errorf("%s: findings with GnarkHints = %q, without %q", what, got, want)
				}
				if all[0] != c.own {
					t.Errorf("%s: the hint has %d mutations for every call, want %d", what, all[0], c.own)
				}
				if tried[0] == all[0] {
					if got := free(with); !equal(got, c.want) {
						t.Errorf("%s: findings = %q, want %q", what, got, c.want)
					}
					if len(own.NotChecked) != 0 {
						t.Errorf("%s: NotChecked = %+v, want nothing", what, own.NotChecked)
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
// that is 1, and 1068 more that move Quotient. A run is not cut short when
// neither the hints that are not gnark's own nor gnark's own have more than
// MaxRuns: the first case of each circuit has as many runs as gnark's own
// hints have mutations, which is fewer than there are in all.
func TestMutateHintsTriesEveryMutationWithinMaxRuns(t *testing.T) {
	for _, b := range builders {
		for i, c := range amongBits(1) {
			gnarks := []int{238, 238 + 1068}[i]
			all := c.own + gnarks
			for _, maxRuns := range []int{gnarks, all, all + 1, 2 * all} {
				what := fmt.Sprintf("%s, %s, %d runs", b.name, c.name, maxRuns)
				r, err := mutate(t, b.compile, c.circuit, c.assignment,
					gnarkspect.MutateOptions{Hints: fixtureHints, GnarkHints: true, Outputs: c.outputs, MaxRuns: maxRuns})
				if err != nil {
					t.Fatalf("%s: MutateHints: %v", what, err)
				}
				for _, h := range r.Hints {
					for _, n := range h.NotChecked {
						if n.Reason == gnarkspect.NotCheckedMaxRuns {
							t.Errorf("%s: %s has %+v", what, h.Hint, n)
						}
					}
				}
				each, tried := eachSideWithinMaxRuns(t, what, r, maxRuns)
				if each != [2]int{c.own, gnarks} || tried != each || r.NbTried != r.NbMutations {
					t.Errorf("%s: %v of %v mutations there are for every call tried, %d of %d in all; want all of %v, and all",
						what, tried, each, r.NbTried, r.NbMutations, [2]int{c.own, gnarks})
				}
				if got := free(r); !equal(got, c.want) {
					t.Errorf("%s: findings = %q, want %q", what, got, c.want)
				}
			}
		}
	}
}

// freeFlag publishes whether X is zero, computed from gnark's own InvZeroHint
// called directly and without the constraint that ties the flag to X. Beside
// it InverseHint inverts Y, and a constraint holds what it returns.
type freeFlag struct {
	X, Y frontend.Variable
	Flag frontend.Variable `gnark:",public"`
}

func (c *freeFlag) Define(api frontend.API) error {
	inv, err := api.Compiler().NewHint(circuits.InverseHint, 1, c.Y)
	if err != nil {
		return err
	}
	api.AssertIsEqual(api.Mul(inv[0], c.Y), 1)
	m, err := api.Compiler().NewHint(solver.InvZeroHint, 1, c.X)
	if err != nil {
		return err
	}
	t := api.Mul(c.X, m[0])
	api.AssertIsEqual(c.Flag, api.Sub(1, api.Mul(t, t)))
	return nil
}

// The free flag of freeFlag is found by a mutation of gnark's own hint: the
// 13th of its 18, after each output alone and the ones that set Flag to what
// the output is set to, the fourth that sets Flag to 1. InverseHint has 18 as
// well, 13 of them moving Flag, and none is accepted. With one limit for the
// hints of both, those took runs from the mutations of InvZeroHint; with a
// limit for each, the flag is found from 13 runs on.
func TestMutateHintsFindsWithGnarksOwnHintWhatItsRunsReach(t *testing.T) {
	const invZero = "github.com/consensys/gnark/constraint/solver.InvZeroHint"
	for _, b := range builders {
		for maxRuns := 1; maxRuns <= 37; maxRuns++ {
			what := fmt.Sprintf("%s, %d runs", b.name, maxRuns)
			r, err := mutate(t, b.compile, &freeFlag{}, &freeFlag{X: 5, Y: 7, Flag: 0},
				gnarkspect.MutateOptions{Hints: fixtureHints, GnarkHints: true, Outputs: []string{"Flag"}, MaxRuns: maxRuns})
			if err != nil {
				t.Fatalf("%s: MutateHints: %v", what, err)
			}
			if all, _ := eachSideWithinMaxRuns(t, what, r, maxRuns); all != [2]int{18, 18} {
				t.Errorf("%s: %v mutations for every call of the hints that are not gnark's own and of gnark's own, want 18 and 18", what, all)
			}
			var keys []string
			found := false
			for _, f := range r.Findings {
				keys = append(keys, f.Key())
				if f.Key() == "free-public-output:Flag@"+invZero+"#0" {
					found = true
				}
				if !f.InGnark() {
					t.Errorf("%s: a finding about %s, which a constraint holds", what, f.Hint)
				}
			}
			if found != (maxRuns >= 13) {
				t.Errorf("%s: findings %s; the free flag listed: %v, want %v", what, strings.Join(keys, " "), found, maxRuns >= 13)
			}
		}
	}
}
