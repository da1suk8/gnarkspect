package gnarkspect_test

import (
	"testing"

	"github.com/da1suk8/gnarkspect"
	"github.com/da1suk8/gnarkspect/internal/circuits"
)

// The mutations that move a public input named as an output are counted
// apart: how many there are, how many were tried and how many of those came
// out undecided. They come after the ones that keep the witness, so a run
// that MaxRuns cuts short can have tried none of them.
func TestMutateHintsCountsTheMutationsOfNamedOutputs(t *testing.T) {
	cases := []struct {
		name    string
		outputs []string
		maxRuns int
		// Of the circuit's own hint, as in TestMutateHintsMovesNamedOutputs:
		// 17 mutations keep the witness and 54 move Quotient.
		mutations, tried                         int
		publicMutations, publicTried, publicLeft int
	}{
		{name: "no output named", mutations: 17, tried: 17},
		{name: "every mutation tried", outputs: []string{"Quotient"}, mutations: 71, tried: 71, publicMutations: 54, publicTried: 54},
		{name: "stopped at the last that keeps the witness", outputs: []string{"Quotient"}, maxRuns: 17, mutations: 71, tried: 17, publicMutations: 54},
		{name: "stopped three further", outputs: []string{"Quotient"}, maxRuns: 20, mutations: 71, tried: 20, publicMutations: 54, publicTried: 3},
		{name: "stopped before the last that keeps the witness", outputs: []string{"Quotient"}, maxRuns: 16, mutations: 71, tried: 16, publicMutations: 54},
	}
	for _, b := range builders {
		for _, tc := range cases {
			r, err := mutate(t, b.compile, &circuits.PublishedQuotient{},
				&circuits.PublishedQuotient{Dividend: 17, Divisor: 5, Quotient: 3},
				gnarkspect.MutateOptions{Hints: fixtureHints, Outputs: tc.outputs, MaxRuns: tc.maxRuns})
			if err != nil {
				t.Fatalf("%s, %s: MutateHints: %v", b.name, tc.name, err)
			}
			if r.NbMutations != tc.mutations || r.NbTried != tc.tried {
				t.Errorf("%s, %s: tried %d of %d mutations, want %d of %d", b.name, tc.name, r.NbTried, r.NbMutations, tc.tried, tc.mutations)
			}
			if r.NbPublicMutations != tc.publicMutations || r.NbPublicTried != tc.publicTried || r.NbPublicUndecided != tc.publicLeft {
				t.Errorf("%s, %s: of the mutations that move a public input, tried %d of %d with %d undecided; want %d of %d with %d",
					b.name, tc.name, r.NbPublicTried, r.NbPublicMutations, r.NbPublicUndecided, tc.publicTried, tc.publicMutations, tc.publicLeft)
			}
			if r.NbUndecided != 0 {
				t.Errorf("%s, %s: %d mutations undecided, want none", b.name, tc.name, r.NbUndecided)
			}
		}
	}
}

// A public input that is an input of the hint cannot be moved along with what
// the hint returns: the call is then made with other inputs, and the mutation
// is undecided. Every mutation that moves it is counted as that, and none of
// those that keep the witness is.
func TestMutateHintsCountsUndecidedMutationsOfNamedOutputs(t *testing.T) {
	for _, b := range builders {
		r, err := mutate(t, b.compile, &circuits.PublishedQuotient{},
			&circuits.PublishedQuotient{Dividend: 17, Divisor: 5, Quotient: 3},
			gnarkspect.MutateOptions{Hints: fixtureHints, Outputs: []string{"Dividend"}})
		if err != nil {
			t.Fatalf("%s: MutateHints: %v", b.name, err)
		}
		if r.NbPublicMutations == 0 || r.NbPublicTried != r.NbPublicMutations {
			t.Errorf("%s: tried %d of %d mutations that move Dividend, want all of them and more than none", b.name, r.NbPublicTried, r.NbPublicMutations)
		}
		if r.NbPublicUndecided != r.NbPublicTried || r.NbUndecided != r.NbPublicUndecided {
			t.Errorf("%s: %d undecided, %d of them among the %d that move Dividend; want every one of those and no other",
				b.name, r.NbUndecided, r.NbPublicUndecided, r.NbPublicTried)
		}
		if r.NbTried-r.NbPublicTried != 17 || r.NbRejected != 17 {
			t.Errorf("%s: %d mutations keep the witness and %d were rejected, want 17 and 17", b.name, r.NbTried-r.NbPublicTried, r.NbRejected)
		}
	}
}
