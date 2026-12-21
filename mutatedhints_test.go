package gnarkspect_test

import (
	"errors"
	"math/big"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
	"github.com/da1suk8/gnarkspect"
	"github.com/da1suk8/gnarkspect/internal/circuits"
)

// Like mutate_test.go, this file is compiled against every supported gnark
// release. Every case runs on both constraint shapes but the one that calls
// a hint by its id, which the SparseR1CS builder does on v0.9 alone.
//
// MutationReport.Hints says, for each hint the solver called, how far the
// mutations went in its calls and what of them no constraint was asked
// about, and why. The circuits below have a known number for each.

// copyAll returns its first input as every output.
func copyAll(_ *big.Int, inputs, outputs []*big.Int) error {
	for _, o := range outputs {
		o.Set(inputs[0])
	}
	return nil
}

// firstTwo returns its first two inputs.
func firstTwo(_ *big.Int, inputs, outputs []*big.Int) error {
	outputs[0].Set(inputs[0])
	outputs[1].Set(inputs[1])
	return nil
}

// coverageHints are the hint functions the circuits of this file call.
func coverageHints() []solver.Hint {
	return append([]solver.Hint{copyAll, firstTwo}, fixtureHints...)
}

// twoEchoes calls IdentityHint on A and on B and holds each output to its
// input. Every mutation is rejected. With A and B apart the two calls are
// told apart; with A equal to B they are one group of two calls.
type twoEchoes struct {
	A, B frontend.Variable
}

func (c *twoEchoes) Define(api frontend.API) error {
	for _, v := range []frontend.Variable{c.A, c.B} {
		out, err := api.Compiler().NewHint(circuits.IdentityHint, 1, v)
		if err != nil {
			return err
		}
		api.AssertIsEqual(out[0], v)
	}
	return nil
}

// fiveCopies asks a hint for five copies of X and holds each to X. A call
// with five outputs has no two of them changed together.
type fiveCopies struct {
	X frontend.Variable
}

func (c *fiveCopies) Define(api frontend.API) error {
	out, err := api.Compiler().NewHint(copyAll, 5, c.X)
	if err != nil {
		return err
	}
	for _, o := range out {
		api.AssertIsEqual(o, c.X)
	}
	return nil
}

// pairOf asks PairHint for two copies of X and holds both to X. With X 0 the
// call has no input to move a pair by.
type pairOf struct {
	X frontend.Variable
}

func (c *pairOf) Define(api frontend.API) error {
	out, err := api.Compiler().NewHint(circuits.PairHint, 2, c.X)
	if err != nil {
		return err
	}
	api.AssertIsEqual(out[0], c.X)
	api.AssertIsEqual(out[1], c.X)
	return nil
}

// fiveInputs gives firstTwo five inputs and holds its outputs to the first
// two. A pair is moved by the first four inputs that differ and are not 0.
type fiveInputs struct {
	In [5]frontend.Variable
}

func (c *fiveInputs) Define(api frontend.API) error {
	out, err := api.Compiler().NewHint(firstTwo, 2, c.In[:]...)
	if err != nil {
		return err
	}
	api.AssertIsEqual(out[0], c.In[0])
	api.AssertIsEqual(out[1], c.In[1])
	return nil
}

// sixInputs gives copyAll its six inputs three times, for 1, 2 and 5 copies,
// and holds every copy to the first input. Of the three calls, only the one
// with 2 outputs has its pairs moved by some of the inputs alone: a call
// with 1 output has no pair, and one with 5 has none either.
type sixInputs struct {
	In [6]frontend.Variable
}

func (c *sixInputs) Define(api frontend.API) error {
	for _, n := range []int{1, 2, 5} {
		out, err := api.Compiler().NewHint(copyAll, n, c.In[:]...)
		if err != nil {
			return err
		}
		for _, o := range out {
			api.AssertIsEqual(o, c.In[0])
		}
	}
	return nil
}

// fedBack gives IdentityHint its public input X and holds the output to X.
// Named as an output, X cannot be moved with the output: the call is then
// made with another input, and no call has the one the mutation is about.
type fedBack struct {
	X frontend.Variable `gnark:",public"`
}

func (c *fedBack) Define(api frontend.API) error {
	out, err := api.Compiler().NewHint(circuits.IdentityHint, 1, c.X)
	if err != nil {
		return err
	}
	api.AssertIsEqual(out[0], c.X)
	return nil
}

// byIDHint is registered under byIDHintID and not under the id its name
// gives, so MutateHints does not see its calls. byIDHintID is a number no
// other hint has.
const byIDHintID solver.HintID = 0x6d757431

func byIDHint(_ *big.Int, inputs, outputs []*big.Int) error {
	outputs[0].Set(inputs[0])
	return nil
}

// calledByID calls byIDHint by its id. A builder that cannot is an error.
type calledByID struct {
	X frontend.Variable
}

func (c *calledByID) Define(api frontend.API) error {
	byID, ok := api.Compiler().(interface {
		NewHintForId(id solver.HintID, nbOutputs int, inputs ...frontend.Variable) ([]frontend.Variable, error)
	})
	if !ok {
		return errors.New("the builder calls no hint by its id")
	}
	out, err := byID.NewHintForId(byIDHintID, 1, c.X)
	if err != nil {
		return err
	}
	api.AssertIsEqual(out[0], c.X)
	return nil
}

// covered is a MutatedHint as the cases below write it: the name of the hint
// without its package, and its numbers.
type covered struct {
	hint                                          string
	calls, outputs, callsTried, outputsTried      int
	mutations, tried, accepted, rejected, undec   int
	publicMutations, publicTried, publicUndecided int
	notChecked                                    []gnarkspect.NotChecked
}

func coveredOf(h gnarkspect.MutatedHint) covered {
	name := h.Hint
	if i := strings.LastIndex(name, "."); i >= 0 {
		name = name[i+1:]
	}
	return covered{
		hint: name, calls: h.NbCalls, outputs: h.NbOutputs, callsTried: h.NbCallsTried, outputsTried: h.NbOutputsTried,
		mutations: h.NbMutations, tried: h.NbTried, accepted: h.NbAccepted, rejected: h.NbRejected, undec: h.NbUndecided,
		publicMutations: h.NbPublicMutations, publicTried: h.NbPublicTried, publicUndecided: h.NbPublicUndecided,
		notChecked: h.NotChecked,
	}
}

// reasonOrder is the order MutatedHint.NotChecked has its reasons in.
var reasonOrder = []string{
	gnarkspect.NotCheckedGnarkHints, gnarkspect.NotCheckedNotSeen,
	gnarkspect.NotCheckedManyOutputs, gnarkspect.NotCheckedNoStep, gnarkspect.NotCheckedManyInputs,
	gnarkspect.NotCheckedMaxRuns, gnarkspect.NotCheckedHintFailed, gnarkspect.NotCheckedCallNotMade,
}

// addsUp checks what holds of the hints of every report: they are in the
// order of their names, their reasons in the order of reasonOrder and each
// once, and their numbers add up to those of the report and, for the
// values the calls returned, to the hint outputs Analyze counts.
func addsUp(t *testing.T, ccs constraint.ConstraintSystem, r *gnarkspect.MutationReport, gnarkHints bool) {
	t.Helper()
	var (
		sum               gnarkspect.MutatedHint
		byReason          = map[string]gnarkspect.NotChecked{}
		names             []string
		gnarkCallsSkipped int
	)
	for _, h := range r.Hints {
		names = append(names, h.Hint)
		if h.InGnark() != strings.HasPrefix(h.Hint, "github.com/consensys/gnark/") {
			t.Errorf("%s: InGnark is %v", h.Hint, h.InGnark())
		}
		sum.NbCalls += h.NbCalls
		sum.NbOutputs += h.NbOutputs
		sum.NbMutations += h.NbMutations
		sum.NbTried += h.NbTried
		sum.NbAccepted += h.NbAccepted
		sum.NbRejected += h.NbRejected
		sum.NbUndecided += h.NbUndecided
		sum.NbPublicMutations += h.NbPublicMutations
		sum.NbPublicTried += h.NbPublicTried
		sum.NbPublicUndecided += h.NbPublicUndecided
		if h.NbCallsTried > h.NbCalls || h.NbOutputsTried > h.NbOutputs {
			t.Errorf("%s: %d of %d calls and %d of %d outputs tried", h.Hint, h.NbCallsTried, h.NbCalls, h.NbOutputsTried, h.NbOutputs)
		}
		if h.NotChecked == nil {
			t.Errorf("%s: NotChecked is nil, want an empty list", h.Hint)
		}
		next := 0
		for _, n := range h.NotChecked {
			at := -1
			for i, reason := range reasonOrder {
				if reason == n.Reason {
					at = i
				}
			}
			if at < next {
				t.Errorf("%s: reason %q is out of order, or not one of the reasons: %v", h.Hint, n.Reason, h.NotChecked)
			}
			next = at + 1
			if n.NbCalls <= 0 || n.NbCalls > h.NbCalls {
				t.Errorf("%s: reason %q holds for %d of %d calls", h.Hint, n.Reason, n.NbCalls, h.NbCalls)
			}
			total := byReason[n.Reason]
			total.NbCalls += n.NbCalls
			total.NbMutations += n.NbMutations
			byReason[n.Reason] = total
			if n.Reason == gnarkspect.NotCheckedGnarkHints {
				gnarkCallsSkipped += n.NbCalls
				if !h.InGnark() || n.NbCalls != h.NbCalls || h.NbMutations != 0 {
					t.Errorf("%s: %+v, with %d calls and %d mutations", h.Hint, n, h.NbCalls, h.NbMutations)
				}
			}
		}
	}
	if !sort.StringsAreSorted(names) {
		t.Errorf("the hints are not in the order of their names: %q", names)
	}
	if sum.NbCalls != r.NbCalls+r.NbUnseen || sum.NbMutations != r.NbMutations || sum.NbTried != r.NbTried ||
		sum.NbAccepted != r.NbAccepted || sum.NbRejected != r.NbRejected || sum.NbUndecided != r.NbUndecided ||
		sum.NbPublicMutations != r.NbPublicMutations || sum.NbPublicTried != r.NbPublicTried || sum.NbPublicUndecided != r.NbPublicUndecided {
		t.Errorf("the hints add up to %+v, and the report has %+v", sum, *r)
	}
	if got := byReason[gnarkspect.NotCheckedNotSeen].NbCalls; got != r.NbUnseen {
		t.Errorf("%d calls not seen among the hints, %d in the report", got, r.NbUnseen)
	}
	want := r.NbGnarkCalls
	if gnarkHints {
		want = 0
	}
	if gnarkCallsSkipped != want {
		t.Errorf("%d calls left as they are as gnark's own, want %d", gnarkCallsSkipped, want)
	}
	if got := byReason[gnarkspect.NotCheckedMaxRuns].NbMutations; got != r.NbMutations-r.NbTried {
		t.Errorf("%d mutations left by MaxRuns among the hints, %d not tried in the report", got, r.NbMutations-r.NbTried)
	}
	if got := byReason[gnarkspect.NotCheckedHintFailed].NbMutations + byReason[gnarkspect.NotCheckedCallNotMade].NbMutations; got != r.NbUndecided {
		t.Errorf("%d undecided mutations among the hints, %d in the report", got, r.NbUndecided)
	}
	report, err := gnarkspect.Analyze(ccs)
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if report.HintsChecked && sum.NbOutputs != report.NbHintOutputs {
		t.Errorf("the hints returned %d values, and Analyze counts %d hint outputs", sum.NbOutputs, report.NbHintOutputs)
	}
}

// mutateCompiled is mutate with the compiled system handed back as well.
func mutateCompiled(t *testing.T, compile func(frontend.Circuit) (constraint.ConstraintSystem, error), circuit, assignment frontend.Circuit, opts gnarkspect.MutateOptions) (constraint.ConstraintSystem, *gnarkspect.MutationReport) {
	t.Helper()
	ccs, err := compile(circuit)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	w, err := frontend.NewWitness(assignment, ecc.BN254.ScalarField())
	if err != nil {
		t.Fatalf("witness: %v", err)
	}
	r, err := gnarkspect.MutateHints(ccs, w, opts)
	if err != nil {
		t.Fatalf("MutateHints: %v", err)
	}
	return ccs, r
}

func TestMutateHintsSaysHowFarEachHintWent(t *testing.T) {
	notChecked := func(reason string, calls, mutations int) gnarkspect.NotChecked {
		return gnarkspect.NotChecked{Reason: reason, NbCalls: calls, NbMutations: mutations}
	}
	none := []gnarkspect.NotChecked{}
	cases := []struct {
		name       string
		circuit    frontend.Circuit
		assignment frontend.Circuit
		outputs    []string
		maxRuns    int
		// The hints of the circuit's own. The ones of gnark's own are
		// checked by addsUp: how many calls a gadget makes is not the same
		// on every release.
		want []covered
	}{
		{
			// As in TestMutateHints: 9 values for one output or the other, 8
			// pairs, and the pair 2⋅5 + 7 accepted. The inputs 17 and 5 are
			// the two a pair is moved by.
			name:       "every mutation tried",
			circuit:    &circuits.UnboundedRemainder{},
			assignment: &circuits.UnboundedRemainder{Dividend: 17, Divisor: 5},
			want: []covered{{hint: "DivModHint", calls: 1, outputs: 2, callsTried: 1, outputsTried: 2,
				mutations: 17, tried: 17, accepted: 1, rejected: 16, notChecked: none}},
		},
		{
			// The first 3 are values for the quotient alone: the remainder
			// was not tried at all.
			name:       "stopped among the values of the first output",
			circuit:    &circuits.UnboundedRemainder{},
			assignment: &circuits.UnboundedRemainder{Dividend: 17, Divisor: 5},
			maxRuns:    3,
			want: []covered{{hint: "DivModHint", calls: 1, outputs: 2, callsTried: 1, outputsTried: 1,
				mutations: 17, tried: 3, rejected: 3,
				notChecked: []gnarkspect.NotChecked{notChecked(gnarkspect.NotCheckedMaxRuns, 1, 14)}}},
		},
		{
			// Two calls told apart by their inputs, 3 and 5, with 5 values
			// each: 4, 2, -3, 0, 1 and 6, 4, -5, 0, 1. All are rejected.
			name:       "two calls",
			circuit:    &twoEchoes{},
			assignment: &twoEchoes{A: 3, B: 5},
			want: []covered{{hint: "IdentityHint", calls: 2, outputs: 2, callsTried: 2, outputsTried: 2,
				mutations: 10, tried: 10, rejected: 10, notChecked: none}},
		},
		{
			// The call with input 3 comes first, and is all that was tried.
			name:       "stopped after the first call",
			circuit:    &twoEchoes{},
			assignment: &twoEchoes{A: 5, B: 3},
			maxRuns:    5,
			want: []covered{{hint: "IdentityHint", calls: 2, outputs: 2, callsTried: 1, outputsTried: 1,
				mutations: 10, tried: 5, rejected: 5,
				notChecked: []gnarkspect.NotChecked{notChecked(gnarkspect.NotCheckedMaxRuns, 1, 5)}}},
		},
		{
			// And 2 of the second call's 5.
			name:       "stopped in the second call",
			circuit:    &twoEchoes{},
			assignment: &twoEchoes{A: 3, B: 5},
			maxRuns:    7,
			want: []covered{{hint: "IdentityHint", calls: 2, outputs: 2, callsTried: 2, outputsTried: 2,
				mutations: 10, tried: 7, rejected: 7,
				notChecked: []gnarkspect.NotChecked{notChecked(gnarkspect.NotCheckedMaxRuns, 1, 3)}}},
		},
		{
			// Two calls with the input 3 cannot be told apart: they are
			// replaced together, 5 times, and both are counted.
			name:       "two calls with the same inputs",
			circuit:    &twoEchoes{},
			assignment: &twoEchoes{A: 3, B: 3},
			want: []covered{{hint: "IdentityHint", calls: 2, outputs: 2, callsTried: 2, outputsTried: 2,
				mutations: 5, tried: 5, rejected: 5, notChecked: none}},
		},
		{
			// 5 values for each of the 5 outputs, and no pair.
			name:       "five outputs",
			circuit:    &fiveCopies{},
			assignment: &fiveCopies{X: 3},
			want: []covered{{hint: "copyAll", calls: 1, outputs: 5, callsTried: 1, outputsTried: 5,
				mutations: 25, tried: 25, rejected: 25,
				notChecked: []gnarkspect.NotChecked{notChecked(gnarkspect.NotCheckedManyOutputs, 1, 0)}}},
		},
		{
			// Each output is 0, which has 2 other values among the 5: 1 and
			// -1. The only input is 0, so there is no pair.
			name:       "no input but 0",
			circuit:    &pairOf{},
			assignment: &pairOf{X: 0},
			want: []covered{{hint: "PairHint", calls: 1, outputs: 2, callsTried: 1, outputsTried: 2,
				mutations: 4, tried: 4, rejected: 4,
				notChecked: []gnarkspect.NotChecked{notChecked(gnarkspect.NotCheckedNoStep, 1, 0)}}},
		},
		{
			// The outputs are 1 and 2: 3 values for the first (2, 0, -1) and
			// 4 for the second (3, 1, -2, 0). A pair is moved by 1, 2, 3 and
			// 4, both ways, either output first: 16 pairs. 5 is left out.
			name:       "five inputs",
			circuit:    &fiveInputs{},
			assignment: &fiveInputs{In: [5]frontend.Variable{1, 2, 3, 4, 5}},
			want: []covered{{hint: "firstTwo", calls: 1, outputs: 2, callsTried: 1, outputsTried: 2,
				mutations: 23, tried: 23, rejected: 23,
				notChecked: []gnarkspect.NotChecked{notChecked(gnarkspect.NotCheckedManyInputs, 1, 0)}}},
		},
		{
			// Five inputs, four of them different: nothing is left out.
			name:       "five inputs, four of them different",
			circuit:    &fiveInputs{},
			assignment: &fiveInputs{In: [5]frontend.Variable{1, 2, 3, 4, 4}},
			want: []covered{{hint: "firstTwo", calls: 1, outputs: 2, callsTried: 1, outputsTried: 2,
				mutations: 23, tried: 23, rejected: 23, notChecked: none}},
		},
		{
			// As in TestMutateHints: every value of the first output makes
			// the second hint fail.
			name:       "a hint that fails",
			circuit:    &circuits.HintFeedingHint{},
			assignment: &circuits.HintFeedingHint{Square: 9, Preimage: 3},
			want: []covered{
				{hint: "IdentityHint", calls: 1, outputs: 1, callsTried: 1, outputsTried: 1,
					mutations: 5, tried: 5, undec: 5,
					notChecked: []gnarkspect.NotChecked{notChecked(gnarkspect.NotCheckedHintFailed, 1, 5)}},
				{hint: "OnlyThreeHint", calls: 1, outputs: 1, callsTried: 1, outputsTried: 1,
					mutations: 5, tried: 5, accepted: 4, rejected: 1, notChecked: none},
			},
		},
		{
			// As in TestMutateHintsLeavesACallNotMadeUndecided: 5 values of
			// the output with X as it is, all rejected, and 21 that move X,
			// which the call is then made with.
			name:       "a public input that is an input of the call",
			circuit:    &fedBack{},
			assignment: &fedBack{X: 3},
			outputs:    []string{"X"},
			want: []covered{{hint: "IdentityHint", calls: 1, outputs: 1, callsTried: 1, outputsTried: 1,
				mutations: 26, tried: 26, rejected: 5, undec: 21,
				publicMutations: 21, publicTried: 21, publicUndecided: 21,
				notChecked: []gnarkspect.NotChecked{notChecked(gnarkspect.NotCheckedCallNotMade, 1, 21)}}},
		},
		// The cases below have two reasons for one hint, which come in the
		// order of the constants: a reason about calls before the ones about
		// mutations, and among those, mutate-runs before hint-failed.
		{
			// The 5 values of the first output and 2 of the second: 18 of
			// the 25 are left.
			name:       "five outputs, stopped in the second",
			circuit:    &fiveCopies{},
			assignment: &fiveCopies{X: 3},
			maxRuns:    7,
			want: []covered{{hint: "copyAll", calls: 1, outputs: 5, callsTried: 1, outputsTried: 2,
				mutations: 25, tried: 7, rejected: 7,
				notChecked: []gnarkspect.NotChecked{
					notChecked(gnarkspect.NotCheckedManyOutputs, 1, 0),
					notChecked(gnarkspect.NotCheckedMaxRuns, 1, 18)}}},
		},
		{
			// Every copy is 1, which has 3 other values: 2, 0 and -1. That
			// is 3 for each of the 8 outputs, and 16 pairs for the call with
			// 2, moved by 1, 2, 3 and 4. 5 and 6 are left out of the pairs
			// of that call alone.
			name:       "six inputs, in calls of 1, 2 and 5 outputs",
			circuit:    &sixInputs{},
			assignment: &sixInputs{In: [6]frontend.Variable{1, 2, 3, 4, 5, 6}},
			want: []covered{{hint: "copyAll", calls: 3, outputs: 8, callsTried: 3, outputsTried: 8,
				mutations: 40, tried: 40, rejected: 40,
				notChecked: []gnarkspect.NotChecked{
					notChecked(gnarkspect.NotCheckedManyOutputs, 1, 0),
					notChecked(gnarkspect.NotCheckedManyInputs, 1, 0)}}},
		},
		{
			// The 3 values of the first output and the 4 of the second, then
			// 3 of the 16 pairs.
			name:       "five inputs, stopped among the pairs",
			circuit:    &fiveInputs{},
			assignment: &fiveInputs{In: [5]frontend.Variable{1, 2, 3, 4, 5}},
			maxRuns:    10,
			want: []covered{{hint: "firstTwo", calls: 1, outputs: 2, callsTried: 1, outputsTried: 2,
				mutations: 23, tried: 10, rejected: 10,
				notChecked: []gnarkspect.NotChecked{
					notChecked(gnarkspect.NotCheckedManyInputs, 1, 0),
					notChecked(gnarkspect.NotCheckedMaxRuns, 1, 13)}}},
		},
		{
			// IdentityHint comes first: 3 of its 5 values make the second
			// hint fail, and nothing of OnlyThreeHint is tried.
			name:       "a hint that fails, stopped in it",
			circuit:    &circuits.HintFeedingHint{},
			assignment: &circuits.HintFeedingHint{Square: 9, Preimage: 3},
			maxRuns:    3,
			want: []covered{
				{hint: "IdentityHint", calls: 1, outputs: 1, callsTried: 1, outputsTried: 1,
					mutations: 5, tried: 3, undec: 3,
					notChecked: []gnarkspect.NotChecked{
						notChecked(gnarkspect.NotCheckedMaxRuns, 1, 2),
						notChecked(gnarkspect.NotCheckedHintFailed, 1, 3)}},
				{hint: "OnlyThreeHint", calls: 1, outputs: 1,
					mutations:  5,
					notChecked: []gnarkspect.NotChecked{notChecked(gnarkspect.NotCheckedMaxRuns, 1, 5)}},
			},
		},
		{
			// As in TestMutateHintsCountsTheMutationsOfNamedOutputs: 17 keep
			// the witness and 54 move Quotient. The first 3 of those set
			// Quotient to the value the quotient is set to, 4, 2 and -3,
			// with the remainder as it is: none of them adds up to 17.
			name:       "stopped among the mutations that move a public input",
			circuit:    &circuits.PublishedQuotient{},
			assignment: &circuits.PublishedQuotient{Dividend: 17, Divisor: 5, Quotient: 3},
			outputs:    []string{"Quotient"},
			maxRuns:    20,
			want: []covered{{hint: "DivModHint", calls: 1, outputs: 2, callsTried: 1, outputsTried: 2,
				mutations: 71, tried: 20, rejected: 20, publicMutations: 54, publicTried: 3,
				notChecked: []gnarkspect.NotChecked{notChecked(gnarkspect.NotCheckedMaxRuns, 1, 51)}}},
		},
	}
	for _, b := range builders {
		for _, tc := range cases {
			t.Run(b.name+"/"+tc.name, func(t *testing.T) {
				ccs, r := mutateCompiled(t, b.compile, tc.circuit, tc.assignment,
					gnarkspect.MutateOptions{Hints: coverageHints(), Outputs: tc.outputs, MaxRuns: tc.maxRuns})
				addsUp(t, ccs, r, false)
				var got []covered
				for _, h := range r.Hints {
					if !h.InGnark() {
						got = append(got, coveredOf(h))
					}
				}
				if !reflect.DeepEqual(got, tc.want) {
					t.Errorf("hints\n%+v\nwant\n%+v", got, tc.want)
				}
			})
		}
	}
}

// LooseHints calls solver.InvZeroHint, a hint of gnark's own, with 3. It is
// left as it is unless GnarkHints says otherwise, and the hint has an entry
// either way.
func TestMutateHintsSaysWhichHintsOfGnarkWereLeftAlone(t *testing.T) {
	const invZero = "github.com/consensys/gnark/constraint/solver.InvZeroHint"
	for _, b := range builders {
		for _, gnarkHints := range []bool{false, true} {
			t.Run(b.name+"/GnarkHints "+strconv.FormatBool(gnarkHints), func(t *testing.T) {
				ccs, r := mutateCompiled(t, b.compile, &circuits.LooseHints{}, &circuits.LooseHints{Square: 9, Preimage: 3},
					gnarkspect.MutateOptions{Hints: coverageHints(), GnarkHints: gnarkHints})
				addsUp(t, ccs, r, gnarkHints)
				var inv *gnarkspect.MutatedHint
				for i := range r.Hints {
					h := r.Hints[i]
					if h.Hint == invZero {
						inv = &r.Hints[i]
					}
					if !h.InGnark() {
						// As in TestMutateHints.
						want := covered{hint: "PairHint", calls: 1, outputs: 2, callsTried: 1, outputsTried: 2,
							mutations: 14, tried: 14, accepted: 10, rejected: 4, notChecked: []gnarkspect.NotChecked{}}
						if got := coveredOf(h); !reflect.DeepEqual(got, want) {
							t.Errorf("%+v, want %+v", got, want)
						}
					}
				}
				switch {
				case inv == nil:
					t.Fatalf("no entry for %s among %+v", invZero, r.Hints)
				case !inv.InGnark() || inv.NbCalls == 0 || inv.NbOutputs != inv.NbCalls:
					t.Errorf("%+v, want calls of one output each, of gnark's own", *inv)
				case !gnarkHints && (inv.NbMutations != 0 || inv.NbCallsTried != 0 || inv.NbOutputsTried != 0 ||
					!reflect.DeepEqual(inv.NotChecked, []gnarkspect.NotChecked{{Reason: gnarkspect.NotCheckedGnarkHints, NbCalls: inv.NbCalls}})):
					t.Errorf("left as it is: %+v", *inv)
				case gnarkHints && (inv.NbMutations == 0 || inv.NbTried != inv.NbMutations || inv.NbCallsTried != inv.NbCalls ||
					inv.NbOutputsTried != inv.NbOutputs || len(inv.NotChecked) != 0):
					t.Errorf("mutated: %+v", *inv)
				}
			})
		}
	}
}

// calledByID makes a call that the solver makes without MutateHints seeing
// it, the way gnark v0.9 calls the hint of a commitment. Its entry has the
// name of the function registered under the id, and says why nothing of it
// was tried.
func TestMutateHintsNamesTheCallsItDidNotSee(t *testing.T) {
	if solver.GetRegisteredHint(byIDHintID) == nil {
		solver.RegisterNamedHint(byIDHint, byIDHintID)
	}
	ccs, r := mutateCompiled(t, circuits.CompileR1CS, &calledByID{}, &calledByID{X: 3},
		gnarkspect.MutateOptions{Hints: coverageHints()})
	addsUp(t, ccs, r, false)
	if r.NbCalls != 0 || r.NbUnseen != 1 || r.NbMutations != 0 {
		t.Errorf("%d calls seen and %d not, %d mutations; want 0, 1 and 0", r.NbCalls, r.NbUnseen, r.NbMutations)
	}
	want := []gnarkspect.MutatedHint{{
		Hint:       solver.GetHintName(byIDHint),
		NbCalls:    1,
		NbOutputs:  1,
		NotChecked: []gnarkspect.NotChecked{{Reason: gnarkspect.NotCheckedNotSeen, NbCalls: 1}},
	}}
	if !reflect.DeepEqual(r.Hints, want) {
		t.Errorf("hints\n%+v\nwant\n%+v", r.Hints, want)
	}
}
