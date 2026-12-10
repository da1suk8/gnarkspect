package gnarkspect_test

import (
	"bytes"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
	"github.com/da1suk8/gnarkspect"
	"github.com/da1suk8/gnarkspect/internal/circuits"
)

// Like gnarkspect_test.go, this file is compiled against every supported gnark
// release, and every case runs on both constraint shapes.
//
// The numbers below count mutations of the circuits' own hints only. gnark's
// own hints are left alone unless a test says otherwise, because how many of
// them a gadget calls is not the same on every release.

// fixtureHints are the hint functions of internal/circuits. None of them is
// registered with gnark.
var fixtureHints = []solver.Hint{
	circuits.IdentityHint,
	circuits.PairHint,
	circuits.DivModHint,
	circuits.OnlyThreeHint,
	circuits.InverseHint,
}

func mutate(t *testing.T, compile func(frontend.Circuit) (constraint.ConstraintSystem, error), circuit, assignment frontend.Circuit, opts gnarkspect.MutateOptions) (*gnarkspect.MutationReport, error) {
	t.Helper()
	ccs, err := compile(circuit)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	w, err := frontend.NewWitness(assignment, ecc.BN254.ScalarField())
	if err != nil {
		t.Fatalf("witness: %v", err)
	}
	return gnarkspect.MutateHints(ccs, w, opts)
}

// free returns the findings about the circuit's own hints as
// "Function[outputs] from -> to", with the package path of the function cut
// off, followed by ", Name from -> to" for the public input a finding moved.
func free(r *gnarkspect.MutationReport) []string {
	var out []string
	for _, f := range r.Findings {
		if f.InGnark() {
			continue
		}
		name := f.Hint
		if i := strings.LastIndex(name, "."); i >= 0 {
			name = name[i+1:]
		}
		line := fmt.Sprintf("%s%v %v -> %v", name, f.Outputs, f.From, f.To)
		if f.Public != "" {
			line += fmt.Sprintf(", %s %v -> %v", f.Public, f.PublicFrom, f.PublicTo)
		}
		out = append(out, line)
	}
	return out
}

func TestMutateHints(t *testing.T) {
	cases := []struct {
		name       string
		circuit    frontend.Circuit
		assignment frontend.Circuit
		// Mutations of the circuit's own hints: how many there are, and how
		// many of them are accepted, rejected and undecided.
		mutations, accepted, rejected, undecided int
		want                                     []string
	}{
		{
			// 17 = 3⋅5 + 2. One output has 5 values to try and the other 4,
			// since 2-1 is 1 already; none of the 9 keeps the sum. The two
			// outputs, two inputs and two directions make 8 pairs, and the one
			// that keeps the sum and stays within 8 bits is 2⋅5 + 7. The pair
			// 4⋅5 - 3 keeps the sum too, and -3 is not 8 bits.
			name:       "a remainder not held below the divisor",
			circuit:    &circuits.UnboundedRemainder{},
			assignment: &circuits.UnboundedRemainder{Dividend: 17, Divisor: 5},
			mutations:  17, accepted: 1, rejected: 16,
			want: []string{"DivModHint[0 1] [3 2] -> [2 7]"},
		},
		{
			name:       "the same with the remainder held below the divisor",
			circuit:    &circuits.BoundedRemainder{},
			assignment: &circuits.BoundedRemainder{Dividend: 17, Divisor: 5},
			mutations:  17, rejected: 17,
		},
		{
			// The output is in a constraint that defines a product nothing
			// reads, so every value is accepted: 4, 2, -3, 0 and 1.
			name:       "an output read only by a constraint that asserts nothing",
			circuit:    &circuits.HintOutputInDeadEnd{},
			assignment: &circuits.HintOutputInDeadEnd{Square: 9, Preimage: 3},
			mutations:  5, accepted: 5,
			want: []string{"IdentityHint[0] [3] -> [4]"},
		},
		{
			// Every other value for the first output makes the second hint
			// fail: 5 undecided. The second output only has to be non-zero:
			// of its 5 values, 0 is rejected.
			name:       "a hint that fails on what a mutation feeds it",
			circuit:    &circuits.HintFeedingHint{},
			assignment: &circuits.HintFeedingHint{Square: 9, Preimage: 3},
			mutations:  10, accepted: 4, rejected: 1, undecided: 5,
			want: []string{"OnlyThreeHint[0] [3] -> [4]"},
		},
		{
			// PairHint returns 3 and 3, each only required to be non-zero:
			// 4 of the 5 values of each are accepted. Of the 4 pairs, 2 and 6
			// either way round are accepted, and 4 and 0 are not. The pairs
			// are not reported, each output being free on its own.
			name:       "two outputs that are each free",
			circuit:    &circuits.LooseHints{},
			assignment: &circuits.LooseHints{Square: 9, Preimage: 3},
			mutations:  14, accepted: 10, rejected: 4,
			want: []string{"PairHint[0] [3] -> [4]", "PairHint[1] [3] -> [4]"},
		},
	}
	for _, b := range builders {
		for _, c := range cases {
			t.Run(b.name+"/"+c.name, func(t *testing.T) {
				r, err := mutate(t, b.compile, c.circuit, c.assignment, gnarkspect.MutateOptions{Hints: fixtureHints})
				if err != nil {
					t.Fatalf("MutateHints: %v", err)
				}
				if r.NbMutations != c.mutations || r.NbTried != c.mutations {
					t.Errorf("%d of %d mutations tried, want %d of %d", r.NbTried, r.NbMutations, c.mutations, c.mutations)
				}
				if r.NbAccepted != c.accepted || r.NbRejected != c.rejected || r.NbUndecided != c.undecided {
					t.Errorf("accepted, rejected, undecided = %d, %d, %d; want %d, %d, %d",
						r.NbAccepted, r.NbRejected, r.NbUndecided, c.accepted, c.rejected, c.undecided)
				}
				if got := free(r); !equal(got, c.want) {
					t.Errorf("findings = %q, want %q", got, c.want)
				}
				for _, f := range r.Findings {
					if f.Check != gnarkspect.CheckFreeHintOutput || f.Public != "" {
						t.Errorf("finding %q has Check %q and Public %q; no output was named", f, f.Check, f.Public)
					}
				}
				if r.NbUnseen != 0 {
					t.Errorf("%d hint calls not seen, want 0", r.NbUnseen)
				}
				if r.Gnark != gnarkspect.GnarkVersion() {
					t.Errorf("Gnark = %q, want %q", r.Gnark, gnarkspect.GnarkVersion())
				}
			})
		}
	}
}

// gnark has no outputs: a result the circuit publishes is a public input,
// fixed by the witness, and no mutation of the hint alone moves it. Naming the
// input in Outputs adds the mutations that move it along.
func TestMutateHintsMovesNamedOutputs(t *testing.T) {
	cases := []struct {
		name       string
		circuit    frontend.Circuit
		assignment frontend.Circuit
		outputs    []string
		// Mutations of the circuit's own hints: how many there are, and how
		// many are accepted and rejected. None is undecided.
		mutations, accepted, rejected int
		want                          []string
	}{
		{
			// The 17 mutations of UnboundedRemainder, every one rejected now
			// that Quotient pins the quotient.
			name:       "a published quotient pins the hint under a fixed witness",
			circuit:    &circuits.PublishedQuotient{},
			assignment: &circuits.PublishedQuotient{Dividend: 17, Divisor: 5, Quotient: 3},
			mutations:  17, rejected: 17,
		},
		{
			// 54 more mutations move Quotient. 8 set it to the value one
			// output is set to: 4, 2, -3, 0 and 1 for the quotient, 1, -2 and
			// 0 for the remainder (3 would leave Quotient at 3). 16 are the 8
			// pairs with Quotient moved by the step of either output. 30 pair
			// a value of one output with 0, 1, 4 or 2 for Quotient, less the
			// 6 the first kind has. The one accepted is the pair 2⋅5 + 7 with
			// Quotient 2.
			name:       "the quotient moved with the pair",
			circuit:    &circuits.PublishedQuotient{},
			assignment: &circuits.PublishedQuotient{Dividend: 17, Divisor: 5, Quotient: 3},
			outputs:    []string{"Quotient"},
			mutations:  71, accepted: 1, rejected: 70,
			want: []string{"DivModHint[0 1] [3 2] -> [2 7], Quotient 3 -> 2"},
		},
		{
			// 5 values for the output: rejected with Score as it is, accepted
			// with Score set to the same value. The 16 that set Score to
			// another value are rejected.
			name:       "a result that is the hint output",
			circuit:    &circuits.PublishedHintOutput{},
			assignment: &circuits.PublishedHintOutput{Score: 3, Seed: 3},
			outputs:    []string{"Score"},
			mutations:  26, accepted: 5, rejected: 21,
			want: []string{"IdentityHint[0] [3] -> [4], Score 3 -> 4"},
		},
		{
			// The inverse of 1 is 1, with 2, 0 and -1 to try: 3 rejected with
			// Blocked as it is, 2 with Blocked set to the same value (0 would
			// leave it), and of the 5 that set Blocked to 1 or -1, inverse 0
			// with Blocked 1 and inverse 2 with Blocked -1 are accepted. The
			// first is reported.
			name:       "a result computed from the hint output",
			circuit:    &circuits.PublishedZeroFlag{},
			assignment: &circuits.PublishedZeroFlag{Value: 1, Blocked: 0},
			outputs:    []string{"Blocked"},
			mutations:  10, accepted: 2, rejected: 8,
			want: []string{"InverseHint[0] [1] -> [0], Blocked 0 -> 1"},
		},
	}
	for _, b := range builders {
		for _, c := range cases {
			t.Run(b.name+"/"+c.name, func(t *testing.T) {
				r, err := mutate(t, b.compile, c.circuit, c.assignment, gnarkspect.MutateOptions{Hints: fixtureHints, Outputs: c.outputs})
				if err != nil {
					t.Fatalf("MutateHints: %v", err)
				}
				if r.NbMutations != c.mutations || r.NbTried != c.mutations {
					t.Errorf("%d of %d mutations tried, want %d of %d", r.NbTried, r.NbMutations, c.mutations, c.mutations)
				}
				if r.NbAccepted != c.accepted || r.NbRejected != c.rejected || r.NbUndecided != 0 {
					t.Errorf("accepted, rejected, undecided = %d, %d, %d; want %d, %d, 0",
						r.NbAccepted, r.NbRejected, r.NbUndecided, c.accepted, c.rejected)
				}
				if got := free(r); !equal(got, c.want) {
					t.Errorf("findings = %q, want %q", got, c.want)
				}
				if !equal(r.Outputs, c.outputs) {
					t.Errorf("Outputs = %q, want %q", r.Outputs, c.outputs)
				}
				for _, f := range r.Findings {
					if (f.Public != "") != (f.Check == gnarkspect.CheckFreePublicOutput) {
						t.Errorf("finding %q has Check %q and Public %q", f, f.Check, f.Public)
					}
				}
			})
		}
	}
}

func TestMutateHintsRefusesAnOutputItCannotFind(t *testing.T) {
	const want = `no public input is named "Quotent"; the public inputs are "Dividend", "Divisor", "Quotient"`
	for _, b := range builders {
		r, err := mutate(t, b.compile, &circuits.PublishedQuotient{},
			&circuits.PublishedQuotient{Dividend: 17, Divisor: 5, Quotient: 3},
			gnarkspect.MutateOptions{Hints: fixtureHints, Outputs: []string{"Quotent"}})
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: error is %v, want one containing %q\n%v", b.name, err, want, r)
		}
	}
}

// The witness given is read, never written: a mutation that moves a public
// input is solved with a witness of its own.
func TestMutateHintsLeavesTheWitnessAlone(t *testing.T) {
	for _, b := range builders {
		ccs, err := b.compile(&circuits.PublishedQuotient{})
		if err != nil {
			t.Fatalf("%s: compile: %v", b.name, err)
		}
		w, err := frontend.NewWitness(&circuits.PublishedQuotient{Dividend: 17, Divisor: 5, Quotient: 3}, ecc.BN254.ScalarField())
		if err != nil {
			t.Fatalf("%s: witness: %v", b.name, err)
		}
		before, err := w.MarshalBinary()
		if err != nil {
			t.Fatalf("%s: MarshalBinary: %v", b.name, err)
		}
		r, err := gnarkspect.MutateHints(ccs, w, gnarkspect.MutateOptions{Hints: fixtureHints, Outputs: []string{"Quotient"}})
		if err != nil {
			t.Fatalf("%s: MutateHints: %v", b.name, err)
		}
		after, err := w.MarshalBinary()
		if err != nil {
			t.Fatalf("%s: MarshalBinary: %v", b.name, err)
		}
		if !bytes.Equal(before, after) {
			t.Errorf("%s: the witness was changed", b.name)
		}
		if r.NbAccepted != 1 {
			t.Errorf("%s: %d accepted, want 1:\n%s", b.name, r.NbAccepted, r)
		}
	}
}

// The structural check and the mutation disagree about HintOutputInDeadEnd,
// and that is the point of having both: Analyze sees the output in a
// constraint and has nothing to say.
func TestAnalyzeCountsADeadEndAsRead(t *testing.T) {
	for _, b := range builders {
		r := analyze(t, b.compile, &circuits.HintOutputInDeadEnd{})
		if got := unusedHints(r); len(got) != 0 {
			t.Errorf("%s: unused hint outputs = %q, want none", b.name, got)
		}
	}
}

func TestMutationReportString(t *testing.T) {
	const finding = `free-hint-output: outputs 0, 1 of hint "github.com/da1suk8/gnarkspect/internal/circuits.DivModHint" can be 2, 7 in place of 3, 2 with every constraint still satisfied (inputs 17, 5)` + "\n"
	for _, b := range builders {
		r, err := mutate(t, b.compile, &circuits.UnboundedRemainder{},
			&circuits.UnboundedRemainder{Dividend: 17, Divisor: 5}, gnarkspect.MutateOptions{Hints: fixtureHints})
		if err != nil {
			t.Fatalf("%s: MutateHints: %v", b.name, err)
		}
		got := r.String()
		lines := strings.SplitAfterN(got, "\n", 2)
		if !strings.HasPrefix(lines[0], "gnarkspect: gnark "+gnarkspect.GnarkVersion()+", ") ||
			!strings.HasSuffix(lines[0], "; 17 of 17 mutations tried: 1 accepted\n") {
			t.Errorf("%s: summary line is %q", b.name, lines[0])
		}
		// api.ToBinary calls a hint of gnark's own, which the summary has to
		// say was not mutated.
		if r.NbGnarkCalls == 0 || !strings.Contains(lines[0], " of gnark's own left as they are") {
			t.Errorf("%s: %d calls of gnark's own hints, and the summary line is %q", b.name, r.NbGnarkCalls, lines[0])
		}
		if len(lines) != 2 || lines[1] != finding {
			t.Errorf("%s: report is\n%swant the summary line and\n%s", b.name, got, finding)
		}
	}
}

func TestMutationReportNamesTheOutputs(t *testing.T) {
	const finding = `free-public-output: public input "Quotient" can be 2 in place of 3 for the same secret inputs, with outputs 0, 1 of hint "github.com/da1suk8/gnarkspect/internal/circuits.DivModHint" 2, 7 in place of 3, 2 (inputs 17, 5)` + "\n"
	for _, b := range builders {
		r, err := mutate(t, b.compile, &circuits.PublishedQuotient{},
			&circuits.PublishedQuotient{Dividend: 17, Divisor: 5, Quotient: 3},
			gnarkspect.MutateOptions{Hints: fixtureHints, Outputs: []string{"Quotient"}})
		if err != nil {
			t.Fatalf("%s: MutateHints: %v", b.name, err)
		}
		got := r.String()
		lines := strings.SplitAfterN(got, "\n", 2)
		if !strings.HasSuffix(lines[0], `, "Quotient" named as an output; 71 of 71 mutations tried: 1 accepted`+"\n") {
			t.Errorf("%s: summary line is %q", b.name, lines[0])
		}
		if len(lines) != 2 || lines[1] != finding {
			t.Errorf("%s: report is\n%swant the summary line and\n%s", b.name, got, finding)
		}
	}
}

// A value in the upper half of the field is printed as the negative number it
// stands for. With Preimage -1 the hint returns -1, and the values to try are
// 0, -2 and 1.
func TestFreeHintOutputPrintsNegativeValues(t *testing.T) {
	r, err := mutate(t, circuits.CompileR1CS, &circuits.HintOutputInDeadEnd{},
		&circuits.HintOutputInDeadEnd{Square: 1, Preimage: -1}, gnarkspect.MutateOptions{Hints: fixtureHints})
	if err != nil {
		t.Fatalf("MutateHints: %v", err)
	}
	if r.NbMutations != 3 || r.NbAccepted != 3 || len(r.Findings) != 1 {
		t.Fatalf("%d findings from %d accepted of %d mutations, want 1 from 3 of 3\n%s", len(r.Findings), r.NbAccepted, r.NbMutations, r)
	}
	const want = " can be 0 in place of -1 with every constraint still satisfied (inputs -1)"
	if got := r.Findings[0].String(); !strings.HasSuffix(got, want) {
		t.Errorf("finding is %q, want it to end with %q", got, want)
	}
}

func TestMutateHintsStopsAtMaxRuns(t *testing.T) {
	for _, b := range builders {
		r, err := mutate(t, b.compile, &circuits.UnboundedRemainder{},
			&circuits.UnboundedRemainder{Dividend: 17, Divisor: 5}, gnarkspect.MutateOptions{Hints: fixtureHints, MaxRuns: 3})
		if err != nil {
			t.Fatalf("%s: MutateHints: %v", b.name, err)
		}
		// The pair that is accepted is the 12th mutation, so a run of 3 has
		// nothing to report, and has to say that it stopped short.
		if r.NbTried != 3 || r.NbMutations != 17 || r.NbRejected != 3 || len(r.Findings) != 0 {
			t.Errorf("%s: tried %d of %d, rejected %d, %d findings; want 3 of 17, 3 and none", b.name, r.NbTried, r.NbMutations, r.NbRejected, len(r.Findings))
		}
		if !strings.Contains(r.String(), "; 3 of 17 mutations tried: 0 accepted\n") {
			t.Errorf("%s: summary line is %q", b.name, r.String())
		}
	}
}

func TestMutateHintsOnGnarkHints(t *testing.T) {
	const invZero = "github.com/consensys/gnark/constraint/solver.InvZeroHint"
	for _, b := range builders {
		for _, gnarkToo := range []bool{false, true} {
			r, err := mutate(t, b.compile, &circuits.LooseHints{}, &circuits.LooseHints{Square: 9, Preimage: 3},
				gnarkspect.MutateOptions{Hints: fixtureHints, GnarkHints: gnarkToo})
			if err != nil {
				t.Fatalf("%s: MutateHints: %v", b.name, err)
			}
			if r.NbGnarkCalls == 0 {
				t.Errorf("%s: no call of a hint of gnark's own was counted", b.name)
			}
			found := false
			for _, f := range r.Findings {
				if f.Hint == invZero {
					found = true
					if !f.InGnark() {
						t.Errorf("%s: the finding about %s is not marked as gnark's own", b.name, invZero)
					}
				}
			}
			if found != gnarkToo {
				t.Errorf("%s, GnarkHints %v: a finding about %s: %v", b.name, gnarkToo, invZero, found)
			}
			// Either way the circuit's own findings are the same two, and
			// only Verbose lists the one about gnark's hint.
			if got, want := free(r), []string{"PairHint[0] [3] -> [4]", "PairHint[1] [3] -> [4]"}; !equal(got, want) {
				t.Errorf("%s, GnarkHints %v: findings = %q, want %q", b.name, gnarkToo, got, want)
			}
			if strings.Contains(r.String(), invZero) {
				t.Errorf("%s, GnarkHints %v: String lists a hint of gnark's own:\n%s", b.name, gnarkToo, r)
			}
			if strings.Contains(r.Verbose(), invZero) != gnarkToo {
				t.Errorf("%s, GnarkHints %v: Verbose is\n%s", b.name, gnarkToo, r.Verbose())
			}
		}
	}
}

func TestMutateHintsNeedsASolvedSystem(t *testing.T) {
	for _, b := range builders {
		// 3⋅3 is not 10.
		r, err := mutate(t, b.compile, &circuits.FullyConstrained{},
			&circuits.FullyConstrained{Square: 10, Cube: 27, Preimage: 3}, gnarkspect.MutateOptions{})
		if err == nil {
			t.Errorf("%s: no error for a witness that does not solve the system:\n%s", b.name, r)
		}
		var missing *gnarkspect.MissingHintError
		if errors.As(err, &missing) {
			t.Errorf("%s: a witness that does not solve the system is reported as a missing hint: %v", b.name, err)
		}
	}
}

// A hint that is neither registered nor given is the mistake a caller makes
// first, and the solver's own error does not say which hint it is.
func TestMutateHintsNamesTheHintsTheSolverLacks(t *testing.T) {
	const (
		divMod = "github.com/da1suk8/gnarkspect/internal/circuits.DivModHint"
		pair   = "github.com/da1suk8/gnarkspect/internal/circuits.PairHint"
	)
	cases := []struct {
		name       string
		circuit    frontend.Circuit
		assignment frontend.Circuit
		want       []string
	}{
		{"one hint", &circuits.UnboundedRemainder{}, &circuits.UnboundedRemainder{Dividend: 17, Divisor: 5}, []string{divMod}},
		// LooseHints calls a hint of gnark's own as well, which gnark has
		// registered and the error has to leave out.
		{"next to a hint of gnark's own", &circuits.LooseHints{}, &circuits.LooseHints{Square: 9, Preimage: 3}, []string{pair}},
	}
	for _, b := range builders {
		for _, c := range cases {
			r, err := mutate(t, b.compile, c.circuit, c.assignment, gnarkspect.MutateOptions{})
			if err == nil {
				t.Errorf("%s, %s: no error for a hint the solver does not have:\n%s", b.name, c.name, r)
				continue
			}
			var missing *gnarkspect.MissingHintError
			if !errors.As(err, &missing) {
				t.Errorf("%s, %s: the error is %v, want a *MissingHintError", b.name, c.name, err)
				continue
			}
			if !equal(missing.Hints, c.want) {
				t.Errorf("%s, %s: hints = %q, want %q", b.name, c.name, missing.Hints, c.want)
			}
			if !strings.Contains(err.Error(), c.want[0]) || !strings.Contains(err.Error(), "MutateOptions.Hints") {
				t.Errorf("%s, %s: the error is %q", b.name, c.name, err)
			}
		}
	}
}

func keys(r *gnarkspect.MutationReport) []string {
	var out []string
	for _, f := range r.Findings {
		if !f.InGnark() {
			out = append(out, f.Key())
		}
	}
	return out
}

// A key has the hint and the outputs and nothing that comes from the witness,
// so the same finding has the same key under another witness.
func TestFreeHintOutputKey(t *testing.T) {
	const (
		divMod = "github.com/da1suk8/gnarkspect/internal/circuits.DivModHint"
		pair   = "github.com/da1suk8/gnarkspect/internal/circuits.PairHint"
	)
	cases := []struct {
		name       string
		circuit    frontend.Circuit
		assignment frontend.Circuit
		outputs    []string
		want       []string
	}{
		{"two outputs moved together", &circuits.UnboundedRemainder{},
			&circuits.UnboundedRemainder{Dividend: 17, Divisor: 5}, nil,
			[]string{"free-hint-output:" + divMod + "#0,1"}},
		// 23 = 4⋅5 + 3, and 3⋅5 + 8 is accepted.
		{"the same under another witness", &circuits.UnboundedRemainder{},
			&circuits.UnboundedRemainder{Dividend: 23, Divisor: 5}, nil,
			[]string{"free-hint-output:" + divMod + "#0,1"}},
		{"each output on its own", &circuits.LooseHints{},
			&circuits.LooseHints{Square: 9, Preimage: 3}, nil,
			[]string{"free-hint-output:" + pair + "#0", "free-hint-output:" + pair + "#1"}},
		{"a public input moved with them", &circuits.PublishedQuotient{},
			&circuits.PublishedQuotient{Dividend: 17, Divisor: 5, Quotient: 3}, []string{"Quotient"},
			[]string{"free-public-output:Quotient@" + divMod + "#0,1"}},
	}
	for _, b := range builders {
		for _, c := range cases {
			r, err := mutate(t, b.compile, c.circuit, c.assignment, gnarkspect.MutateOptions{Hints: fixtureHints, Outputs: c.outputs})
			if err != nil {
				t.Fatalf("%s, %s: MutateHints: %v", b.name, c.name, err)
			}
			if got := keys(r); !equal(got, c.want) {
				t.Errorf("%s, %s: keys = %q, want %q", b.name, c.name, got, c.want)
			}
		}
	}
}

func TestMutationReportAllow(t *testing.T) {
	const (
		pair    = "github.com/da1suk8/gnarkspect/internal/circuits.PairHint"
		first   = "free-hint-output:" + pair + "#0"
		second  = "free-hint-output:" + pair + "#1"
		renamed = "free-hint-output:" + pair + "Renamed#0"
		both    = "free-hint-output:" + pair + "#0,1"
	)
	for _, b := range builders {
		r, err := mutate(t, b.compile, &circuits.LooseHints{}, &circuits.LooseHints{Square: 9, Preimage: 3},
			gnarkspect.MutateOptions{Hints: fixtureHints})
		if err != nil {
			t.Fatalf("%s: MutateHints: %v", b.name, err)
		}
		// Neither the hint under another name nor the two outputs as one
		// finding is what the report has. A key given twice comes back once.
		unmatched := r.Allow(renamed, first, both, renamed)
		if want := []string{renamed, both}; !equal(unmatched, want) {
			t.Errorf("%s: unmatched = %q, want %q", b.name, unmatched, want)
		}
		if got, want := keys(r), []string{second}; !equal(got, want) {
			t.Errorf("%s: the keys left are %q, want %q", b.name, got, want)
		}
		if len(r.Allowed) != 1 || r.Allowed[0].Key() != first {
			t.Errorf("%s: Allowed = %v, want the finding with key %q", b.name, r.Allowed, first)
		}
		got := r.String()
		if !strings.Contains(got, ": 10 accepted; 1 finding allowed\n") {
			t.Errorf("%s: the summary line does not count the allowed finding:\n%s", b.name, got)
		}
		if strings.Contains(got, "output 0 of hint") || !strings.Contains(got, "output 1 of hint") {
			t.Errorf("%s: the report after Allow is\n%s", b.name, got)
		}

		if unmatched := r.Allow(second); len(unmatched) != 0 {
			t.Errorf("%s: unmatched = %q, want none", b.name, unmatched)
		}
		if got := keys(r); len(got) != 0 || len(r.Allowed) != 2 {
			t.Errorf("%s: %q left and %d allowed, want none and 2", b.name, got, len(r.Allowed))
		}
		if got := r.String(); strings.Count(got, "\n") != 1 || !strings.HasSuffix(got, "; 2 findings allowed\n") {
			t.Errorf("%s: the report with every finding allowed is\n%s", b.name, got)
		}
		// An entry that outlives its finding: the second run has nothing
		// under the key any more.
		if unmatched := r.Allow(first); !equal(unmatched, []string{first}) {
			t.Errorf("%s: unmatched = %q, want %q", b.name, unmatched, []string{first})
		}
	}
}

// A circuit that calls a hint in a loop has a finding for every turn, the
// calls being told apart by their inputs. One line stands for all of them.
func TestMutationReportLines(t *testing.T) {
	one := func(v int64) []*big.Int { return []*big.Int{big.NewInt(v)} }
	finding := func(hint string, output int, input int64, calls int) gnarkspect.FreeHintOutput {
		return gnarkspect.FreeHintOutput{
			Check: gnarkspect.CheckFreeHintOutput, Hint: hint, Inputs: one(input), Calls: calls,
			Outputs: []int{output}, From: one(input), To: one(input + 1),
		}
	}
	r := &gnarkspect.MutationReport{Findings: []gnarkspect.FreeHintOutput{
		finding("example.org/zk.step", 0, 3, 1),
		finding("example.org/zk.once", 0, 3, 1),
		finding("example.org/zk.step", 0, 4, 2),
		finding("example.org/zk.step", 1, 4, 1),
		finding("example.org/zk.step", 0, 5, 1),
		finding("example.org/zk.step", 1, 6, 1),
	}}
	want := []struct {
		text     string
		findings int
	}{
		{`free-hint-output: output 0 of hint "example.org/zk.step" can be 4 in place of 3 with every constraint still satisfied (inputs 3); likewise in 3 other calls`, 3},
		{`free-hint-output: output 0 of hint "example.org/zk.once" can be 4 in place of 3 with every constraint still satisfied (inputs 3)`, 1},
		{`free-hint-output: output 1 of hint "example.org/zk.step" can be 5 in place of 4 with every constraint still satisfied (inputs 4); likewise in 1 other call`, 2},
	}
	lines := r.Lines()
	if len(lines) != len(want) {
		t.Fatalf("%d lines, want %d:\n%s", len(lines), len(want), r)
	}
	text := ""
	for i, l := range lines {
		if l.Text != want[i].text || len(l.Findings) != want[i].findings {
			t.Errorf("line %d is of %d findings and reads\n%s\nwant %d and\n%s", i, len(l.Findings), l.Text, want[i].findings, want[i].text)
		}
		text += want[i].text + "\n"
	}
	if got := r.String(); !strings.HasSuffix(got, " accepted\n"+text) {
		t.Errorf("the report is\n%swant the summary line and\n%s", got, text)
	}
	if len(r.Findings) != 6 {
		t.Errorf("Lines left %d findings in the report, want the 6 it had", len(r.Findings))
	}
}

func TestPublicInputs(t *testing.T) {
	for _, b := range builders {
		ccs, err := b.compile(&circuits.PublishedQuotient{})
		if err != nil {
			t.Fatalf("%s: compile: %v", b.name, err)
		}
		if got, want := gnarkspect.PublicInputs(ccs), []string{"Dividend", "Divisor", "Quotient"}; !equal(got, want) {
			t.Errorf("%s: public inputs = %q, want %q", b.name, got, want)
		}
		ccs, err = b.compile(&circuits.HintOutputInDeadEnd{})
		if err != nil {
			t.Fatalf("%s: compile: %v", b.name, err)
		}
		if got, want := gnarkspect.PublicInputs(ccs), []string{"Square"}; !equal(got, want) {
			t.Errorf("%s: public inputs = %q, want %q", b.name, got, want)
		}
	}
}
