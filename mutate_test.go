package gnarkspect_test

import (
	"fmt"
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
// off.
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
		out = append(out, fmt.Sprintf("%s%v %v -> %v", name, f.Outputs, f.From, f.To))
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
		if r, err := mutate(t, b.compile, &circuits.FullyConstrained{},
			&circuits.FullyConstrained{Square: 10, Cube: 27, Preimage: 3}, gnarkspect.MutateOptions{}); err == nil {
			t.Errorf("%s: no error for a witness that does not solve the system:\n%s", b.name, r)
		}
		// DivModHint is neither registered nor given.
		if r, err := mutate(t, b.compile, &circuits.UnboundedRemainder{},
			&circuits.UnboundedRemainder{Dividend: 17, Divisor: 5}, gnarkspect.MutateOptions{}); err == nil {
			t.Errorf("%s: no error for a hint the solver does not have:\n%s", b.name, r)
		}
	}
}
