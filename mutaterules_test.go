package gnarkspect_test

import (
	"bytes"
	"encoding/json"
	"math/big"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/logger"
	"github.com/da1suk8/gnarkspect"
	"github.com/da1suk8/gnarkspect/internal/circuits"
)

// Like mutate_test.go, this file is compiled against every supported gnark
// release, and every case runs on both constraint shapes.

// TestMutateHintsPutsGnarkLoggerBack gives gnark a logger that writes to a
// buffer and runs MutateHints twice: with a public input named as an output,
// which makes the solver fail on most mutations, and with a witness that does
// not solve, which makes MutateHints return an error. Either way the logger
// is off while it runs and is the one it was when MutateHints returns.
func TestMutateHintsPutsGnarkLoggerBack(t *testing.T) {
	previous := logger.Logger()
	t.Cleanup(func() { logger.Set(previous) })
	cases := []struct {
		name      string
		quotient  int
		wantError bool
	}{
		{name: "a run that returns a report", quotient: 3},
		{name: "a run that returns an error", quotient: 4, wantError: true},
	}
	for _, b := range builders {
		for _, c := range cases {
			t.Run(b.name+"/"+c.name, func(t *testing.T) {
				// Compiled first: the compiler logs as well.
				ccs, err := b.compile(&circuits.PublishedQuotient{})
				if err != nil {
					t.Fatalf("compile: %v", err)
				}
				w, err := frontend.NewWitness(&circuits.PublishedQuotient{Dividend: 17, Divisor: 5, Quotient: c.quotient}, ecc.BN254.ScalarField())
				if err != nil {
					t.Fatalf("witness: %v", err)
				}
				// This logger writes every level from debug (0) up, as JSON
				// lines. What else a line has (a time, when gnark's own logger
				// stamps one) depends on how gnark started, and is not read.
				var buf bytes.Buffer
				logger.Set(previous.Output(&buf).Level(0))

				log := logger.Logger()
				log.Info().Msg("before")
				r, err := gnarkspect.MutateHints(ccs, w, gnarkspect.MutateOptions{Hints: fixtureHints, Outputs: []string{"Quotient"}})
				switch {
				case c.wantError && err == nil:
					t.Fatalf("MutateHints returned no error for a witness that does not solve:\n%s", r)
				case !c.wantError && err != nil:
					t.Fatalf("MutateHints: %v", err)
				case !c.wantError && r.NbRejected == 0:
					t.Fatalf("no mutation was rejected, so the solver had nothing to log:\n%s", r)
				}
				log = logger.Logger()
				log.Info().Msg("after")

				var messages []string
				for _, line := range bytes.Split(bytes.TrimSpace(buf.Bytes()), []byte("\n")) {
					var fields struct {
						Message string `json:"message"`
					}
					if err := json.Unmarshal(line, &fields); err != nil {
						t.Fatalf("gnark's logger wrote a line that is not JSON: %q", line)
					}
					messages = append(messages, fields.Message)
				}
				if want := []string{"before", "after"}; !equal(messages, want) {
					t.Errorf("gnark's logger wrote messages %q, want %q:\n%s", messages, want, buf.String())
				}
			})
		}
	}
}

// echoed gives a hint its public input and holds the hint to give it back.
// The circuit is sound: the output is X, and X is whatever the verifier says.
type echoed struct {
	X frontend.Variable `gnark:",public"`
}

func (c *echoed) Define(api frontend.API) error {
	out, err := api.Compiler().NewHint(circuits.IdentityHint, 1, c.X)
	if err != nil {
		return err
	}
	api.AssertIsEqual(out[0], c.X)
	return nil
}

// TestMutateHintsLeavesACallNotMadeUndecided names as an output the public
// input that is the hint's input. A mutation that moves it is about the call
// with input 3, and the solver makes the call with the value it was moved
// to: no output is replaced, the solve succeeds with the hint's own outputs,
// and that says nothing about the hint. Such a mutation is undecided, never
// accepted.
func TestMutateHintsLeavesACallNotMadeUndecided(t *testing.T) {
	for _, b := range builders {
		t.Run(b.name, func(t *testing.T) {
			r, err := mutate(t, b.compile, &echoed{}, &echoed{X: 3},
				gnarkspect.MutateOptions{Hints: fixtureHints, Outputs: []string{"X"}})
			if err != nil {
				t.Fatalf("MutateHints: %v", err)
			}
			// 5 values for the output with X as it is, all rejected. The 21
			// others move X: 5 set it to the value the output is set to and 16
			// set it to 0, 1, 4 or 2 next to a value of the output, as in
			// TestMutateHintsMovesNamedOutputs.
			if r.NbMutations != 26 || r.NbTried != 26 {
				t.Errorf("%d of %d mutations tried, want 26 of 26", r.NbTried, r.NbMutations)
			}
			if r.NbAccepted != 0 || r.NbRejected != 5 || r.NbUndecided != 21 {
				t.Errorf("accepted, rejected, undecided = %d, %d, %d; want 0, 5, 21", r.NbAccepted, r.NbRejected, r.NbUndecided)
			}
			if got := free(r); len(got) != 0 {
				t.Errorf("findings = %q, want none", got)
			}
		})
	}
}

// keepAndZero returns its first input and 0.
func keepAndZero(_ *big.Int, inputs, outputs []*big.Int) error {
	outputs[0].Set(inputs[0])
	outputs[1].SetInt64(0)
	return nil
}

// pinnedPair publishes the first output of keepAndZero as Out. Where the
// witness has Out, at X, the second output is multiplied by 0 and is free on
// its own. Where Out is moved by -1, the second output has to move by S with
// it: neither output moves Out alone, and the pair does.
type pinnedPair struct {
	Out  frontend.Variable `gnark:",public"`
	X, S frontend.Variable
}

func (c *pinnedPair) Define(api frontend.API) error {
	out, err := api.Compiler().NewHint(keepAndZero, 2, c.X, c.S)
	if err != nil {
		return err
	}
	api.AssertIsEqual(out[0], c.Out)
	// (Out - X)(out[1] - (X - out[0])S) = 0
	api.AssertIsEqual(api.Mul(api.Sub(c.Out, c.X), api.Sub(out[1], api.Mul(api.Sub(c.X, out[0]), c.S))), 0)
	return nil
}

// TestMutateHintsKeepsAPairThatMovesAPublicInput runs MutateHints on
// pinnedPair with Out named as an output. The second output is free with the
// witness as it is, and that is a finding. The pair moved with Out is one as
// well: what is free alone with the witness as it is says nothing about what
// is free when a public input moves, so it does not stand for the pair.
func TestMutateHintsKeepsAPairThatMovesAPublicInput(t *testing.T) {
	for _, b := range builders {
		t.Run(b.name, func(t *testing.T) {
			r, err := mutate(t, b.compile, &pinnedPair{}, &pinnedPair{Out: 7, X: 7, S: 3},
				gnarkspect.MutateOptions{Hints: []solver.Hint{keepAndZero}, Outputs: []string{"Out"}})
			if err != nil {
				t.Fatalf("MutateHints: %v", err)
			}
			want := []string{
				"keepAndZero[1] [0] -> [1]",
				"keepAndZero[0 1] [7 0] -> [6 3], Out 7 -> 6",
			}
			if got := free(r); !equal(got, want) {
				t.Errorf("findings = %q, want %q\n%s", got, want, r)
			}
			if r.NbUndecided != 0 {
				t.Errorf("%d mutations undecided, want 0", r.NbUndecided)
			}
		})
	}
}
