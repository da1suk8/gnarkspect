package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// coverModule writes the package cover into the module in dir. Each circuit
// has a number of calls, outputs and replacements that is known, and a
// reason for what was not tried, as the comments say. The hints are
// registered in a test file, as a module registers its own.
func coverModule(t *testing.T, dir string) {
	write(t, filepath.Join(dir, "cover", "circuit.go"), `package cover

import (
	"math/big"

	"github.com/consensys/gnark/frontend"
)

func echo(_ *big.Int, in, out []*big.Int) error {
	out[0].Set(in[0])
	return nil
}

func copyAll(_ *big.Int, in, out []*big.Int) error {
	for _, o := range out {
		o.Set(in[0])
	}
	return nil
}

// Twice calls echo on A and on B and holds each output to its input.
type Twice struct {
	A, B frontend.Variable
}

func (c *Twice) Define(api frontend.API) error {
	for _, v := range []frontend.Variable{c.A, c.B} {
		out, err := api.Compiler().NewHint(echo, 1, v)
		if err != nil {
			return err
		}
		api.AssertIsEqual(out[0], v)
	}
	return nil
}

// Wide asks copyAll for five copies of X and holds each to X.
type Wide struct {
	X frontend.Variable
}

func (c *Wide) Define(api frontend.API) error {
	out, err := api.Compiler().NewHint(copyAll, 5, c.X)
	if err != nil {
		return err
	}
	for _, o := range out {
		api.AssertIsEqual(o, c.X)
	}
	return nil
}

// Fed gives echo its public input and holds the output to it.
type Fed struct {
	X frontend.Variable `+"`"+`gnark:",public"`+"`"+`
}

func (c *Fed) Define(api frontend.API) error {
	out, err := api.Compiler().NewHint(echo, 1, c.X)
	if err != nil {
		return err
	}
	api.AssertIsEqual(out[0], c.X)
	return nil
}

// Score publishes what echo returns of Seed, which is all it says of Score.
type Score struct {
	Score frontend.Variable `+"`"+`gnark:",public"`+"`"+`
	Seed  frontend.Variable
}

func (c *Score) Define(api frontend.API) error {
	out, err := api.Compiler().NewHint(echo, 1, c.Seed)
	if err != nil {
		return err
	}
	api.AssertIsEqual(c.Score, out[0])
	return nil
}

// Zero calls a hint of gnark's own and none of the package's.
type Zero struct {
	In   frontend.Variable
	Flag frontend.Variable `+"`"+`gnark:",public"`+"`"+`
}

func (c *Zero) Define(api frontend.API) error {
	api.AssertIsEqual(api.IsZero(c.In), c.Flag)
	return nil
}

// Committed commits to its secret input and calls no hint itself.
type Committed struct {
	Square frontend.Variable `+"`"+`gnark:",public"`+"`"+`
	Root   frontend.Variable
}

func (c *Committed) Define(api frontend.API) error {
	commitment, err := api.(frontend.Committer).Commit(c.Root)
	if err != nil {
		return err
	}
	api.AssertIsDifferent(commitment, c.Square)
	api.AssertIsEqual(api.Mul(c.Root, c.Root), c.Square)
	return nil
}
`)
	write(t, filepath.Join(dir, "cover", "witnesses_test.go"), `package cover

import (
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
)

func init() { solver.RegisterHint(echo, copyAll) }

func GnarkspectWitnesses() map[string][]frontend.Circuit {
	return map[string][]frontend.Circuit{
		"Twice":     {&Twice{A: 3, B: 5}, &Twice{A: 3, B: 3}, nil},
		"Wide":      {&Wide{X: 3}},
		"Fed":       {&Fed{X: 3}},
		"Score":     {&Score{Score: 3, Seed: 3}},
		"Zero":      {&Zero{In: 5, Flag: 0}},
		"Committed": {&Committed{Square: 9, Root: 3}},
	}
}
`)
}

// TestRunSaysHowFarEachHintWent runs the command with -json and -mutate on
// coverModule: every witness that could be used says of each hint the
// solver called how far the replacements went in its calls, and what of
// them no constraint was asked about, and why.
func TestRunSaysHowFarEachHintWent(t *testing.T) {
	if v := os.Getenv("GNARKSPECT_WANT_GNARK"); v != "" {
		t.Skipf("scripts/test-gnark-versions.sh runs the command on gnark %s itself", v)
	}
	dir := targetModule(t)
	coverModule(t, dir)
	enter(t, dir)

	type witness struct {
		Witness        int        `json:"witness"`
		Error          string     `json:"error"`
		HintCalls      int        `json:"hint_calls"`
		GnarkHintCalls int        `json:"gnark_hint_calls"`
		Unseen         int        `json:"hint_calls_not_seen"`
		Mutations      int        `json:"mutations"`
		Tried          int        `json:"tried"`
		Accepted       int        `json:"accepted"`
		Rejected       int        `json:"rejected"`
		Undecided      int        `json:"undecided"`
		Hints          []jsonHint `json:"hints"`
	}
	type document struct {
		ExitStatus int `json:"exit_status"`
		Packages   []struct {
			Circuits []struct {
				Circuit   string    `json:"circuit"`
				Mutations []witness `json:"mutations"`
			} `json:"circuits"`
		} `json:"packages"`
	}
	before := snapshot(t, dir)
	// hints runs the command and returns the witnesses of each circuit.
	hints := func(t *testing.T, code int, args ...string) map[string][]witness {
		t.Helper()
		var stdout, stderr bytes.Buffer
		if got := run(append([]string{"-json", "-mutate"}, args...), &stdout, &stderr); got != code {
			t.Errorf("exit status %d, want %d\nstderr:\n%s", got, code, stderr.String())
		}
		text := stdout.String()
		var doc document
		if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil {
			t.Fatalf("%v\nstdout:\n%s\nstderr:\n%s", err, text, stderr.String())
		}
		if strings.Contains(text, "null") {
			t.Errorf("the document has a null:\n%s", text)
		}
		got := map[string][]witness{}
		used := 0
		for _, p := range doc.Packages {
			for _, c := range p.Circuits {
				got[c.Circuit] = c.Mutations
				for _, w := range c.Mutations {
					if w.Error != "" {
						if w.Hints != nil {
							t.Errorf("%s, witness %d: hints %+v next to the error %q", c.Circuit, w.Witness, w.Hints, w.Error)
						}
						continue
					}
					used++
					addsUpInDocument(t, c.Circuit, w.Witness, w.HintCalls+w.Unseen, w.GnarkHintCalls,
						[5]int{w.Mutations, w.Tried, w.Accepted, w.Rejected, w.Undecided}, w.Hints, args)
				}
			}
		}
		// A witness that could be used has the list, empty or not, and the
		// one that could not has none.
		if n := strings.Count(text, `"hints": [`); n != used {
			t.Errorf("the document has \"hints\" %d times, for %d witnesses that could be used:\n%s", n, used, text)
		}
		if after := snapshot(t, dir); !reflect.DeepEqual(before, after) {
			t.Errorf("the module was modified:\nbefore %v\nafter  %v", before, after)
		}
		return got
	}
	// own leaves out the hints of gnark's own.
	own := func(list []jsonHint) []jsonHint {
		var out []jsonHint
		for _, h := range list {
			if !h.InGnark {
				out = append(out, h)
			}
		}
		return out
	}
	const (
		echo    = "example.org/target/cover.echo"
		copyAll = "example.org/target/cover.copyAll"
		invZero = "github.com/consensys/gnark/constraint/solver.InvZeroHint"
	)
	none := []jsonNotChecked{}
	compare := func(t *testing.T, circuit string, w witness, want []jsonHint) {
		t.Helper()
		if got := own(w.Hints); !reflect.DeepEqual(got, want) {
			t.Errorf("%s, witness %d: hints\n%+v\nwant\n%+v", circuit, w.Witness, got, want)
		}
	}

	t.Run("with -output", func(t *testing.T) {
		// The third witness of Twice is nil: exit status 2.
		got := hints(t, exitError, "-output", "X", "-output", "Score", "./cover")
		twice := got["Twice"]
		if len(twice) != 3 || twice[2].Error == "" {
			t.Fatalf("Twice: %+v, want three witnesses, the last with an error", twice)
		}
		// 3 and 5: two calls, 5 values each (4, 2, -3, 0, 1 and 6, 4, -5,
		// 0, 1), all rejected.
		compare(t, "Twice", twice[0], []jsonHint{{Hint: echo, Calls: 2, CallsTried: 2, Outputs: 2, OutputsTried: 2,
			Mutations: 10, Tried: 10, Rejected: 10, NotChecked: none}})
		// 3 and 3: two calls that cannot be told apart, replaced together
		// with the 5 values of 3, and counted as two.
		compare(t, "Twice", twice[1], []jsonHint{{Hint: echo, Calls: 2, CallsTried: 2, Outputs: 2, OutputsTried: 2,
			Mutations: 5, Tried: 5, Rejected: 5, NotChecked: none}})
		// 5 values for each of 5 outputs, and no pair: a call with more
		// than 4 outputs has none.
		compare(t, "Wide", got["Wide"][0], []jsonHint{{Hint: copyAll, Calls: 1, CallsTried: 1, Outputs: 5, OutputsTried: 5,
			Mutations: 25, Tried: 25, Rejected: 25,
			NotChecked: []jsonNotChecked{{Reason: "many-outputs", Calls: 1}}}})
		// 5 values with X as it is, rejected, and 21 that move X, which
		// the call is then made with: no call has the input 3.
		compare(t, "Fed", got["Fed"][0], []jsonHint{{Hint: echo, Calls: 1, CallsTried: 1, Outputs: 1, OutputsTried: 1,
			Mutations: 26, Tried: 26, Rejected: 5, Undecided: 21, PublicMutations: 21, PublicTried: 21, PublicUndecided: 21,
			NotChecked: []jsonNotChecked{{Reason: "call-not-made", Calls: 1, Mutations: 21}}}})
		// 5 values with Score as it is, rejected. 5 with Score set to the
		// same value, accepted. 16 with Score set to 0, 1, 4 or 2 and the
		// output to another of its 5 values, rejected.
		compare(t, "Score", got["Score"][0], []jsonHint{{Hint: echo, Calls: 1, CallsTried: 1, Outputs: 1, OutputsTried: 1,
			Mutations: 26, Tried: 26, Accepted: 5, Rejected: 21, PublicMutations: 21, PublicTried: 21, NotChecked: none}})
		// The one hint call is of gnark's own, left as it is.
		if zero := got["Zero"]; len(zero) != 1 || !reflect.DeepEqual(zero[0].Hints, []jsonHint{{Hint: invZero, InGnark: true, Calls: 1, Outputs: 1,
			NotChecked: []jsonNotChecked{{Reason: "no-gnark-hints", Calls: 1}}}}) {
			t.Errorf("Zero: %+v", zero)
		}
		// gnark v0.9.0, which go.mod pins, makes a commitment with a hint
		// it registers under an id of its own: the run does not see the
		// call, and nothing of it is tried. The call is under the name of
		// the function registered under that id.
		committed := got["Committed"]
		if len(committed) != 1 || committed[0].Unseen != 1 || !reflect.DeepEqual(committed[0].Hints, []jsonHint{{
			Hint: "github.com/consensys/gnark/frontend/cs.Bsb22CommitmentComputePlaceholder", InGnark: true, Calls: 1, Outputs: 1,
			NotChecked: []jsonNotChecked{{Reason: "calls-not-seen", Calls: 1}}}}) {
			t.Errorf("Committed: %+v, want one witness and the one call of the commitment, not seen", committed)
		}
	})

	t.Run("with -mutate-runs", func(t *testing.T) {
		got := hints(t, exitError, "-mutate-runs", "7", "./cover")
		// The 5 values of the call with input 3, then 2 of the 5 of the
		// call with 5.
		compare(t, "Twice", got["Twice"][0], []jsonHint{{Hint: echo, Calls: 2, CallsTried: 2, Outputs: 2, OutputsTried: 2,
			Mutations: 10, Tried: 7, Rejected: 7,
			NotChecked: []jsonNotChecked{{Reason: "mutate-runs", Calls: 1, Mutations: 3}}}})
		// 5 is fewer than 7: all of it.
		compare(t, "Twice", got["Twice"][1], []jsonHint{{Hint: echo, Calls: 2, CallsTried: 2, Outputs: 2, OutputsTried: 2,
			Mutations: 5, Tried: 5, Rejected: 5, NotChecked: none}})
		// The 5 values of the first output and 2 of the second: the other
		// three outputs were not tried.
		compare(t, "Wide", got["Wide"][0], []jsonHint{{Hint: copyAll, Calls: 1, CallsTried: 1, Outputs: 5, OutputsTried: 2,
			Mutations: 25, Tried: 7, Rejected: 7,
			NotChecked: []jsonNotChecked{{Reason: "many-outputs", Calls: 1}, {Reason: "mutate-runs", Calls: 1, Mutations: 18}}}})
		// Without -output, the 5 that keep the witness.
		compare(t, "Fed", got["Fed"][0], []jsonHint{{Hint: echo, Calls: 1, CallsTried: 1, Outputs: 1, OutputsTried: 1,
			Mutations: 5, Tried: 5, Rejected: 5, NotChecked: none}})
	})

	t.Run("with -mutate-runs and -output", func(t *testing.T) {
		// Score has replacements that are accepted: exit status 1.
		got := hints(t, exitFindings, "-mutate-runs", "10", "-output", "X", "-output", "Score",
			"-circuit", "Fed", "-circuit", "Score", "./cover")
		// The 5 that keep the witness, rejected, then 5 of the 21 that
		// move X, undecided as above. The other 16 were not tried.
		compare(t, "Fed", got["Fed"][0], []jsonHint{{Hint: echo, Calls: 1, CallsTried: 1, Outputs: 1, OutputsTried: 1,
			Mutations: 26, Tried: 10, Rejected: 5, Undecided: 5, PublicMutations: 21, PublicTried: 5, PublicUndecided: 5,
			NotChecked: []jsonNotChecked{{Reason: "mutate-runs", Calls: 1, Mutations: 16}, {Reason: "call-not-made", Calls: 1, Mutations: 5}}}})
		// The 5 that keep the witness, rejected, then the 5 that set Score
		// to the output's value, accepted. The other 16 were not tried.
		compare(t, "Score", got["Score"][0], []jsonHint{{Hint: echo, Calls: 1, CallsTried: 1, Outputs: 1, OutputsTried: 1,
			Mutations: 26, Tried: 10, Accepted: 5, Rejected: 5, PublicMutations: 21, PublicTried: 5,
			NotChecked: []jsonNotChecked{{Reason: "mutate-runs", Calls: 1, Mutations: 16}}}})
	})

	t.Run("with -gnark-hints", func(t *testing.T) {
		got := hints(t, exitClean, "-gnark-hints", "-circuit", "Zero", "./cover")
		zero := got["Zero"]
		if len(zero) != 1 || len(zero[0].Hints) != 1 {
			t.Fatalf("Zero: %+v, want one witness and one hint", zero)
		}
		if h := zero[0].Hints[0]; h.Hint != invZero || !h.InGnark || h.Calls != 1 || h.CallsTried != 1 || h.OutputsTried != 1 ||
			h.Mutations == 0 || h.Tried != h.Mutations || len(h.NotChecked) != 0 {
			t.Errorf("Zero: %+v, want its one call replaced", h)
		}
	})
}

// addsUpInDocument checks that the hints of a witness add up to its numbers:
// calls are those seen and not, the hints of gnark's own are left as they
// are in a run without -gnark-hints, the mutations of the hints are the
// witness's, and the reasons for mutations account for those not tried and
// those undecided.
func addsUpInDocument(t *testing.T, circuit string, witness, calls, gnarkCalls int, numbers [5]int, hints []jsonHint, args []string) {
	t.Helper()
	gnarkHints := false
	for _, a := range args {
		gnarkHints = gnarkHints || a == "-gnark-hints"
	}
	var (
		sum                         [5]int
		total, skipped, left, undec int
	)
	for i, h := range hints {
		if i > 0 && hints[i-1].Hint >= h.Hint {
			t.Errorf("%s, witness %d: %q comes after %q", circuit, witness, h.Hint, hints[i-1].Hint)
		}
		total += h.Calls
		for j, n := range [5]int{h.Mutations, h.Tried, h.Accepted, h.Rejected, h.Undecided} {
			sum[j] += n
		}
		for _, n := range h.NotChecked {
			switch n.Reason {
			case "no-gnark-hints":
				skipped += n.Calls
			case "mutate-runs":
				left += n.Mutations
			case "hint-failed", "call-not-made":
				undec += n.Mutations
			}
		}
	}
	want := gnarkCalls
	if gnarkHints {
		want = 0
	}
	if total != calls || sum != numbers || skipped != want || left != numbers[0]-numbers[1] || undec != numbers[4] {
		t.Errorf("%s, witness %d: the hints have %d calls, %d left as gnark's own, numbers %v, %d not tried and %d undecided; the witness has %d calls, %d of gnark's own, numbers %v",
			circuit, witness, total, skipped, sum, left, undec, calls, gnarkCalls, numbers)
	}
}
