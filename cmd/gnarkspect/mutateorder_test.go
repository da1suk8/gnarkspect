package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

// orderModule writes the package div into the module in dir: a division by a
// hint of the module, with the quotient and the remainder held to 8 bits each
// and not the remainder below the divisor, among eight values that gnark's
// own hint decomposes into 100 bits. With -gnark-hints there are more
// replacements of what that hint returned than -mutate-runs has runs.
//
// And the package flag: a public input that says whether a secret one is
// zero, computed from gnark's own InvZeroHint called directly and not tied to
// the secret one, beside a hint of the module that is fully held. The
// replacement that finds the free flag is one of gnark's own hint.
func orderModule(t *testing.T, dir string) {
	write(t, filepath.Join(dir, "div", "circuit.go"), `package div

import (
	"math/big"

	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
)

func init() { solver.RegisterHint(divMod) }

func divMod(_ *big.Int, in, out []*big.Int) error {
	out[0].DivMod(in[0], in[1], out[1])
	return nil
}

func divide(api frontend.API, dividend, divisor frontend.Variable, wide []frontend.Variable) (frontend.Variable, error) {
	out, err := api.Compiler().NewHint(divMod, 2, dividend, divisor)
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

// Division keeps the quotient to itself.
type Division struct {
	Dividend, Divisor frontend.Variable `+"`"+`gnark:",public"`+"`"+`
	Wide              [8]frontend.Variable
}

func (c *Division) Define(api frontend.API) error {
	_, err := divide(api, c.Dividend, c.Divisor, c.Wide[:])
	return err
}

// Published publishes the quotient.
type Published struct {
	Dividend, Divisor, Quotient frontend.Variable `+"`"+`gnark:",public"`+"`"+`
	Wide                        [8]frontend.Variable
}

func (c *Published) Define(api frontend.API) error {
	quotient, err := divide(api, c.Dividend, c.Divisor, c.Wide[:])
	if err != nil {
		return err
	}
	api.AssertIsEqual(quotient, c.Quotient)
	return nil
}
`)
	write(t, filepath.Join(dir, "flag", "circuit.go"), `package flag

import (
	"math/big"

	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
)

func init() { solver.RegisterHint(inverse) }

func inverse(q *big.Int, in, out []*big.Int) error {
	out[0].ModInverse(in[0], q)
	return nil
}

// Flagged publishes whether X is zero, without the constraint that ties the
// flag to X.
type Flagged struct {
	X, Y frontend.Variable
	Flag frontend.Variable `+"`"+`gnark:",public"`+"`"+`
}

func (c *Flagged) Define(api frontend.API) error {
	inv, err := api.Compiler().NewHint(inverse, 1, c.Y)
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
`)
	write(t, filepath.Join(dir, "flag", "witnesses_test.go"), `package flag

import "github.com/consensys/gnark/frontend"

func GnarkspectWitnesses() map[string][]frontend.Circuit {
	return map[string][]frontend.Circuit{
		"Flagged": {&Flagged{X: 5, Y: 7, Flag: 0}},
	}
}
`)
	write(t, filepath.Join(dir, "div", "witnesses_test.go"), `package div

import "github.com/consensys/gnark/frontend"

func GnarkspectWitnesses() map[string][]frontend.Circuit {
	wide := [8]frontend.Variable{11, 1011, 2011, 3011, 4011, 5011, 6011, 7011}
	return map[string][]frontend.Circuit{
		"Division":  {&Division{Dividend: 17, Divisor: 5, Wide: wide}},
		"Published": {&Published{Dividend: 17, Divisor: 5, Quotient: 3, Wide: wide}},
	}
}
`)
}

// TestRunGivesGnarksOwnHintsRunsOfTheirOwn runs the command with -mutate and
// -gnark-hints on orderModule, under a module path that sorts before the path
// of gnark and under one that sorts after it. The hints are ordered by their
// names, which start with the path of their package. Under both, a run that
// -mutate-runs cuts short says of the hint of the module what the run without
// -gnark-hints says of it, and finds what that run finds; and of gnark's own
// hints it tries -mutate-runs replacements beside those.
func TestRunGivesGnarksOwnHintsRunsOfTheirOwn(t *testing.T) {
	if v := os.Getenv("GNARKSPECT_WANT_GNARK"); v != "" {
		t.Skipf("scripts/test-gnark-versions.sh runs the command on gnark %s itself", v)
	}
	const gnark = "github.com/consensys/gnark/"

	type witness struct {
		Mutations int        `json:"mutations"`
		Tried     int        `json:"tried"`
		Hints     []jsonHint `json:"hints"`
		Findings  []struct {
			Key string `json:"key"`
		} `json:"findings"`
	}
	type document struct {
		Packages []struct {
			Circuits []struct {
				Circuit   string    `json:"circuit"`
				Mutations []witness `json:"mutations"`
			} `json:"circuits"`
		} `json:"packages"`
	}
	// witnesses runs the command with -json and returns the one witness of
	// each circuit.
	witnesses := func(t *testing.T, code int, args ...string) map[string]witness {
		t.Helper()
		var stdout, stderr bytes.Buffer
		if got := run(append([]string{"-json", "-mutate"}, args...), &stdout, &stderr); got != code {
			t.Errorf("%v: exit status %d, want %d\nstderr:\n%s", args, got, code, stderr.String())
		}
		var doc document
		if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil {
			t.Fatalf("%v: %v\nstdout:\n%s\nstderr:\n%s", args, err, stdout.String(), stderr.String())
		}
		out := map[string]witness{}
		for _, p := range doc.Packages {
			for _, c := range p.Circuits {
				if len(c.Mutations) != 1 {
					t.Fatalf("%v: %s has %d witnesses, want 1\n%s", args, c.Circuit, len(c.Mutations), stdout.String())
				}
				out[c.Circuit] = c.Mutations[0]
			}
		}
		return out
	}
	// split returns the hint of the module and what was tried of the others,
	// which are gnark's own.
	split := func(t *testing.T, w witness, divMod string) (own jsonHint, gnarks int) {
		t.Helper()
		found := false
		for _, h := range w.Hints {
			switch {
			case h.Hint == divMod:
				own, found = h, true
			case !h.InGnark:
				t.Errorf("hint %s is neither %s nor one of gnark's own", h.Hint, divMod)
			default:
				gnarks += h.Tried
			}
		}
		if !found {
			t.Fatalf("no hint %s among %+v", divMod, w.Hints)
		}
		return own, gnarks
	}
	keys := func(w witness) string {
		var out []string
		for _, f := range w.Findings {
			out = append(out, f.Key)
		}
		return strings.Join(out, " ")
	}

	for _, c := range []struct {
		name, module string
		before       bool
	}{
		{"a module path before gnark's", "example.org/target", true},
		{"a module path after gnark's", "zeta.example/target", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			divMod := c.module + "/div.divMod"
			if (divMod < gnark) != c.before {
				t.Fatalf("%s sorts before %s: %v", divMod, gnark, divMod < gnark)
			}
			dir := targetModule(t)
			gomod, err := os.ReadFile(filepath.Join(dir, "go.mod"))
			if err != nil {
				t.Fatal(err)
			}
			renamed := strings.Replace(string(gomod), "module example.org/target\n", "module "+c.module+"\n", 1)
			if !strings.Contains(renamed, "module "+c.module+"\n") {
				t.Fatalf("go.mod of the module does not name it:\n%s", gomod)
			}
			write(t, filepath.Join(dir, "go.mod"), renamed)
			orderModule(t, dir)
			enter(t, dir)

			const (
				freeHint   = "free-hint-output:"
				freePublic = "free-public-output:Quotient@"
			)
			// A free public output makes the exit status 1, with -gnark-hints
			// as without.
			with := witnesses(t, exitFindings, "-gnark-hints", "-output", "Quotient", "./div")
			without := witnesses(t, exitFindings, "-output", "Quotient", "./div")
			for _, circuit := range []struct {
				name      string
				mutations int
				finding   string
			}{
				// The 17 that keep the witness, and the 54 that move Quotient.
				{"Division", 17, freeHint + divMod + "#0,1"},
				{"Published", 71, freePublic + divMod + "#0,1"},
			} {
				w := with[circuit.name]
				own, gnarks := split(t, w, divMod)
				// gnark's own hints have more than 1000, and 1000 runs of
				// their own beside the ones of the hint of the module.
				if w.Mutations <= 1000+circuit.mutations || gnarks != 1000 || w.Tried != 1000+circuit.mutations {
					t.Errorf("%s: %d of %d replacements tried, %d of them of gnark's own hints; want %d of more, 1000 of them of gnark's",
						circuit.name, w.Tried, w.Mutations, gnarks, 1000+circuit.mutations)
				}
				alone, _ := split(t, without[circuit.name], divMod)
				if !reflect.DeepEqual(own, alone) {
					t.Errorf("%s: with -gnark-hints the hint has\n%+v\nand without\n%+v", circuit.name, own, alone)
				}
				if own.Mutations != circuit.mutations || own.Tried != own.Mutations || len(own.NotChecked) != 0 {
					t.Errorf("%s: %d of %d replacements of the hint tried, not_checked %+v; want %d of %d and nothing",
						circuit.name, own.Tried, own.Mutations, own.NotChecked, circuit.mutations, circuit.mutations)
				}
				if got := keys(w); got != circuit.finding {
					t.Errorf("%s: findings %q, want %q", circuit.name, got, circuit.finding)
				}
				if got, want := keys(w), keys(without[circuit.name]); got != want {
					t.Errorf("%s: findings %q with -gnark-hints, %q without", circuit.name, got, want)
				}
			}

			// With fewer runs than the hint of the module has replacements,
			// it has that many, and gnark's own hints have as many.
			cut := witnesses(t, exitClean, "-gnark-hints", "-mutate-runs", "12", "-circuit", "Division", "./div")
			own, gnarks := split(t, cut["Division"], divMod)
			if own.Tried != 12 || own.Mutations != 17 || gnarks != 12 || cut["Division"].Tried != 24 {
				t.Errorf("with 12 runs: %d of %d replacements of the hint tried and %d of gnark's own hints, %d in all; want 12 of 17, 12 and 24",
					own.Tried, own.Mutations, gnarks, cut["Division"].Tried)
			}

			// The text report of the same run lists the finding.
			var stdout, stderr bytes.Buffer
			if code := run([]string{"-mutate", "-gnark-hints", "-circuit", "Division", "./div"}, &stdout, &stderr); code != exitClean {
				t.Errorf("exit status %d, want %d\nstderr:\n%s", code, exitClean, stderr.String())
			}
			want := " mutations tried: 1 accepted\n" +
				`free-hint-output: outputs 0, 1 of hint "` + divMod + `" can be 2, 7 in place of 3, 2 with every constraint still satisfied (inputs 17, 5)` + "\n"
			if !strings.Contains(stdout.String(), "; 1017 of ") || !strings.Contains(stdout.String(), want) {
				t.Errorf("the report does not have %q after \"; 1017 of \":\n%s", want, stdout.String())
			}

			// The free flag is found by the 13th of the 18 replacements of
			// InvZeroHint: after each output alone and the ones that set
			// Flag to what the output is set to, the fourth that sets it to
			// 1. So it is found from 13 runs on, whatever the module is
			// called and however many replacements its own hint has. With
			// one limit for the hints of both, the module's hint, which has
			// 18 as well and whose name sorts after gnark's here, left that
			// replacement the 22nd place.
			const free = "free-public-output:Flag@github.com/consensys/gnark/constraint/solver.InvZeroHint#0"
			sweep := []int{5, 12, 13, 22, 30, 36}
			if !c.before {
				sweep = nil
				for n := 5; n <= 36; n++ {
					sweep = append(sweep, n)
				}
			}
			for _, n := range sweep {
				code := exitClean
				if n >= 13 {
					code = exitFindings
				}
				w := witnesses(t, code, "-gnark-hints", "-output", "Flag", "-mutate-runs", strconv.Itoa(n), "./flag")["Flagged"]
				if listed := strings.Contains(" "+keys(w)+" ", " "+free+" "); listed != (n >= 13) {
					t.Errorf("with %d runs: findings %q; %s listed: %v, want %v", n, keys(w), free, listed, n >= 13)
				}
				tried := 2 * n
				if tried > 36 {
					tried = 36
				}
				if w.Mutations != 36 || w.Tried != tried {
					t.Errorf("with %d runs: %d of %d replacements tried, want %d of 36", n, w.Tried, w.Mutations, tried)
				}
			}
		})
	}
}
