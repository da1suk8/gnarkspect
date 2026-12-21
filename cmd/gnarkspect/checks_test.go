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

// said writes the checks of a circuit on one line, in the order the document
// has them: the status of each, with the reason in brackets when it has one.
func said(checks []jsonCheck) string {
	parts := make([]string, len(checks))
	for i, c := range checks {
		parts[i] = c.Status
		if c.Reason != "" {
			parts[i] += "(" + c.Reason + ")"
		}
	}
	return strings.Join(parts, " ")
}

// TestChecks: what a circuit's result says of each check, for every status and
// every reason there is. The reasons a run of the command can be made to give
// are in TestRunChecks as well; the others are of a system that gnark does
// not compile, or of a library that has no replacement to try.
func TestChecks(t *testing.T) {
	read := &reportResult{HintsChecked: true}
	unread := &reportResult{}
	// A witness the circuit was solved with: the hint calls, then how many
	// replacements there were, were tried and were undecided, each for those
	// that keep the witness and for those that move a public input.
	type solved struct {
		calls, gnarkCalls, unseen    int
		gnarkHints                   bool
		outputs                      []string
		kept, keptTried, keptLeft    int
		moved, movedTried, movedLeft int
	}
	witness := func(s solved) *mutationResult {
		return &mutationResult{
			Calls: s.calls, GnarkCalls: s.gnarkCalls, Unseen: s.unseen, GnarkHints: s.gnarkHints, Outputs: s.outputs,
			Mutations: s.kept + s.moved, Tried: s.keptTried + s.movedTried, Undecided: s.keptLeft + s.movedLeft,
			PublicMutations: s.moved, PublicTried: s.movedTried, PublicUndecided: s.movedLeft,
		}
	}
	unusable := &mutationResult{Error: "the witness is nil"}
	quotient := []string{"Quotient"}

	for _, tc := range []struct {
		name                string
		circuit             circuitResult
		mutate, noWitnesses bool
		want                string
	}{
		{
			name:    "left out by the allow file",
			circuit: circuitResult{Skipped: true},
			mutate:  true,
			want:    "not-run(skipped) not-run(skipped) not-run(skipped) not-run(skipped)",
		},
		{
			name:    "no circuit",
			circuit: circuitResult{Errors: []string{"the circuit is nil"}, Stopped: reasonNoCircuit},
			want:    "not-run(no-circuit) not-run(no-circuit) not-run(no-circuit) not-run(no-circuit)",
		},
		{
			name:    "not compiled",
			circuit: circuitResult{Errors: []string{"compile: ..."}, Stopped: reasonCompile},
			mutate:  true,
			want:    "not-run(compile-failed) not-run(compile-failed) not-run(compile-failed) not-run(compile-failed)",
		},
		{
			name:    "an empty slice",
			circuit: circuitResult{Errors: []string{"Path: empty []frontend.Variable"}, Stopped: reasonEmptySlice},
			want:    "not-run(empty-slice) not-run(empty-slice) not-run(empty-slice) not-run(empty-slice)",
		},
		{
			name:    "a system the library does not read",
			circuit: circuitResult{Errors: []string{"gnarkspect: cannot tell"}, Stopped: reasonNotAnalyzed},
			want:    "not-run(not-analyzed) not-run(not-analyzed) not-run(not-analyzed) not-run(not-analyzed)",
		},
		{
			// No report, and the test named no step: nothing was read.
			name:    "an error without a step",
			circuit: circuitResult{Errors: []string{"..."}},
			want:    "not-run(not-analyzed) not-run(not-analyzed) not-run(not-analyzed) not-run(not-analyzed)",
		},
		{
			name:    "a run without -mutate",
			circuit: circuitResult{Report: read},
			want:    "ran ran not-run(no-mutate) not-run(no-mutate)",
		},
		{
			// A witness in a run without -mutate is not there: the test did
			// not ask for it.
			name:    "hints that could not be read",
			circuit: circuitResult{Report: unread},
			want:    "ran not-run(hints-not-read) not-run(no-mutate) not-run(no-mutate)",
		},
		{
			name:        "GnarkspectWitnesses did not return",
			circuit:     circuitResult{Report: read},
			mutate:      true,
			noWitnesses: true,
			want:        "ran ran not-run(witnesses-failed) not-run(witnesses-failed)",
		},
		{
			name:    "no witness",
			circuit: circuitResult{Report: read},
			mutate:  true,
			want:    "ran ran not-run(no-witness) not-run(no-witness)",
		},
		{
			// The report was made, and the solving ended in a panic.
			name:    "an error after the report",
			circuit: circuitResult{Report: read, Errors: []string{"panic"}, Stopped: reasonWitnessError},
			mutate:  true,
			want:    "ran ran not-run(witness-error) not-run(witness-error)",
		},
		{
			name:    "no witness that could be used",
			circuit: circuitResult{Report: read, Mutations: []*mutationResult{unusable, unusable}},
			mutate:  true,
			want:    "ran ran not-run(witness-error) not-run(witness-error)",
		},
		{
			name: "one witness used and one not",
			circuit: circuitResult{Report: read, Mutations: []*mutationResult{
				witness(solved{calls: 1, outputs: quotient, kept: 5, keptTried: 5, moved: 9, movedTried: 9}),
				unusable,
			}},
			mutate: true,
			want:   "ran ran ran-in-part(witness-error) ran-in-part(witness-error)",
		},
		{
			name: "one witness used and one not, and no output named",
			circuit: circuitResult{Report: read, Mutations: []*mutationResult{
				unusable,
				witness(solved{calls: 1, kept: 5, keptTried: 5}),
			}},
			mutate: true,
			want:   "ran ran ran-in-part(witness-error) not-run(no-output)",
		},
		{
			name:    "no output named",
			circuit: circuitResult{Report: read, Mutations: []*mutationResult{witness(solved{calls: 3, gnarkCalls: 2, kept: 17, keptTried: 17})}},
			mutate:  true,
			want:    "ran ran ran not-run(no-output)",
		},
		{
			name: "an output named",
			circuit: circuitResult{Report: read, Mutations: []*mutationResult{
				witness(solved{calls: 3, gnarkCalls: 2, outputs: quotient, kept: 17, keptTried: 17, moved: 54, movedTried: 54}),
			}},
			mutate: true,
			want:   "ran ran ran ran",
		},
		{
			// One replacement that a constraint was asked about is enough.
			name: "all but one undecided",
			circuit: circuitResult{Report: read, Mutations: []*mutationResult{
				witness(solved{calls: 1, outputs: quotient, kept: 5, keptTried: 5, keptLeft: 4, moved: 9, movedTried: 9, movedLeft: 8}),
			}},
			mutate: true,
			want:   "ran ran ran ran",
		},
		{
			// Nothing to replace, as there is no hint output to be unread.
			name:    "a circuit that calls no hint",
			circuit: circuitResult{Report: read, Mutations: []*mutationResult{witness(solved{outputs: quotient})}},
			mutate:  true,
			want:    "ran ran ran ran",
		},
		{
			name:    "a circuit that calls no hint, one witness not used",
			circuit: circuitResult{Report: read, Mutations: []*mutationResult{witness(solved{outputs: quotient}), unusable}},
			mutate:  true,
			want:    "ran ran ran-in-part(witness-error) ran-in-part(witness-error)",
		},
		{
			// No call was seen, and whether the system has one is not known.
			name:    "no hint call seen in a system whose hints could not be read",
			circuit: circuitResult{Report: unread, Mutations: []*mutationResult{witness(solved{outputs: quotient})}},
			mutate:  true,
			want:    "ran not-run(hints-not-read) not-run(hints-not-read) not-run(hints-not-read)",
		},
		{
			name:    "calls seen in a system whose hints could not be read",
			circuit: circuitResult{Report: unread, Mutations: []*mutationResult{witness(solved{calls: 1, kept: 5, keptTried: 5})}},
			mutate:  true,
			want:    "ran not-run(hints-not-read) ran not-run(no-output)",
		},
		{
			name: "only hints of gnark's own",
			circuit: circuitResult{Report: read, Mutations: []*mutationResult{
				witness(solved{calls: 34, gnarkCalls: 34, outputs: quotient}),
			}},
			mutate: true,
			want:   "ran ran not-run(no-gnark-hints) not-run(no-gnark-hints)",
		},
		{
			name: "only hints of gnark's own, with -gnark-hints",
			circuit: circuitResult{Report: read, Mutations: []*mutationResult{
				witness(solved{calls: 34, gnarkCalls: 34, gnarkHints: true, outputs: quotient, kept: 90, keptTried: 90, moved: 40, movedTried: 40}),
			}},
			mutate: true,
			want:   "ran ran ran ran",
		},
		{
			name: "only calls that were not seen",
			circuit: circuitResult{Report: read, Mutations: []*mutationResult{
				witness(solved{unseen: 1, outputs: quotient}),
			}},
			mutate: true,
			want:   "ran ran not-run(calls-not-seen) not-run(calls-not-seen)",
		},
		{
			// -gnark-hints would have a replacement tried, so that is the
			// reason given.
			name: "hints of gnark's own and calls that were not seen",
			circuit: circuitResult{Report: read, Mutations: []*mutationResult{
				witness(solved{calls: 2, gnarkCalls: 2, unseen: 1}),
			}},
			mutate: true,
			want:   "ran ran not-run(no-gnark-hints) not-run(no-output)",
		},
		{
			name: "every replacement undecided",
			circuit: circuitResult{Report: read, Mutations: []*mutationResult{
				witness(solved{calls: 2, outputs: quotient, kept: 5, keptTried: 5, keptLeft: 5, moved: 9, movedTried: 9, movedLeft: 9}),
			}},
			mutate: true,
			want:   "ran ran not-run(undecided) not-run(undecided)",
		},
		{
			// The public input is an input of the hint it would move with.
			name: "every replacement that moves the public input undecided",
			circuit: circuitResult{Report: read, Mutations: []*mutationResult{
				witness(solved{calls: 1, outputs: quotient, kept: 5, keptTried: 5, moved: 9, movedTried: 9, movedLeft: 9}),
			}},
			mutate: true,
			want:   "ran ran ran not-run(undecided)",
		},
		{
			name: "stopped before the replacements that move a public input",
			circuit: circuitResult{Report: read, Mutations: []*mutationResult{
				witness(solved{calls: 3, gnarkCalls: 2, outputs: quotient, kept: 17, keptTried: 5, moved: 54}),
			}},
			mutate: true,
			want:   "ran ran ran not-run(mutate-runs)",
		},
		{
			// Under one witness the run stopped short, under the other not.
			name: "stopped short under one witness of two",
			circuit: circuitResult{Report: read, Mutations: []*mutationResult{
				witness(solved{calls: 3, outputs: quotient, kept: 17, keptTried: 17, moved: 54}),
				witness(solved{calls: 3, outputs: quotient, kept: 10, keptTried: 10, moved: 30, movedTried: 7}),
			}},
			mutate: true,
			want:   "ran ran ran ran",
		},
		{
			name: "no replacement for what the hints return",
			circuit: circuitResult{Report: read, Mutations: []*mutationResult{
				witness(solved{calls: 1, outputs: quotient}),
			}},
			mutate: true,
			want:   "ran ran not-run(nothing-to-try) not-run(nothing-to-try)",
		},
	} {
		got := tc.circuit.checks(tc.mutate, tc.noWitnesses)
		if len(got) != len(checks) {
			t.Errorf("%s: %d checks, want %d", tc.name, len(got), len(checks))
			continue
		}
		for i, c := range got {
			if c.Check != checks[i] {
				t.Errorf("%s: check %d is %q, want %q", tc.name, i, c.Check, checks[i])
			}
			if (c.Status == statusRan) != (c.Reason == "") {
				t.Errorf("%s: %s has status %q and reason %q; a reason goes with every status but %q", tc.name, c.Check, c.Status, c.Reason, statusRan)
			}
		}
		if s := said(got); s != tc.want {
			t.Errorf("%s:\n got %s\nwant %s", tc.name, s, tc.want)
		}
	}
}

// checksModule gives a module the packages TestRunChecks runs the command on.
//
// div gives witnesses: Division has a hint of its own, Zero only one of
// gnark's, Square none; Chain has a hint that fails when the one before it
// returns another value; Committed has a commitment and no hint of its own;
// Idle has no witness; the three circuits that
// GnarkspectCircuits makes of Sum have a witness that solves them and one
// that does not, only the latter, and a name with no witness. Nil is no
// circuit. plain gives no witness, and has a circuit for each way a circuit
// is not compiled. In broken, GnarkspectWitnesses panics.
func checksModule(t *testing.T, dir string) {
	write(t, filepath.Join(dir, "div", "circuit.go"), `package div

import (
	"errors"
	"math/big"

	"github.com/consensys/gnark/frontend"
)

func divMod(_ *big.Int, in, out []*big.Int) error {
	out[0].DivMod(in[0], in[1], out[1])
	return nil
}

// Division publishes the quotient of a division whose remainder is not held
// below the divisor.
type Division struct {
	Total    frontend.Variable `+"`"+`gnark:",public"`+"`"+`
	Parts    frontend.Variable `+"`"+`gnark:",public"`+"`"+`
	Quotient frontend.Variable `+"`"+`gnark:",public"`+"`"+`
}

func (c *Division) Define(api frontend.API) error {
	out, err := api.Compiler().NewHint(divMod, 2, c.Total, c.Parts)
	if err != nil {
		return err
	}
	api.AssertIsEqual(api.Add(api.Mul(out[0], c.Parts), out[1]), c.Total)
	api.ToBinary(out[0], 8)
	api.ToBinary(out[1], 8)
	api.AssertIsEqual(out[0], c.Quotient)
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

// Square calls no hint.
type Square struct {
	Quotient frontend.Variable `+"`"+`gnark:",public"`+"`"+`
	Root     frontend.Variable
}

func (c *Square) Define(api frontend.API) error {
	api.AssertIsEqual(api.Mul(c.Root, c.Root), c.Quotient)
	return nil
}

func aFirst(_ *big.Int, in, out []*big.Int) error {
	out[0].Set(in[0])
	return nil
}

// bSecond fails on any value but the one the circuit was given.
func bSecond(_ *big.Int, in, out []*big.Int) error {
	if in[0].Cmp(in[1]) != 0 {
		return errors.New("not the value of In")
	}
	out[0].Set(in[0])
	return nil
}

// Chain hands what aFirst returns to bSecond. In is an input of both.
type Chain struct {
	In frontend.Variable `+"`"+`gnark:",public"`+"`"+`
}

func (c *Chain) Define(api frontend.API) error {
	a, err := api.Compiler().NewHint(aFirst, 1, c.In)
	if err != nil {
		return err
	}
	b, err := api.Compiler().NewHint(bSecond, 1, a[0], c.In)
	if err != nil {
		return err
	}
	api.AssertIsEqual(b[0], c.In)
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

// Idle is given no witness.
type Idle struct {
	One frontend.Variable `+"`"+`gnark:",public"`+"`"+`
}

func (c *Idle) Define(api frontend.API) error {
	api.AssertIsEqual(c.One, 1)
	return nil
}

// Sum calls no hint. GnarkspectCircuits gives it three names.
type Sum struct {
	Quotient frontend.Variable `+"`"+`gnark:",public"`+"`"+`
	A, B     frontend.Variable
}

func (c *Sum) Define(api frontend.API) error {
	api.AssertIsEqual(api.Add(c.A, c.B), c.Quotient)
	return nil
}
`)
	write(t, filepath.Join(dir, "div", "circuits_test.go"), `package div

import (
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
)

func init() { solver.RegisterHint(divMod, aFirst, bSecond) }

func GnarkspectCircuits() map[string]frontend.Circuit {
	return map[string]frontend.Circuit{
		"Twice": &Sum{},
		"Never": &Sum{},
		"Named": &Sum{},
		"Nil":   nil,
	}
}

func GnarkspectWitnesses() map[string][]frontend.Circuit {
	return map[string][]frontend.Circuit{
		"Division": {&Division{Total: 17, Parts: 5, Quotient: 3}},
		"Zero":     {&Zero{In: 5, Flag: 0}},
		"Square":   {&Square{Quotient: 9, Root: 3}},
		"Chain":    {&Chain{In: 3}},
		"Committed": {&Committed{Square: 9, Root: 3}},
		"Twice":    {&Sum{Quotient: 5, A: 2, B: 3}, &Sum{Quotient: 6, A: 2, B: 3}},
		"Never":    {&Sum{Quotient: 6, A: 2, B: 3}},
		"Named":    {},
	}
}
`)
	write(t, filepath.Join(dir, "plain", "circuit.go"), `package plain

import "github.com/consensys/gnark/frontend"

type Echo struct {
	In  frontend.Variable
	Out frontend.Variable `+"`"+`gnark:",public"`+"`"+`
}

func (c *Echo) Define(api frontend.API) error {
	api.AssertIsEqual(c.In, c.Out)
	return nil
}

// Indexed reads an element of a slice that its zero value does not have.
type Indexed struct {
	Leaves []frontend.Variable
}

func (c *Indexed) Define(api frontend.API) error {
	api.AssertIsEqual(c.Leaves[0], 1)
	return nil
}

// Left is left out by the allow file.
type Left struct {
	In frontend.Variable
}

func (c *Left) Define(api frontend.API) error { return nil }

// Sized compiles from its zero value, without its slice.
type Sized struct {
	Total frontend.Variable `+"`"+`gnark:",public"`+"`"+`
	Path  []frontend.Variable
}

func (c *Sized) Define(api frontend.API) error {
	sum := frontend.Variable(0)
	for _, v := range c.Path {
		sum = api.Add(sum, v)
	}
	api.AssertIsEqual(sum, c.Total)
	return nil
}
`)
	write(t, filepath.Join(dir, "broken", "circuit.go"), `package broken

import "github.com/consensys/gnark/frontend"

type Echo struct {
	In  frontend.Variable
	Out frontend.Variable `+"`"+`gnark:",public"`+"`"+`
}

func (c *Echo) Define(api frontend.API) error {
	api.AssertIsEqual(c.In, c.Out)
	return nil
}
`)
	write(t, filepath.Join(dir, "broken", "witnesses_test.go"), `package broken

import "github.com/consensys/gnark/frontend"

func GnarkspectWitnesses() map[string][]frontend.Circuit {
	panic("no witnesses today")
}
`)
}

// TestRunChecks runs the command with -json on a module of its own: every
// circuit of the document says of each check whether it ran, and why not.
func TestRunChecks(t *testing.T) {
	if v := os.Getenv("GNARKSPECT_WANT_GNARK"); v != "" {
		t.Skipf("scripts/test-gnark-versions.sh runs the command on gnark %s itself", v)
	}
	dir := targetModule(t)
	checksModule(t, dir)
	allow := filepath.Join(t.TempDir(), "allow.txt")
	write(t, allow, "# example.org/target/plain\n== Left\nskipped: not in this test\n")
	enter(t, dir)

	type document struct {
		ExitStatus int `json:"exit_status"`
		Packages   []struct {
			Package  string   `json:"package"`
			Errors   []string `json:"errors"`
			Circuits []struct {
				Circuit   string      `json:"circuit"`
				Checks    []jsonCheck `json:"checks"`
				Errors    []string    `json:"errors"`
				Mutations []struct {
					Error     string `json:"error"`
					Mutations int    `json:"mutations"`
					Tried     int    `json:"tried"`
					Undecided int    `json:"undecided"`
				} `json:"mutations"`
			} `json:"circuits"`
		} `json:"packages"`
	}
	before := snapshot(t, dir)
	// checked runs the command and returns the checks of each circuit, by
	// "package.Circuit", written as said writes them, and the document.
	checked := func(t *testing.T, code int, args ...string) (map[string]string, document, string) {
		t.Helper()
		var stdout, stderr bytes.Buffer
		if got := run(append([]string{"-json"}, args...), &stdout, &stderr); got != code {
			t.Errorf("exit status %d, want %d\nstderr:\n%s", got, code, stderr.String())
		}
		var doc document
		if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil {
			t.Fatalf("%v\nstdout:\n%s\nstderr:\n%s", err, stdout.String(), stderr.String())
		}
		if doc.ExitStatus != code {
			t.Errorf("exit_status %d in the document, want %d", doc.ExitStatus, code)
		}
		got := map[string]string{}
		for _, p := range doc.Packages {
			for _, c := range p.Circuits {
				name := strings.TrimPrefix(p.Package, "example.org/target/") + "." + c.Circuit
				got[name] = said(c.Checks)
				if len(c.Checks) != len(checks) {
					t.Errorf("%s has %d checks, want %d", name, len(c.Checks), len(checks))
					continue
				}
				for i, k := range c.Checks {
					if k.Check != checks[i] {
						t.Errorf("%s: check %d is %q, want %q", name, i, k.Check, checks[i])
					}
				}
			}
		}
		if after := snapshot(t, dir); !reflect.DeepEqual(before, after) {
			t.Errorf("the module was modified:\nbefore %v\nafter  %v", before, after)
		}
		return got, doc, stdout.String()
	}
	compare := func(t *testing.T, got, want map[string]string) {
		t.Helper()
		for name, w := range want {
			if got[name] != w {
				t.Errorf("%s:\n got %s\nwant %s", name, got[name], w)
			}
		}
		for name := range got {
			if _, ok := want[name]; !ok {
				t.Errorf("%s is in the document and was not expected: %s", name, got[name])
			}
		}
	}
	const (
		notCompiled = "not-run(compile-failed) not-run(compile-failed) not-run(compile-failed) not-run(compile-failed)"
		emptySlice  = "not-run(empty-slice) not-run(empty-slice) not-run(empty-slice) not-run(empty-slice)"
		leftOut     = "not-run(skipped) not-run(skipped) not-run(skipped) not-run(skipped)"
		noCircuit   = "not-run(no-circuit) not-run(no-circuit) not-run(no-circuit) not-run(no-circuit)"
		noWitness   = "ran ran not-run(no-witness) not-run(no-witness)"
	)

	t.Run("without -mutate", func(t *testing.T) {
		got, _, text := checked(t, exitError, "-allow", allow, "./plain")
		compare(t, got, map[string]string{
			"plain.Echo":    "ran ran not-run(no-mutate) not-run(no-mutate)",
			"plain.Indexed": notCompiled,
			"plain.Left":    leftOut,
			"plain.Sized":   emptySlice,
		})
		// The checks come first in a circuit, under its name, whatever else
		// the circuit has: numbers, errors or the line that leaves it out.
		for _, name := range []string{"Echo", "Indexed", "Left", "Sized"} {
			if want := "\"circuit\": \"" + name + "\",\n\t\t\t\t\t\"checks\": [\n"; !strings.Contains(text, want) {
				t.Errorf("the document lacks %q:\n%s", want, text)
			}
		}
		// A check that ran has no reason, and no empty one.
		if want := "{\n\t\t\t\t\t\t\t\"check\": \"unconstrained-input\",\n\t\t\t\t\t\t\t\"status\": \"ran\"\n\t\t\t\t\t\t},\n"; !strings.Contains(text, want) {
			t.Errorf("the document lacks %q:\n%s", want, text)
		}
		if want := "{\n\t\t\t\t\t\t\t\"check\": \"free-public-output\",\n\t\t\t\t\t\t\t\"status\": \"not-run\",\n\t\t\t\t\t\t\t\"reason\": \"no-mutate\"\n\t\t\t\t\t\t}\n"; !strings.Contains(text, want) {
			t.Errorf("the document lacks %q:\n%s", want, text)
		}
		if strings.Contains(text, `"reason": ""`) || strings.Contains(text, "null") {
			t.Errorf("the document has an empty reason or a null:\n%s", text)
		}
	})

	t.Run("with -mutate", func(t *testing.T) {
		got, doc, text := checked(t, exitError, "-mutate", "-output", "Quotient", "-output", "In", "-output", "Flag", "-allow", allow, "./...")
		compare(t, got, map[string]string{
			// GnarkspectWitnesses panicked, and no circuit of the package
			// was solved.
			"broken.Echo": "ran ran not-run(witnesses-failed) not-run(witnesses-failed)",
			// 17 replacements keep the witness and 54 move Quotient.
			"div.Division": "ran ran ran ran",
			// What aFirst returns is replaced, and bSecond then fails: those
			// are undecided. What bSecond returns is replaced as well, and a
			// constraint rejects that. In is an input of both hints, so
			// every replacement that moves it has the calls made with other
			// inputs.
			"div.Chain": "ran ran ran not-run(undecided)",
			// gnark v0.9.0, which go.mod pins, makes a commitment with a hint
			// it registers under an id of its own, and the run does not see
			// that call. It is the one hint call of the circuit.
			"div.Committed": "ran ran not-run(calls-not-seen) not-run(no-output)",
			"div.Idle":      noWitness,
			"div.Named":     "ran ran not-run(witness-error) not-run(witness-error)",
			"div.Never":     "ran ran not-run(witness-error) not-run(witness-error)",
			"div.Nil":       noCircuit,
			// No hint is called: there is nothing to replace.
			"div.Square": "ran ran ran ran",
			"div.Twice":  "ran ran ran-in-part(witness-error) ran-in-part(witness-error)",
			// The one hint call is of a hint of gnark's own.
			"div.Zero": "ran ran not-run(no-gnark-hints) not-run(no-gnark-hints)",
			// The package gives no witness at all.
			"plain.Echo":    noWitness,
			"plain.Indexed": notCompiled,
			"plain.Left":    leftOut,
			"plain.Sized":   emptySlice,
		})
		// What the entries are read off: the numbers of each witness.
		for _, p := range doc.Packages {
			for _, c := range p.Circuits {
				switch c.Circuit {
				case "Zero":
					if len(c.Mutations) != 1 || c.Mutations[0].Mutations != 0 || c.Mutations[0].Tried != 0 {
						t.Errorf("Zero: mutations %+v, want one witness and nothing tried", c.Mutations)
					}
				case "Chain":
					if len(c.Mutations) != 1 || c.Mutations[0].Undecided == 0 || c.Mutations[0].Undecided == c.Mutations[0].Tried {
						t.Errorf("Chain: mutations %+v, want some undecided and not all", c.Mutations)
					}
				}
			}
		}
		if strings.Contains(text, `"reason": ""`) || strings.Contains(text, "null") {
			t.Errorf("the document has an empty reason or a null:\n%s", text)
		}
	})

	t.Run("with -mutate and -gnark-hints", func(t *testing.T) {
		got, _, _ := checked(t, exitClean, "-mutate", "-gnark-hints", "-output", "Flag", "-circuit", "Zero", "./div")
		compare(t, got, map[string]string{"div.Zero": "ran ran ran ran"})
	})

	t.Run("with -mutate-runs", func(t *testing.T) {
		// Five replacements for each witness. For Division they are five of
		// the 17 that keep the witness. For Chain they are the five of what
		// aFirst returns, all undecided.
		got, _, _ := checked(t, exitClean, "-mutate", "-mutate-runs", "5", "-output", "Quotient",
			"-circuit", "Division", "-circuit", "Chain", "-circuit", "Zero", "./div")
		compare(t, got, map[string]string{
			"div.Division": "ran ran ran not-run(mutate-runs)",
			"div.Chain":    "ran ran not-run(undecided) not-run(no-output)",
			"div.Zero":     "ran ran not-run(no-gnark-hints) not-run(no-output)",
		})
	})
}
