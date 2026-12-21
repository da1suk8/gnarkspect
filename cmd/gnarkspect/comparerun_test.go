package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// comparedModule writes the package cmp into the module in dir, as it is
// before a change (second false) and after it (second true). What the
// change does to each circuit is said above it.
func comparedModule(t *testing.T, dir string, second bool) {
	pick := func(before, after string) string {
		if second {
			return after
		}
		return before
	}
	source := `package cmp

import (
	"errors"
	"math/big"

	"github.com/consensys/gnark/frontend"
)

var _ = errors.New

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

func double(_ *big.Int, in, out []*big.Int) error {
	out[0].Add(in[0], in[0])
	return nil
}

// Kept holds both its inputs, and after the change forgets Y.
type Kept struct {
	X frontend.Variable ` + "`" + `gnark:",public"` + "`" + `
	Y frontend.Variable
}

func (c *Kept) Define(api frontend.API) error {
	` + pick(`api.AssertIsEqual(c.X, c.Y)`, `api.AssertIsEqual(c.X, 3)`) + `
	return nil
}

// Open forgets Z, and after the change the allow file accepts that.
type Open struct {
	X frontend.Variable ` + "`" + `gnark:",public"` + "`" + `
	Z frontend.Variable
}

func (c *Open) Define(api frontend.API) error {
	api.AssertIsEqual(c.X, 1)
	return nil
}

// Broken compiles, and after the change does not.
type Broken struct {
	X frontend.Variable ` + "`" + `gnark:",public"` + "`" + `
}

func (c *Broken) Define(api frontend.API) error {
	` + pick(`api.AssertIsEqual(c.X, 1)
	return nil`, `return errors.New("not finished")`) + `
}

// Loose reads nothing of what echo returns, and loses its witness.
type Loose struct {
	X frontend.Variable
}

func (c *Loose) Define(api frontend.API) error {
	if _, err := api.Compiler().NewHint(echo, 1, c.X); err != nil {
		return err
	}
	api.AssertIsDifferent(c.X, 0)
	return nil
}

// Solved has two witnesses, and the second does not solve it after the
// change.
type Solved struct {
	X frontend.Variable
}

func (c *Solved) Define(api frontend.API) error {
	out, err := api.Compiler().NewHint(echo, 1, c.X)
	if err != nil {
		return err
	}
	api.AssertIsEqual(out[0], c.X)
	return nil
}

// Split calls echo and copyAll for four copies of X. After the change it
// calls double and copyAll for five copies, which is more outputs than
// -mutate changes two of together.
type Split struct {
	X frontend.Variable
}

func (c *Split) Define(api frontend.API) error {
	one, err := api.Compiler().NewHint(` + pick("echo", "double") + `, 1, c.X)
	if err != nil {
		return err
	}
	api.AssertIsEqual(one[0], ` + pick("c.X", "api.Add(c.X, c.X)") + `)
	many, err := api.Compiler().NewHint(copyAll, ` + pick("4", "5") + `, c.X)
	if err != nil {
		return err
	}
	for _, o := range many {
		api.AssertIsEqual(o, c.X)
	}
	return nil
}
` + pick(`
// Dropped is there before the change only.
type Dropped struct {
	X frontend.Variable `+"`"+`gnark:",public"`+"`"+`
}

func (c *Dropped) Define(api frontend.API) error {
	api.AssertIsEqual(c.X, 1)
	return nil
}
`, `
// Added is there after the change only, and forgets W.
type Added struct {
	X frontend.Variable `+"`"+`gnark:",public"`+"`"+`
	W frontend.Variable
}

func (c *Added) Define(api frontend.API) error {
	api.AssertIsEqual(c.X, 2)
	return nil
}
`)
	write(t, filepath.Join(dir, "cmp", "circuit.go"), source)
	write(t, filepath.Join(dir, "cmp", "witnesses_test.go"), `package cmp

import (
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
)

func init() { solver.RegisterHint(echo, copyAll, double) }

func GnarkspectWitnesses() map[string][]frontend.Circuit {
	return map[string][]frontend.Circuit{
		"Split":  {&Split{X: 3}},
		"Solved": {&Solved{X: 3}, `+pick("&Solved{X: 5}", "nil")+`},`+pick(`
		"Loose":  {&Loose{X: 3}},`, "")+`
	}
}
`)
	if second {
		write(t, filepath.Join(dir, "gnarkspect.allow"), `# example.org/target/cmp
== Open
unconstrained-input: secret input "Z"
`)
	}
}

// TestRunCompare runs the command with -json -mutate on comparedModule
// before and after its change, then compares the two documents both ways:
// each change of the module is in the difference, worse one way and better
// the other, and nothing else is.
func TestRunCompare(t *testing.T) {
	if v := os.Getenv("GNARKSPECT_WANT_GNARK"); v != "" {
		t.Skipf("scripts/test-gnark-versions.sh runs the command on gnark %s itself", v)
	}
	dir := targetModule(t)
	enter(t, dir)
	docs := t.TempDir()
	runDoc := func(name string, code int, args ...string) {
		t.Helper()
		var stdout, stderr bytes.Buffer
		if got := run(append([]string{"-json", "-mutate"}, args...), &stdout, &stderr); got != code {
			t.Fatalf("%s: exit status %d, want %d\nstdout:\n%s\nstderr:\n%s", name, got, code, stdout.String(), stderr.String())
		}
		write(t, filepath.Join(docs, name), stdout.String())
	}
	comparedModule(t, dir, false)
	runDoc("before.json", 1)
	comparedModule(t, dir, true)
	runDoc("after.json", 2, "-allow", "gnarkspect.allow")

	// What -mutate did with the calls of copyAll in Split, which the
	// difference has the numbers of.
	copyAll := func(name string) cmpReasonSide {
		data, err := os.ReadFile(filepath.Join(docs, name))
		if err != nil {
			t.Fatal(err)
		}
		var d cmpDocument
		if err := json.Unmarshal(data, &d); err != nil {
			t.Fatal(err)
		}
		for _, p := range *d.Packages {
			for _, c := range p.Circuits {
				if c.Circuit != "Split" {
					continue
				}
				for _, h := range *c.Mutations[0].Hints {
					if h.Hint == "example.org/target/cmp.copyAll" {
						s := cmpReasonSide{HintCalls: h.Calls, HintMutations: h.Mutations}
						for _, r := range *h.NotChecked {
							if r.Reason == "many-outputs" {
								s.Calls, s.Mutations = r.Calls, r.Mutations
							}
						}
						return s
					}
				}
			}
		}
		t.Fatalf("%s has no copyAll in Split", name)
		return cmpReasonSide{}
	}
	before, after := copyAll("before.json"), copyAll("after.json")
	if before.Calls != 0 || before.HintCalls != 1 || after.Calls != 1 || after.HintCalls != 1 || after.Mutations != 0 || before.HintMutations == 0 || after.HintMutations == 0 {
		t.Fatalf("copyAll in Split: %+v before the change and %+v after it, want many-outputs only after it, for its one call", before, after)
	}

	const p = "example.org/target/cmp"
	type change struct {
		verdict, change, circuit, check, key string
		witness                              int
		hint, reason                         string
		old, new                             string // as JSON, "" where there is none
	}
	ran := `{"status": "ran"}`
	notRun := func(reason string) string { return `{"status": "not-run", "reason": "` + reason + `"}` }
	sides := func(s cmpReasonSide) string {
		return fmt.Sprintf(`{"calls": %d, "hint_calls": %d, "mutations": %d, "hint_mutations": %d}`, s.Calls, s.HintCalls, s.Mutations, s.HintMutations)
	}
	forward := []change{
		{verdict: "worse", change: "exit-status", old: `{"exit_status": 1}`, new: `{"exit_status": 2}`},
		{verdict: "neither", change: "new-circuit", circuit: "Added"},
		{verdict: "worse", change: "new-finding", circuit: "Added", check: "unconstrained-input", key: "unconstrained-input:W", new: `{"allowed": false}`},
		{verdict: "worse", change: "check-ran-less", circuit: "Broken", check: "unconstrained-input", old: ran, new: notRun("compile-failed")},
		{verdict: "worse", change: "check-ran-less", circuit: "Broken", check: "unused-hint-output", old: ran, new: notRun("compile-failed")},
		{verdict: "neither", change: "check-reason", circuit: "Broken", check: "free-hint-output", old: notRun("no-witness"), new: notRun("compile-failed")},
		{verdict: "neither", change: "check-reason", circuit: "Broken", check: "free-public-output", old: notRun("no-witness"), new: notRun("compile-failed")},
		{verdict: "worse", change: "gone-circuit", circuit: "Dropped"},
		{verdict: "worse", change: "new-finding", circuit: "Kept", check: "unconstrained-input", key: "unconstrained-input:Y", new: `{"allowed": false}`},
		{verdict: "worse", change: "check-ran-less", circuit: "Loose", check: "free-hint-output", old: ran, new: notRun("no-witness")},
		{verdict: "neither", change: "check-reason", circuit: "Loose", check: "free-public-output", old: notRun("no-output"), new: notRun("no-witness")},
		{verdict: "worse", change: "gone-witness", circuit: "Loose", witness: 1},
		{verdict: "neither", change: "finding-allowed", circuit: "Open", check: "unconstrained-input", key: "unconstrained-input:Z", old: `{"allowed": false}`, new: `{"allowed": true}`},
		{verdict: "worse", change: "check-ran-less", circuit: "Solved", check: "free-hint-output", old: ran, new: `{"status": "ran-in-part", "reason": "witness-error"}`},
		{verdict: "worse", change: "gone-witness", circuit: "Solved", witness: 2, new: "error"},
		{verdict: "worse", change: "hint-checked-less", circuit: "Split", witness: 1, hint: p + ".copyAll", reason: "many-outputs", old: sides(before), new: sides(after)},
		{verdict: "neither", change: "new-hint", circuit: "Split", witness: 1, hint: p + ".double", new: `{"calls": 1, "mutations": %d, "not_checked": []}`},
		{verdict: "neither", change: "gone-hint", circuit: "Split", witness: 1, hint: p + ".echo", old: `{"calls": 1, "mutations": %d, "not_checked": []}`},
	}
	backward := []change{
		{verdict: "better", change: "exit-status", old: `{"exit_status": 2}`, new: `{"exit_status": 1}`},
		{verdict: "worse", change: "gone-circuit", circuit: "Added"},
		{verdict: "better", change: "check-ran-more", circuit: "Broken", check: "unconstrained-input", old: notRun("compile-failed"), new: ran},
		{verdict: "better", change: "check-ran-more", circuit: "Broken", check: "unused-hint-output", old: notRun("compile-failed"), new: ran},
		{verdict: "neither", change: "check-reason", circuit: "Broken", check: "free-hint-output", old: notRun("compile-failed"), new: notRun("no-witness")},
		{verdict: "neither", change: "check-reason", circuit: "Broken", check: "free-public-output", old: notRun("compile-failed"), new: notRun("no-witness")},
		{verdict: "neither", change: "new-circuit", circuit: "Dropped"},
		{verdict: "better", change: "gone-finding", circuit: "Kept", check: "unconstrained-input", key: "unconstrained-input:Y", old: `{"allowed": false}`},
		{verdict: "better", change: "check-ran-more", circuit: "Loose", check: "free-hint-output", old: notRun("no-witness"), new: ran},
		{verdict: "neither", change: "check-reason", circuit: "Loose", check: "free-public-output", old: notRun("no-witness"), new: notRun("no-output")},
		{verdict: "worse", change: "new-finding", circuit: "Loose", check: "free-hint-output", key: "free-hint-output:" + p + ".echo#0", new: `{"allowed": false}`},
		{verdict: "better", change: "new-witness", circuit: "Loose", witness: 1},
		{verdict: "neither", change: "finding-not-allowed", circuit: "Open", check: "unconstrained-input", key: "unconstrained-input:Z", old: `{"allowed": true}`, new: `{"allowed": false}`},
		{verdict: "better", change: "check-ran-more", circuit: "Solved", check: "free-hint-output", old: `{"status": "ran-in-part", "reason": "witness-error"}`, new: ran},
		{verdict: "better", change: "new-witness", circuit: "Solved", witness: 2, old: "error"},
		{verdict: "better", change: "hint-checked-more", circuit: "Split", witness: 1, hint: p + ".copyAll", reason: "many-outputs", old: sides(after), new: sides(before)},
		{verdict: "neither", change: "gone-hint", circuit: "Split", witness: 1, hint: p + ".double", old: `{"calls": 1, "mutations": %d, "not_checked": []}`},
		{verdict: "neither", change: "new-hint", circuit: "Split", witness: 1, hint: p + ".echo", new: `{"calls": 1, "mutations": %d, "not_checked": []}`},
	}

	// sameJSON says whether a side of a change is what want says. "error"
	// stands for a witness's error, whatever its text, and %d in want for
	// the number of mutations of a hint.
	sameJSON := func(got any, want string) bool {
		if want == "" {
			return got == nil
		}
		m, ok := got.(map[string]any)
		if !ok {
			return false
		}
		if want == "error" {
			e, ok := m["error"].(string)
			return ok && e != "" && len(m) == 1
		}
		if strings.Contains(want, "%d") {
			n, ok := m["mutations"].(float64)
			if !ok || n <= 0 {
				return false
			}
			want = fmt.Sprintf(want, int(n))
		}
		var w any
		if err := json.Unmarshal([]byte(want), &w); err != nil {
			t.Fatalf("%s: %v", want, err)
		}
		return reflect.DeepEqual(got, w)
	}
	for _, tc := range []struct {
		name     string
		old, cur string
		want     []change
		summary  string
	}{
		{"before to after", "before.json", "after.json", forward, "gnarkspect: 11 worse, 0 better, 7 neither, 0 not comparable"},
		{"after to before", "after.json", "before.json", backward, "gnarkspect: 2 worse, 9 better, 7 neither, 0 not comparable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old, cur := filepath.Join(docs, tc.old), filepath.Join(docs, tc.cur)
			var stdout, stderr bytes.Buffer
			if code := run([]string{"-compare", "-json", old, cur}, &stdout, &stderr); code != 1 || stderr.Len() > 0 {
				t.Errorf("exit status %d, want 1; stderr: %s", code, stderr.String())
			}
			var got struct {
				ExitStatus int `json:"exit_status"`
				Changes    []struct {
					Verdict, Change, Package, Circuit, Check, Key string
					Witness                                       int
					Hint, Reason                                  string
					Old                                           any
					New                                           any
				} `json:"changes"`
			}
			if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
				t.Fatalf("%v\n%s", err, stdout.String())
			}
			if got.ExitStatus != 1 {
				t.Errorf("exit_status %d, want 1", got.ExitStatus)
			}
			if len(got.Changes) != len(tc.want) {
				t.Errorf("%d changes, want %d:\n%s", len(got.Changes), len(tc.want), stdout.String())
			}
			for i := 0; i < len(got.Changes) && i < len(tc.want); i++ {
				g, w := got.Changes[i], tc.want[i]
				pkg := p
				if w.circuit == "" {
					pkg = ""
				}
				if g.Verdict != w.verdict || g.Change != w.change || g.Package != pkg || g.Circuit != w.circuit || g.Check != w.check ||
					g.Key != w.key || g.Witness != w.witness || g.Hint != w.hint || g.Reason != w.reason ||
					!sameJSON(g.Old, w.old) || !sameJSON(g.New, w.new) {
					t.Errorf("change %d is\n%+v\nwant\n%+v", i, g, w)
				}
			}

			// The text has a line for each change, in the same order,
			// and the counts.
			stdout.Reset()
			if code := run([]string{"-compare", old, cur}, &stdout, &stderr); code != 1 || stderr.Len() > 0 {
				t.Errorf("text: exit status %d, want 1; stderr: %s", code, stderr.String())
			}
			lines := strings.Split(strings.TrimSuffix(stdout.String(), "\n"), "\n")
			if len(lines) != len(tc.want)+1 || lines[len(lines)-1] != tc.summary {
				t.Fatalf("text:\n%s\nwant %d lines and %q", stdout.String(), len(tc.want)+1, tc.summary)
			}
			for i, w := range tc.want {
				prefix := w.verdict + ": " + w.change + ": "
				if w.circuit != "" {
					prefix += w.circuit + " in " + p
				}
				if !strings.HasPrefix(lines[i], prefix) {
					t.Errorf("line %d is %q, want it to start with %q", i, lines[i], prefix)
				}
			}
		})
	}
	// Two of the lines in full, with their numbers.
	var stdout, stderr bytes.Buffer
	run([]string{"-compare", filepath.Join(docs, "before.json"), filepath.Join(docs, "after.json")}, &stdout, &stderr)
	for _, want := range []string{
		"worse: exit-status: old 1, new 2\n",
		fmt.Sprintf("worse: hint-checked-less: Split in %s: witness 1: hint %s.copyAll: many-outputs: old 0 of 1 calls and 0 of %d mutations, new 1 of 1 calls and 0 of %d mutations\n",
			p, p, before.HintMutations, after.HintMutations),
		"worse: gone-witness: Solved in " + p + ": witness 2: could not be used in the new run\n",
		"worse: gone-witness: Loose in " + p + ": witness 1: not in the new document\n",
		"neither: finding-allowed: Open in " + p + ": unconstrained-input:Z\n",
		"neither: check-reason: Broken in " + p + ": free-hint-output: old not-run (no-witness), new not-run (compile-failed)\n",
	} {
		if !strings.Contains(stdout.String(), want) {
			t.Errorf("the text lacks %q:\n%s", want, stdout.String())
		}
	}
}
