package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// tiedModule writes the package tied into the module in dir: circuits whose
// hint outputs are tied together by constants of the circuit.
func tiedModule(t *testing.T, dir string) {
	write(t, filepath.Join(dir, "tied", "circuit.go"), `package tied

import (
	"math/big"

	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
)

func init() { solver.RegisterHint(quads, digits) }

func quads(_ *big.Int, in, out []*big.Int) error {
	out[0].DivMod(in[0], big.NewInt(4), out[1])
	return nil
}

func digits(_ *big.Int, in, out []*big.Int) error {
	rest := new(big.Int).Set(in[0])
	for _, o := range out {
		rest.DivMod(rest, big.NewInt(4), o)
	}
	return nil
}

// Doubled publishes twice the quotient of X by 4, and holds the remainder to
// one bit too many.
type Doubled struct {
	X, Twice frontend.Variable `+"`"+`gnark:",public"`+"`"+`
}

func (c *Doubled) Define(api frontend.API) error {
	out, err := api.Compiler().NewHint(quads, 2, c.X)
	if err != nil {
		return err
	}
	api.AssertIsEqual(api.Add(api.Mul(out[0], 4), out[1]), c.X)
	api.AssertIsEqual(c.Twice, api.Mul(out[0], 2))
	api.ToBinary(out[0], 4)
	api.ToBinary(out[1], 3)
	return nil
}

// Digits takes seven digits of X in base 4, each held to its two bits.
type Digits struct {
	X frontend.Variable `+"`"+`gnark:",public"`+"`"+`
}

func (c *Digits) Define(api frontend.API) error {
	out, err := api.Compiler().NewHint(digits, 7, c.X)
	if err != nil {
		return err
	}
	var sum frontend.Variable = 0
	for i := len(out) - 1; i >= 0; i-- {
		sum = api.Add(api.Mul(sum, 4), out[i])
		api.ToBinary(out[i], 2)
	}
	api.AssertIsEqual(sum, c.X)
	return nil
}
`)
	write(t, filepath.Join(dir, "tied", "witnesses_test.go"), `package tied

import "github.com/consensys/gnark/frontend"

func GnarkspectWitnesses() map[string][]frontend.Circuit {
	return map[string][]frontend.Circuit{
		"Doubled": {&Doubled{X: 13, Twice: 6}},
		"Digits":  {&Digits{X: 5461}},
	}
}
`)
}

// TestRunSaysWhatCameFromTheConstraints runs the command on tiedModule. A
// witness always says how many replacements were made from the constraints, how
// many of those were tried and how many more a constraint is certain to refuse.
// A hint has each of the three that is not 0.
func TestRunSaysWhatCameFromTheConstraints(t *testing.T) {
	if v := os.Getenv("GNARKSPECT_WANT_GNARK"); v != "" {
		t.Skipf("scripts/test-gnark-versions.sh runs the command on gnark %s itself", v)
	}
	dir := targetModule(t)
	tiedModule(t, dir)
	enter(t, dir)

	const (
		tied  = "example.org/target/tied."
		quads = `free-public-output: public input "Twice" can be 4 in place of 6 for the same secret inputs, with outputs 0, 1 of hint "` + tied + `quads" 2, 5 in place of 3, 1 (inputs 13)`
	)
	// numbers of a hint: its mutations, those made from the constraints, how
	// many of them were tried and how many were left out. -1 is a number the
	// document does not have.
	type numbers struct{ mutations, made, tried, refused int }
	for _, c := range []struct {
		name string
		args []string
		code int
		text string
		want map[string]numbers
		// The reasons of digits.
		reasons []string
	}{
		{
			// 5 values for the quotient 3, 3 for the remainder 1 and 4 pairs
			// that the input 13 moves. The constraint on Twice holds the
			// quotient, so nothing moves with it. The seven digits are 1: 3
			// values each. None of the 4 steps in each of 6 directions fits in
			// the 2 bits of the two digits it moves.
			name: "no output named", code: exitClean, text: `"mutations": 12,`,
			want:    map[string]numbers{"quads": {12, -1, -1, -1}, "digits": {21, -1, -1, 24}},
			reasons: []string{"many-outputs", "many-directions"},
		},
		{
			// 45 more move Twice the ways any result is moved: 8 set it to the
			// value of an output, 8 are pairs, and 29 set it to 0, 1, 7 or 5.
			// Of 6 steps that the constraints give, the bits have room for 1.
			name: "the result named", args: []string{"-output", "Twice"}, code: exitFindings, text: `"mutations": 58,`,
			want:    map[string]numbers{"quads": {58, 1, 1, 5}, "digits": {21, -1, -1, 24}},
			reasons: []string{"many-outputs", "many-directions"},
		},
		{
			// 5 of the 57 there are without the constraints, and the 1.
			name: "with fewer runs than there are", args: []string{"-output", "Twice", "-mutate-runs", "5"}, code: exitFindings, text: `"tried": 6,`,
			want:    map[string]numbers{"quads": {58, 1, 1, 5}, "digits": {21, -1, -1, 24}},
			reasons: []string{"many-outputs", "many-directions", "mutate-runs"},
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if code := run(append([]string{"-json", "-mutate"}, append(c.args, "./tied")...), &stdout, &stderr); code != c.code {
				t.Errorf("exit status %d, want %d\nstderr:\n%s", code, c.code, stderr.String())
			}
			var doc struct {
				Packages []struct {
					Circuits []struct {
						Mutations []map[string]interface{} `json:"mutations"`
					} `json:"circuits"`
				} `json:"packages"`
			}
			if !strings.Contains(stdout.String(), c.text) {
				t.Errorf("the document does not have %s", c.text)
			}
			if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil {
				t.Fatalf("%v\n%s", err, stdout.String())
			}
			number := func(h map[string]interface{}, name string) int {
				v, ok := h[name]
				if !ok {
					return -1
				}
				return int(v.(float64))
			}
			seen := 0
			for _, circuit := range doc.Packages[0].Circuits {
				var sum numbers // of its hints
				of := func(m map[string]interface{}) numbers {
					return numbers{number(m, "mutations"), number(m, "constraint_mutations"), number(m, "constraint_tried"), number(m, "constraint_refused")}
				}
				for _, hint := range circuit.Mutations[0]["hints"].([]interface{}) {
					h := hint.(map[string]interface{})
					got := of(h)
					name := strings.TrimPrefix(h["hint"].(string), tied)
					want, own := c.want[name]
					if !own {
						want = numbers{0, -1, -1, -1}
					} else {
						seen++
					}
					if got != want {
						t.Errorf("%s: %+v, want %+v", name, got, want)
					}
					sum.mutations += got.mutations
					for _, n := range [3]struct{ sum, got *int }{{&sum.made, &got.made}, {&sum.tried, &got.tried}, {&sum.refused, &got.refused}} {
						if *n.got > 0 {
							*n.sum += *n.got
						}
					}
					if name == "digits" {
						var reasons []string
						for _, n := range h["not_checked"].([]interface{}) {
							reasons = append(reasons, n.(map[string]interface{})["reason"].(string))
						}
						if strings.Join(reasons, " ") != strings.Join(c.reasons, " ") {
							t.Errorf("digits: not_checked has %q, want %q", reasons, c.reasons)
						}
					}
				}
				if got := of(circuit.Mutations[0]); got != sum {
					t.Errorf("the witness has %+v, and its hints %+v", got, sum)
				}
			}
			// Doubled has 0 in each of the three when Twice is not named.
			if got := strings.Count(stdout.String(), `"constraint_refused": 0,`); len(c.args) == 0 && got != 1 {
				t.Errorf("%d witnesses say that a constraint refuses 0 steps, want 1", got)
			}
			if seen != 2 {
				t.Errorf("%d hints of the package, want 2\n%s", seen, stdout.String())
			}
		})
	}

	// The text has the finding under its circuit, as any other, and says which
	// were cut off when some were.
	for _, c := range []struct {
		args  []string
		tried string
	}{
		{nil, "58 of 58 mutations tried: 1 accepted\n"},
		{[]string{"-mutate-runs", "5"}, "6 of 58 mutations tried (1 of 1 made from the constraints): 1 accepted\n"},
	} {
		var stdout, stderr bytes.Buffer
		if code := run(append(append([]string{"-mutate", "-output", "Twice"}, c.args...), "./tied"), &stdout, &stderr); code != exitFindings {
			t.Errorf("exit status %d, want %d\nstderr:\n%s", code, exitFindings, stderr.String())
		}
		if !strings.Contains(stdout.String(), c.tried+quads+"\n") {
			t.Errorf("the report does not have %q and %q under its witness:\n%s", c.tried, quads, stdout.String())
		}
	}
}

// A release of the library that makes nothing from the constraints, given with
// -lib, has no numbers of it. The document then has none, which is not 0.
func TestTheDocumentHasNoNumbersTheLibraryDoesNotHave(t *testing.T) {
	for _, c := range []struct {
		from *fromConstraints
		want string
	}{
		{nil, ""},
		{&fromConstraints{}, `"constraint_mutations":0,"constraint_tried":0,"constraint_refused":0,`},
		{&fromConstraints{Mutations: 3, Tried: 2, Refused: 1}, `"constraint_mutations":3,"constraint_tried":2,"constraint_refused":1,`},
	} {
		r := &packageResult{mutate: true, Circuits: []*circuitResult{{Mutations: []*mutationResult{{Witness: 1, FromConstraints: c.from}}}}}
		out, err := json.Marshal(r.json("example.org/target"))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(out), `"undecided":0,`+c.want+`"hints":[]`) {
			t.Errorf("%+v: the document does not have %q before the hints:\n%s", c.from, c.want, out)
		}
	}
}

// The reasons about the constraints are compared like the others, and the
// numbers of what was made from them are not compared.
func TestCompareHasTheReasonsAboutTheConstraints(t *testing.T) {
	const numbered = `{"hint": "example.org/zk.d", "calls": 1, "mutations": 20, %s"not_checked": []}`
	doc := func(hints ...string) string {
		return cmpDoc(0, cmpPkg(cmpP, cmpCirc("X", cmpRan, cmpMutations(docWitness(1, cmpHints(hints...))))))
	}
	old := doc(
		cmpHintOf("example.org/zk.a", 2, 10),
		cmpHintOf("example.org/zk.b", 2, 10, cmpReason("many-constraints", 2, 0)),
		cmpHintOf("example.org/zk.c", 2, 10, cmpReason("constraints-not-read", 1, 0)),
		strings.Replace(numbered, "%s", "", 1),
	)
	cur := doc(
		cmpHintOf("example.org/zk.a", 2, 10, cmpReason("many-directions", 1, 0)),
		cmpHintOf("example.org/zk.b", 2, 10),
		cmpHintOf("example.org/zk.c", 2, 10, cmpReason("constraints-not-read", 1, 0)),
		strings.Replace(numbered, "%s", `"constraint_mutations": 4, "constraint_tried": 4, `, 1),
	)
	code, stdout, stderr := compareIn(t, old, cur)
	want := "worse: hint-checked-less: X in example.org/zk: witness 1: hint example.org/zk.a: many-directions: old 0 of 2 calls and 0 of 10 mutations, new 1 of 2 calls and 0 of 10 mutations\n" +
		"better: hint-checked-more: X in example.org/zk: witness 1: hint example.org/zk.b: many-constraints: old 2 of 2 calls and 0 of 10 mutations, new 0 of 2 calls and 0 of 10 mutations\n" +
		"gnarkspect: 1 worse, 1 better, 0 neither, 0 not comparable\n"
	if code != exitFindings || stdout != want || stderr != "" {
		t.Errorf("exit status %d, want %d; stdout\n%s\nwant\n%s\nstderr:\n%s", code, exitFindings, stdout, want, stderr)
	}
}

// TestCompareWithARunThatMadeNoneFromTheConstraints compares what a hint has in
// a document of a release that makes no replacement from the constraints with
// what it has in one of this release, for the same circuit and the same flags.
// The numbers are those two such runs printed. docs/command.md, "Comparing two
// runs", says which way each reason can go.
func TestCompareWithARunThatMadeNoneFromTheConstraints(t *testing.T) {
	const hint = "example.org/zk.d"
	for _, c := range []struct {
		name     string
		old, cur string
		code     int
		// The verdict, the change and what the documents have; none when "".
		want string
	}{
		{
			name: "mutate-runs, the old run tried all it had",
			old:  cmpHintOf(hint, 10, 250),
			cur:  cmpHintOf(hint, 10, 850, cmpReason("mutate-runs", 10, 300)),
			code: exitFindings,
			want: "worse: hint-checked-less: mutate-runs: old 0 of 10 calls and 0 of 250 mutations, new 10 of 10 calls and 300 of 850 mutations",
		},
		{
			name: "mutate-runs, neither did and the part is smaller",
			old:  cmpHintOf(hint, 60, 1510, cmpReason("mutate-runs", 60, 1410)),
			cur:  cmpHintOf(hint, 60, 2230, cmpReason("mutate-runs", 60, 2030)),
			code: exitClean,
			want: "better: hint-checked-more: mutate-runs: old 60 of 60 calls and 1410 of 1510 mutations, new 60 of 60 calls and 2030 of 2230 mutations",
		},
		{
			name: "mutate-runs, neither did and the part is larger",
			old:  cmpHintOf(hint, 10, 250, cmpReason("mutate-runs", 2, 50)),
			cur:  cmpHintOf(hint, 10, 850, cmpReason("mutate-runs", 10, 450)),
			code: exitFindings,
			want: "worse: hint-checked-less: mutate-runs: old 2 of 10 calls and 50 of 250 mutations, new 10 of 10 calls and 450 of 850 mutations",
		},
		{
			name: "mutate-runs, neither did and the part is the same",
			old:  cmpHintOf(hint, 1, 17, cmpReason("mutate-runs", 1, 14)),
			cur:  cmpHintOf(hint, 1, 17, cmpReason("mutate-runs", 1, 14)),
			code: exitClean,
		},
		{
			name: "both tried all they had",
			old:  cmpHintOf(hint, 10, 250),
			cur:  cmpHintOf(hint, 10, 850),
			code: exitClean,
		},
		{
			name: "hint-failed, a larger part",
			old:  cmpHintOf(hint, 1, 12, cmpReason("hint-failed", 1, 3)),
			cur:  cmpHintOf(hint, 1, 16, cmpReason("hint-failed", 1, 5)),
			code: exitFindings,
			want: "worse: hint-checked-less: hint-failed: old 1 of 1 calls and 3 of 12 mutations, new 1 of 1 calls and 5 of 16 mutations",
		},
		{
			name: "hint-failed, the same part",
			old:  cmpHintOf(hint, 1, 12, cmpReason("hint-failed", 1, 3)),
			cur:  cmpHintOf(hint, 1, 16, cmpReason("hint-failed", 1, 4)),
			code: exitClean,
		},
		{
			name: "call-not-made, a smaller part",
			old:  cmpHintOf(hint, 1, 57, cmpReason("call-not-made", 1, 45)),
			cur:  cmpHintOf(hint, 1, 61, cmpReason("call-not-made", 1, 45)),
			code: exitClean,
			want: "better: hint-checked-more: call-not-made: old 1 of 1 calls and 45 of 57 mutations, new 1 of 1 calls and 45 of 61 mutations",
		},
		{
			name: "a reason of this release alone",
			old:  cmpHintOf(hint, 1, 32),
			cur:  cmpHintOf(hint, 1, 56, cmpReason("many-directions", 1, 0)),
			code: exitFindings,
			want: "worse: hint-checked-less: many-directions: old 0 of 1 calls and 0 of 32 mutations, new 1 of 1 calls and 0 of 56 mutations",
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			doc := func(hint string) string {
				return cmpDoc(0, cmpPkg(cmpP, cmpCirc("X", cmpRan, cmpMutations(docWitness(1, cmpHints(hint))))))
			}
			want, worse, better := "", 0, 0
			if c.want != "" {
				part := strings.SplitN(c.want, ": ", 3)
				want = part[0] + ": " + part[1] + ": X in example.org/zk: witness 1: hint " + hint + ": " + part[2] + "\n"
				if part[0] == "worse" {
					worse = 1
				} else {
					better = 1
				}
			}
			want += fmt.Sprintf("gnarkspect: %d worse, %d better, 0 neither, 0 not comparable\n", worse, better)
			code, stdout, stderr := compareIn(t, doc(c.old), doc(c.cur))
			if code != c.code || stdout != want || stderr != "" {
				t.Errorf("exit status %d, want %d; stdout\n%s\nwant\n%s\nstderr:\n%s", code, c.code, stdout, want, stderr)
			}
		})
	}
}
