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

// TestHintFunc: the name of a hint is that of a function declared at the top
// level of a package, or it names nothing the source is searched for.
func TestHintFunc(t *testing.T) {
	for _, tc := range []struct {
		hint string
		want funcName
	}{
		{"example.org/zk/circuit.divMod", funcName{"example.org/zk/circuit", "divMod"}},
		{"github.com/consensys/gnark/constraint/solver.InvZeroHint", funcName{"github.com/consensys/gnark/constraint/solver", "InvZeroHint"}},
		{"main.hint", funcName{"main", "hint"}},
		// A dot in the last element of the path, as the linker writes it:
		// in a package at the root of a module, and in a version.
		{"example%2eorg.Hint", funcName{"example.org", "Hint"}},
		{"gopkg.in/hints%2ev3.Hint", funcName{"gopkg.in/hints.v3", "Hint"}},
		{"example.org/zk/circuit_test.hint", funcName{"example.org/zk/circuit_test", "hint"}},
	} {
		if got, ok := hintFunc(tc.hint); !ok || got != tc.want {
			t.Errorf("hintFunc(%q) = %+v, %v; want %+v", tc.hint, got, ok, tc.want)
		}
	}
	for _, hint := range []string{
		"",
		"divMod",
		"example.org/zk/circuit",
		"example.org/zk/circuit.",
		".Hint",
		// A method value, a function literal and a generic function.
		"example.org/zk/circuit.(*Gadget).Hint-fm",
		"example.org/zk/circuit.Gadget.Hint-fm",
		"example.org/zk/circuit.(*Circuit).Define.func1",
		"example.org/zk/circuit.glob..func1",
		"example.org/zk/circuit.Hint[...]",
		// A name given with solver.RegisterNamedHint.
		"my hint",
	} {
		if got, ok := hintFunc(hint); ok {
			t.Errorf("hintFunc(%q) = %+v, want none", hint, got)
		}
	}
}

// TestHintCalls: the calls of a hint are found by the name of its function,
// in every package of the run, and nothing else is taken for one.
func TestHintCalls(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	// Each "// <name>" comment marks a line a case expects.
	files := map[string]string{
		"zk/circuit.go": `package zk

import (
	"math/big"

	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/math/emulated"

	"example.org/elsewhere/lib/v2"
	renamed "example.org/elsewhere/other"
	"example.org/target/go-hints"
	_ "example.org/target/unused"
)

func double(_ *big.Int, in, out []*big.Int) error { return nil }

func stored(_ *big.Int, in, out []*big.Int) error { return nil }

func passed(_ *big.Int, in, out []*big.Int) error { return nil }

func listed(_ *big.Int, in, out []*big.Int) error { return nil }

var kept solver.Hint = stored

func init() {
	solver.RegisterHint(double, stored, passed, listed)
}

type Circuit struct {
	X frontend.Variable
}

func (c *Circuit) Define(api frontend.API) error {
	api.Compiler().NewHint(double, 1, c.X) // double first
	api.Compiler().NewHint(kept, 1, c.X)
	callHint(api, passed, c.X)
	api.Compiler().NewHint(hints.Split, 2, c.X) // Split from zk
	api.Compiler().NewHint(lib.Far, 1, c.X) // Far
	api.Compiler().NewHint(renamed.Hint, 1, c.X) // other.Hint
	api.Compiler().NewHint((solver.InvZeroHint), 1, c.X) // InvZeroHint
	f, _ := emulated.NewField[emulated.BN254Fp](api)
	f.NewHint(double, 1) // double emulated
	f.NewHintWithNativeOutput(double, 1) // double native
	emulated.NewHintGeneric[emulated.BN254Fp, emulated.BN254Fr](api, double, 1, 1, nil, nil) // double generic
	for _, h := range []solver.Hint{listed} {
		api.Compiler().NewHint(h, 1, c.X)
	}
	return nil
}

func callHint(api frontend.API, h solver.Hint, x frontend.Variable) {
	api.Compiler().NewHint(h, 1, x)
}
`,
		"zk/circuit_test.go": `package zk

func again(api frontend.API, x frontend.Variable) {
	api.Compiler().NewHint(double, 1, x) // double in a test file
}
`,
		"zk/external_test.go": `package zk_test

import "example.org/target/zk"

func own(_ *big.Int, in, out []*big.Int) error { return nil }

func use(api frontend.API, x frontend.Variable) {
	api.Compiler().NewHint(own, 1, x) // own
	api.Compiler().NewHint(zk.Exported, 1, x) // Exported
}
`,
		// Not Go, and no reason to find nothing in the rest of the package.
		"zk/broken_test.go": "package zk\n\nfunc {\n",
		"go-hints/hints.go": `package hints

func Split(_ *big.Int, in, out []*big.Int) error { return nil }

func half(api frontend.API, x frontend.Variable) {
	api.Compiler().NewHint(Split, 2, x) // Split at home
}
`,
	}
	for name, content := range files {
		write(t, filepath.Join(dir, name), content)
	}
	// at returns the places the comments mark, in the order given.
	at := func(marks ...string) []position {
		var all []position
		for _, mark := range marks {
			file, mark, _ := strings.Cut(mark, ": ")
			found := false
			for i, l := range strings.Split(files[file], "\n") {
				if strings.HasSuffix(l, "// "+mark) {
					all = append(all, position{File: filepath.FromSlash(file), Line: i + 1, Column: strings.Index(l, "NewHint") + 1})
					found = true
				}
			}
			if !found {
				t.Fatalf("%s has no line marked %q", file, mark)
			}
		}
		return all
	}

	const zk, hints = "example.org/target/zk", "example.org/target/go-hints"
	s := newSources([]*listedPackage{
		{Dir: filepath.Join(dir, "zk"), ImportPath: zk, Name: "zk", GoFiles: []string{"circuit.go"},
			TestGoFiles: []string{"circuit_test.go", "broken_test.go"}, XTestGoFiles: []string{"external_test.go"}},
		// The package is not named after its directory.
		{Dir: filepath.Join(dir, "go-hints"), ImportPath: hints, Name: "hints", GoFiles: []string{"hints.go"}},
	})
	s.wd = dir

	for _, tc := range []struct {
		name string
		hint string
		want []position
	}{
		{"every call in the package, in its own files and its test files", zk + ".double",
			at("zk/circuit.go: double first", "zk/circuit.go: double emulated", "zk/circuit.go: double native",
				"zk/circuit.go: double generic", "zk/circuit_test.go: double in a test file")},
		{"a call from another package of the run, and one at home", hints + ".Split",
			at("go-hints/hints.go: Split at home", "zk/circuit.go: Split from zk")},
		{"a hint of a package out of reach, under the name before its version", "example.org/elsewhere/lib/v2.Far",
			at("zk/circuit.go: Far")},
		{"under the name the file imports its package by", "example.org/elsewhere/other.Hint",
			at("zk/circuit.go: other.Hint")},
		{"a hint of gnark's that the module calls itself, in parentheses", "github.com/consensys/gnark/constraint/solver.InvZeroHint",
			at("zk/circuit.go: InvZeroHint")},
		{"a hint of the external test package", zk + "_test.own", at("zk/external_test.go: own")},
		{"a hint of the package, called from its external test package", zk + ".Exported", at("zk/external_test.go: Exported")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := s.hintCalls(tc.hint); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("hintCalls(%q) =\n%+v\nwant\n%+v", tc.hint, got, tc.want)
			}
		})
	}

	for _, hint := range []string{
		// Kept in a variable, handed to a function of the module's own, and
		// taken from a list: registered, and called under another name.
		zk + ".stored",
		zk + ".passed",
		zk + ".listed",
		// The same name in another package.
		hints + ".double",
		zk + ".Split",
		"example.org/elsewhere/lib.Far",
		"example.org/target/renamed.Hint",
		// Not the name of a function.
		zk + ".(*Circuit).Define.func1",
		"",
	} {
		if got := s.hintCalls(hint); got != nil {
			t.Errorf("hintCalls(%q) = %+v, want none", hint, got)
		}
	}
}

// The source of the package TestRunHintCalls checks. Twice calls one hint in
// two places and drops its second output in both; Kept reaches its hint
// through a variable.
const twiceSource = `package twice

import (
	"math/big"

	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
)

func pair(_ *big.Int, in, out []*big.Int) error {
	out[0].Set(in[0])
	out[1].Set(in[0])
	return nil
}

func single(_ *big.Int, in, out []*big.Int) error {
	out[0].Set(in[0])
	out[1].Set(in[0])
	return nil
}

var kept solver.Hint = single

type Twice struct {
	In frontend.Variable ` + "`gnark:\",public\"`" + `
}

func (c *Twice) Define(api frontend.API) error {
	out, err := api.Compiler().NewHint(pair, 2, c.In)
	if err != nil {
		return err
	}
	api.AssertIsEqual(out[0], c.In)
	return again(api, c.In)
}

func again(api frontend.API, in frontend.Variable) error {
	out, err := api.Compiler().NewHint(pair, 2, in)
	if err != nil {
		return err
	}
	api.AssertIsEqual(out[0], in)
	return nil
}

type Kept struct {
	In frontend.Variable ` + "`gnark:\",public\"`" + `
}

func (c *Kept) Define(api frontend.API) error {
	out, err := api.Compiler().NewHint(kept, 2, c.In)
	if err != nil {
		return err
	}
	api.AssertIsEqual(out[0], c.In)
	return nil
}
`

// TestRunHintCalls: a hint the source calls in several places has its line
// without a place and the calls on a note under it, once for a circuit, and a
// hint whose call the source does not show has neither.
func TestRunHintCalls(t *testing.T) {
	if v := os.Getenv("GNARKSPECT_WANT_GNARK"); v != "" {
		t.Skipf("scripts/test-gnark-versions.sh runs the command on gnark %s itself", v)
	}
	dir := targetModule(t)
	write(t, filepath.Join(dir, "twice", "twice.go"), twiceSource)
	allowDir := t.TempDir()
	enter(t, dir)

	var (
		file   = filepath.Join("twice", "twice.go")
		first  = lineOf(t, twiceSource, "out, err := api.Compiler().NewHint(pair, 2, c.In)")
		second = lineOf(t, twiceSource, "out, err := api.Compiler().NewHint(pair, 2, in)")
		note   = fmt.Sprintf(`note: hint "example.org/target/twice.pair" is called at %s:%d and %s:%d; a compiled system does not record which call a finding is about`,
			file, first, file, second)
	)
	const (
		unread = `unused-hint-output: output 1 of hint "example.org/target/twice.%s" is read by no constraint and no other hint `
		kept   = "== Kept\ngnarkspect: gnark v0.9.0, R1CS, 1 constraints, 1 public and 0 secret inputs: 0 unconstrained; 2 hint outputs: 1 unused\n"
		twice  = "== Twice\ngnarkspect: gnark v0.9.0, R1CS, 2 constraints, 1 public and 0 secret inputs: 0 unconstrained; 4 hint outputs: 2 unused\n"
	)
	runCasesIn(t, dir, []runCase{
		{
			name: "the calls on a note under the line",
			args: []string{"./twice"},
			// An output nothing reads does not change the exit status.
			code: exitClean,
			stdout: []string{
				// No call of single is in the source: its line is as the
				// library made it.
				kept + fmt.Sprintf(unread, "single") + "(wire 3)\n" +
					twice + fmt.Sprintf(unread, "pair") + "in 2 calls (first at wire 3)\n" +
					note + "\n" +
					"gnarkspect: 2 circuits in 1 package: ",
			},
			once: []string{"note: "},
		},
		{
			name: "one note for the lines of a circuit",
			args: []string{"-each", "./twice"},
			code: exitClean,
			stdout: []string{
				twice + fmt.Sprintf(unread, "pair") + "(wire 3)\n" +
					note + "\n" +
					fmt.Sprintf(unread, "pair") + "(wire 5)\n" +
					"gnarkspect: 2 circuits in 1 package: ",
			},
			once: []string{"note: "},
		},
	})

	t.Run("the report is its own allow file", func(t *testing.T) {
		var report, stdout, stderr bytes.Buffer
		if code := run([]string{"./twice"}, &report, &stderr); code != exitClean {
			t.Fatalf("exit status %d, want %d\nstderr:\n%s", code, exitClean, stderr.String())
		}
		saved := filepath.Join(allowDir, "twice-report.txt")
		write(t, saved, report.String())
		stderr.Reset()
		if code := run([]string{"-allow", saved, "./twice"}, &stdout, &stderr); code != exitClean {
			t.Errorf("exit status %d, want %d\nstdout:\n%s\nstderr:\n%s", code, exitClean, stdout.String(), stderr.String())
		}
		if strings.Contains(stdout.String(), "unused-hint-output:") || strings.Contains(stdout.String(), "note: ") {
			t.Errorf("an accepted finding is still listed, or its note is:\n%s", stdout.String())
		}
		for _, want := range []string{"; 2 hint outputs: 0 unused, 1 allowed\n", "; 4 hint outputs: 0 unused, 2 allowed\n"} {
			if !strings.Contains(stdout.String(), want) {
				t.Errorf("stdout lacks %q:\n%s", want, stdout.String())
			}
		}
	})

	t.Run("as JSON", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		if code := run([]string{"-json", "./twice"}, &stdout, &stderr); code != exitClean {
			t.Fatalf("exit status %d, want %d\nstderr:\n%s", code, exitClean, stderr.String())
		}
		var doc struct {
			Packages []struct {
				Circuits []struct {
					Circuit  string
					Findings []struct {
						Name      string
						Position  *jsonPosition
						CallSites []jsonPosition `json:"call_sites"`
					}
				}
			}
		}
		if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil {
			t.Fatalf("stdout is not the document: %v\n%s", err, stdout.String())
		}
		if strings.Contains(stdout.String(), "note: ") {
			t.Errorf("the document has a note:\n%s", stdout.String())
		}
		if len(doc.Packages) != 1 || len(doc.Packages[0].Circuits) != 2 {
			t.Fatalf("the document is not about two circuits of one package:\n%s", stdout.String())
		}
		// Every call is 28 columns in: a tab, and "out, err := api.Compiler()."
		want := []jsonPosition{{File: "twice/twice.go", Line: first, Column: 29}, {File: "twice/twice.go", Line: second, Column: 29}}
		for _, c := range doc.Packages[0].Circuits {
			switch c.Circuit {
			case "Kept":
				if len(c.Findings) != 1 || c.Findings[0].Position != nil || strings.Contains(stdout.String(), `"call_sites": null`) || c.Findings[0].CallSites != nil {
					t.Errorf("Kept has findings %+v, want one with no place", c.Findings)
				}
			case "Twice":
				if len(c.Findings) != 2 {
					t.Fatalf("Twice has findings %+v, want two", c.Findings)
				}
				for _, f := range c.Findings {
					if f.Position != nil || !reflect.DeepEqual(f.CallSites, want) {
						t.Errorf("the finding about %s has position %+v and call sites %+v, want none and %+v", f.Name, f.Position, f.CallSites, want)
					}
				}
			default:
				t.Errorf("the document has a circuit %q", c.Circuit)
			}
		}
	})
}
