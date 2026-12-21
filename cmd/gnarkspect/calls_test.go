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

// notRecorded is how the line that lists the calls of a hint ends.
const notRecorded = "a compiled system does not record which call a finding is about, and it may be one that is not listed"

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
	. "example.org/target/dotted"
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

// The names of hints, declared by the functions around the calls.
func shadows(api frontend.API, param solver.Hint, x frontend.Variable) (result solver.Hint) {
	api.Compiler().NewHint(param, 1, x)
	api.Compiler().NewHint(result, 1, x)
	local := stored
	api.Compiler().NewHint(local, 1, x)
	for _, ranged := range []solver.Hint{stored} {
		api.Compiler().NewHint(ranged, 1, x)
	}
	func(inner solver.Hint) {
		api.Compiler().NewHint(inner, 1, x)
	}(stored)
	var hints struct{ Split solver.Hint }
	api.Compiler().NewHint(hints.Split, 2, x)
	api.Compiler().NewHint(late, 1, x) // late
	late := stored
	api.Compiler().NewHint(late, 1, x)
	own, err := api.Compiler().NewHint(own, 1, x) // own, declared by its call
	api.Compiler().NewHint(own, 1, x)
	return nil
}

func own(_ *big.Int, in, out []*big.Int) error { return nil }

func param(_ *big.Int, in, out []*big.Int) error { return nil }

func result(_ *big.Int, in, out []*big.Int) error { return nil }

func local(_ *big.Int, in, out []*big.Int) error { return nil }

func ranged(_ *big.Int, in, out []*big.Int) error { return nil }

func inner(_ *big.Int, in, out []*big.Int) error { return nil }

func late(_ *big.Int, in, out []*big.Int) error { return nil }

func dots(api frontend.API, x frontend.Variable) {
	api.Compiler().NewHint(Dotted, 1, x) // Dotted
}

var atTopLevel = func(api frontend.API, x frontend.Variable) {
	api.Compiler().NewHint(double, 1, x) // double in a literal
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
		"zk/cgo.go": `package zk

import "C"

func inCgo(_ *big.Int, in, out []*big.Int) error { return nil }

func viaC(api frontend.API, x frontend.Variable) {
	api.Compiler().NewHint(inCgo, 1, x) // inCgo
}
`,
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
		{Dir: filepath.Join(dir, "zk"), ImportPath: zk, Name: "zk", GoFiles: []string{"circuit.go"}, CgoFiles: []string{"cgo.go"},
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
				"zk/circuit.go: double generic", "zk/circuit.go: double in a literal", "zk/circuit_test.go: double in a test file")},
		{"a call from another package of the run, and one at home", hints + ".Split",
			at("go-hints/hints.go: Split at home", "zk/circuit.go: Split from zk")},
		{"a hint of a package out of reach, under the name before its version", "example.org/elsewhere/lib/v2.Far",
			at("zk/circuit.go: Far")},
		{"under the name the file imports its package by", "example.org/elsewhere/other.Hint",
			at("zk/circuit.go: other.Hint")},
		{"a hint of gnark's that the module calls itself, in parentheses", "github.com/consensys/gnark/constraint/solver.InvZeroHint",
			at("zk/circuit.go: InvZeroHint")},
		{"a hint of a package the file imports with a dot", "example.org/target/dotted.Dotted", at("zk/circuit.go: Dotted")},
		// A variable is in force after the statement that declares it.
		{"a name the function declares further down", zk + ".late", at("zk/circuit.go: late")},
		{"a name the call itself declares", zk + ".own", at("zk/circuit.go: own, declared by its call")},
		{"a file that imports C", zk + ".inCgo", at("zk/cgo.go: inCgo")},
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
		// A name the function around the call has declared is not the hint
		// of that name: a parameter, a result, a variable, and what stands
		// where an import would.
		zk + ".param",
		zk + ".result",
		zk + ".local",
		zk + ".ranged",
		zk + ".inner",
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

// TestWriteLinesCalls: the line that lists the calls of a hint names a line
// of the source once, and comes once for a hint.
func TestWriteLinesCalls(t *testing.T) {
	calls := []position{{File: "c.go", Line: 16, Column: 25}, {File: "c.go", Line: 16, Column: 71}, {File: "c.go", Line: 20, Column: 9}, {File: "d.go", Line: 16, Column: 9}}
	var out bytes.Buffer
	writeLines(&out,
		[]string{"first", "second", "third", "fourth"},
		[]place{{hint: "p.h", calls: calls}, {hint: "p.h", calls: calls}, {hint: "p.one", calls: calls[:2]}, {declared: &calls[2]}},
		map[string]bool{})
	want := "first\n" +
		`note: hint "p.h" is passed to NewHint at c.go:16, c.go:20 and d.go:16; ` + notRecorded + "\n" +
		"second\n" +
		"third\n" +
		`note: hint "p.one" is passed to NewHint at c.go:16; ` + notRecorded + "\n" +
		"c.go:20: fourth\n"
	if out.String() != want {
		t.Errorf("writeLines printed\n%s\nwant\n%s", out.String(), want)
	}
}

// The source of the package TestRunHintCalls checks. Twice calls one hint in
// two places and drops its second output in both. Indirect drops the second
// output of the same hint, which it reaches through a variable: its call is
// not one the source shows. Kept does the same with a hint the source shows
// no call of.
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

var (
	held solver.Hint = pair
	kept solver.Hint = single
)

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

type Indirect struct {
	In frontend.Variable ` + "`gnark:\",public\"`" + `
}

func (c *Indirect) Define(api frontend.API) error {
	return drop(api, held, c.In)
}

type Kept struct {
	In frontend.Variable ` + "`gnark:\",public\"`" + `
}

func (c *Kept) Define(api frontend.API) error {
	return drop(api, kept, c.In)
}

// drop calls the hint it is given and reads the first output. Its parameter
// has the name of a hint.
func drop(api frontend.API, single solver.Hint, in frontend.Variable) error {
	out, err := api.Compiler().NewHint(single, 2, in)
	if err != nil {
		return err
	}
	api.AssertIsEqual(out[0], in)
	return nil
}
`

// TestRunHintCalls: the calls the source has of a hint are on a line under
// the first line of a circuit that is about the hint, and never in front of
// a line, where they would stand for the call the finding is about. A hint
// the source shows no call of has no such line.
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
		note   = fmt.Sprintf("note: hint %q is passed to NewHint at %s:%d and %s:%d; %s\n",
			"example.org/target/twice.pair", file, first, file, second, notRecorded)
	)
	const (
		unread   = `unused-hint-output: output 1 of hint "example.org/target/twice.%s" is read by no constraint and no other hint `
		one      = ", R1CS, 1 constraints, 1 public and 0 secret inputs: 0 unconstrained; 2 hint outputs: 1 unused\n"
		indirect = "== Indirect\ngnarkspect: gnark v0.9.0" + one
		kept     = "== Kept\ngnarkspect: gnark v0.9.0" + one
		twice    = "== Twice\ngnarkspect: gnark v0.9.0, R1CS, 2 constraints, 1 public and 0 secret inputs: 0 unconstrained; 4 hint outputs: 2 unused\n"
		counted  = plainRun + "gnarkspect: 3 circuits in 1 package: "
	)
	runCasesIn(t, dir, []runCase{
		{
			name: "the calls on a line under the finding",
			args: []string{"./twice"},
			// An output nothing reads does not change the exit status.
			code: exitClean,
			stdout: []string{
				// The call of Indirect is not one of the two, and they are
				// listed all the same: they are where the source calls the
				// hint. No line starts with a place.
				indirect + fmt.Sprintf(unread, "pair") + "(wire 3)\n" + note +
					// No call of single is in the source: the parameter of
					// that name is not the hint.
					kept + fmt.Sprintf(unread, "single") + "(wire 3)\n" +
					twice + fmt.Sprintf(unread, "pair") + "in 2 calls (first at wire 3)\n" + note +
					counted,
			},
			notStdouts: []string{".go:" + fmt.Sprint(first) + ": ", ".go:" + fmt.Sprint(second) + ": ", "twice.single\" is passed"},
		},
		{
			name: "one such line for the lines of a circuit",
			args: []string{"-each", "./twice"},
			code: exitClean,
			stdout: []string{
				twice + fmt.Sprintf(unread, "pair") + "(wire 3)\n" + note +
					fmt.Sprintf(unread, "pair") + "(wire 5)\n" +
					counted,
			},
		},
	})

	t.Run("the report is its own allow file", func(t *testing.T) {
		var report, stdout, stderr bytes.Buffer
		if code := run([]string{"./twice"}, &report, &stderr); code != exitClean {
			t.Fatalf("exit status %d, want %d\nstderr:\n%s", code, exitClean, stderr.String())
		}
		if n := strings.Count(report.String(), "note: "); n != 2 {
			t.Fatalf("the report has %d notes, want one under Indirect and one under Twice:\n%s", n, report.String())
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
		if n := strings.Count(stdout.String(), "; 2 hint outputs: 0 unused, 1 allowed\n"); n != 2 {
			t.Errorf("stdout has %d circuits with one output allowed, want 2:\n%s", n, stdout.String())
		}
		if !strings.Contains(stdout.String(), "; 4 hint outputs: 0 unused, 2 allowed\n") {
			t.Errorf("stdout lacks Twice with two outputs allowed:\n%s", stdout.String())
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
		if strings.Contains(stdout.String(), "note: ") || strings.Contains(stdout.String(), `"call_sites": null`) {
			t.Errorf("the document has a note, or call sites that are null:\n%s", stdout.String())
		}
		if len(doc.Packages) != 1 || len(doc.Packages[0].Circuits) != 3 {
			t.Fatalf("the document is not about three circuits of one package:\n%s", stdout.String())
		}
		// Every call is 28 columns in: a tab, and "out, err := api.Compiler()."
		both := []jsonPosition{{File: "twice/twice.go", Line: first, Column: 29}, {File: "twice/twice.go", Line: second, Column: 29}}
		for _, c := range doc.Packages[0].Circuits {
			want, findings := both, 1
			switch c.Circuit {
			case "Indirect":
			case "Kept":
				want = nil
			case "Twice":
				findings = 2
			default:
				t.Errorf("the document has a circuit %q", c.Circuit)
				continue
			}
			if len(c.Findings) != findings {
				t.Errorf("%s has findings %+v, want %d", c.Circuit, c.Findings, findings)
			}
			for _, f := range c.Findings {
				if f.Position != nil || !reflect.DeepEqual(f.CallSites, want) {
					t.Errorf("%s: the finding about %s has position %+v and call sites %+v, want none and %+v", c.Circuit, f.Name, f.Position, f.CallSites, want)
				}
			}
		}
	})
}
