package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// TestRunExitStatusOfPackagesInTurn runs the command over a package that
// could not be checked and one with an unconstrained input, in both orders.
// Status 2 outranks 1 whichever comes first: the status of a run is the
// highest of its packages', not the last one's.
func TestRunExitStatusOfPackagesInTurn(t *testing.T) {
	if v := os.Getenv("GNARKSPECT_WANT_GNARK"); v != "" {
		t.Skipf("scripts/test-gnark-versions.sh runs the command on gnark %s itself", v)
	}
	dir := targetModule(t)
	const echo = `
import "github.com/consensys/gnark/frontend"

type Echo struct {
	Out frontend.Variable ` + "`gnark:\",public\"`" + `
	In  frontend.Variable
}

func (c *Echo) Define(api frontend.API) error {
	api.AssertIsEqual(c.In, c.Out)
	return nil
}
`
	const panics = `
import "github.com/consensys/gnark/frontend"

func GnarkspectCircuits() map[string]frontend.Circuit { panic("no parameters") }
`
	// first and third cannot be checked; second has a finding and no error.
	// The go command lists them in the order of their paths.
	for _, name := range []string{"first", "third"} {
		write(t, filepath.Join(dir, name, name+".go"), "package "+name+"\n"+echo)
		write(t, filepath.Join(dir, name, name+"_test.go"), "package "+name+"\n"+panics)
	}
	write(t, filepath.Join(dir, "second", "second.go"), `package second

import "github.com/consensys/gnark/frontend"

// Forgets relates Spare to nothing.
type Forgets struct {
	Out   frontend.Variable `+"`gnark:\",public\"`"+`
	Spare frontend.Variable `+"`gnark:\",public\"`"+`
	In    frontend.Variable
}

func (c *Forgets) Define(api frontend.API) error {
	api.AssertIsEqual(c.In, c.Out)
	return nil
}
`)
	enter(t, dir)

	const (
		failed  = "error: GnarkspectCircuits: panic: no parameters\n"
		finding = `unconstrained-input: public input "Spare" (wire 2) appears in no constraint` + "\n"
	)
	runCasesIn(t, dir, []runCase{
		{
			name:   "the package with the finding alone",
			args:   []string{"./second"},
			code:   exitFindings,
			stdout: []string{"# example.org/target/second\n== Forgets\n", finding},
		},
		{
			name: "a package that could not be checked, then one with a finding",
			args: []string{"./first", "./second"},
			code: exitError,
			stdout: []string{
				"# example.org/target/first\n" + failed + "# example.org/target/second\n== Forgets\n",
				finding,
			},
		},
		{
			name: "a package with a finding, then one that could not be checked",
			args: []string{"./second", "./third"},
			code: exitError,
			stdout: []string{
				"# example.org/target/second\n== Forgets\n",
				finding + "# example.org/target/third\n" + failed,
			},
		},
	})
}

// mutationEntriesModule gives a module a package with a circuit that is
// solved with a witness and one that is given none. IsZero is solved with
// X = 0, where the inverse that gnark's hint gives is multiplied by 0: any
// value of it satisfies every constraint.
func mutationEntriesModule(t *testing.T, dir string) {
	write(t, filepath.Join(dir, "zero", "zero.go"), `package zero

import "github.com/consensys/gnark/frontend"

type IsZero struct {
	X   frontend.Variable `+"`gnark:\",public\"`"+`
	Out frontend.Variable `+"`gnark:\",public\"`"+`
}

func (c *IsZero) Define(api frontend.API) error {
	api.AssertIsEqual(api.IsZero(c.X), c.Out)
	return nil
}

// Idle is given no witness.
type Idle struct {
	One frontend.Variable `+"`gnark:\",public\"`"+`
}

func (c *Idle) Define(api frontend.API) error {
	api.AssertIsEqual(c.One, 1)
	return nil
}
`)
	write(t, filepath.Join(dir, "zero", "witnesses_test.go"), `package zero

import "github.com/consensys/gnark/frontend"

func GnarkspectWitnesses() map[string][]frontend.Circuit {
	return map[string][]frontend.Circuit{"IsZero": {&IsZero{X: 0, Out: 1}}}
}
`)
}

// TestRunMutateEntryOfACircuitWithoutWitness hands a run with -mutate an
// entry about a free hint output of a circuit the package gives no witness
// for. Nothing is solved for that circuit, so nothing can match the entry:
// it is an entry that matches nothing, like any other. In a run with -mutate,
// only a witness that could not be used leaves the entries of its circuit
// unjudged (docs/hint-mutation.md, "Accepting a finding").
func TestRunMutateEntryOfACircuitWithoutWitness(t *testing.T) {
	if v := os.Getenv("GNARKSPECT_WANT_GNARK"); v != "" {
		t.Skipf("scripts/test-gnark-versions.sh runs the command on gnark %s itself", v)
	}
	dir := targetModule(t)
	mutationEntriesModule(t, dir)
	idle := filepath.Join(t.TempDir(), "idle.txt")
	write(t, idle, "# example.org/target/zero\n== Idle\n"+
		`free-hint-output: output 0 of hint "example.org/target/zero.half" can be 5 in place of 4 with every constraint still satisfied (inputs 8)`+"\n")
	enter(t, dir)

	runCasesIn(t, dir, []runCase{
		{
			name:   "an entry under a circuit with no witness",
			args:   []string{"-mutate", "-allow", idle, "./zero"},
			code:   exitError,
			stdout: []string{"== Idle\ngnarkspect: gnark v0.9.0, R1CS, 1 constraints, 1 public and 0 secret inputs: 0 unconstrained; no hints\n"},
			stderr: idle + `:3: Idle in example.org/target/zero has no finding free-hint-output: output 0 of hint "example.org/target/zero.half"; delete the line` + "\n",
		},
	})
}

// TestRunMutateJSONMarksGnarkHints runs -mutate with -gnark-hints and -json
// on a circuit where an output of one of gnark's own hints is free. The
// finding says so with "in_gnark": true (docs/hint-mutation.md, "JSON").
func TestRunMutateJSONMarksGnarkHints(t *testing.T) {
	if v := os.Getenv("GNARKSPECT_WANT_GNARK"); v != "" {
		t.Skipf("scripts/test-gnark-versions.sh runs the command on gnark %s itself", v)
	}
	dir := targetModule(t)
	mutationEntriesModule(t, dir)
	enter(t, dir)

	var stdout, stderr bytes.Buffer
	// A free hint output does not change the exit status.
	if code := run([]string{"-json", "-mutate", "-gnark-hints", "-circuit", "IsZero", "./zero"}, &stdout, &stderr); code != exitClean {
		t.Fatalf("exit status %d, want %d\nstdout:\n%s\nstderr:\n%s", code, exitClean, stdout.String(), stderr.String())
	}
	var doc struct {
		Packages []struct {
			Circuits []struct {
				Circuit   string `json:"circuit"`
				Mutations []struct {
					Findings []map[string]any `json:"findings"`
				} `json:"mutations"`
			} `json:"circuits"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil {
		t.Fatalf("%v\nstdout:\n%s", err, stdout.String())
	}
	if len(doc.Packages) != 1 || len(doc.Packages[0].Circuits) != 1 || len(doc.Packages[0].Circuits[0].Mutations) != 1 {
		t.Fatalf("the document is not of IsZero with one witness:\n%s", stdout.String())
	}
	const key = "free-hint-output:github.com/consensys/gnark/constraint/solver.InvZeroHint#0"
	findings := doc.Packages[0].Circuits[0].Mutations[0].Findings
	var got map[string]any
	for _, f := range findings {
		if f["key"] == key {
			got = f
		}
	}
	if got == nil {
		t.Fatalf("no finding has the key %s:\n%s", key, stdout.String())
	}
	if got["check"] != checkFreeHint || got["hint"] != "github.com/consensys/gnark/constraint/solver.InvZeroHint" || got["in_gnark"] != true {
		t.Errorf("the finding about gnark's hint is %v, want it with \"in_gnark\": true", got)
	}
}
