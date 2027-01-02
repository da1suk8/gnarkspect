package main

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// The lines a report has after its packages and before the line that counts
// its circuits: the checks that ran on no circuit of the run, and what a
// circuit without a finding has not been shown to be.
const (
	saidNoMutate = "gnarkspect: no circuit was checked for free hint outputs or free public outputs: no-mutate (the run has no -mutate)\n"
	saidNoOutput = "gnarkspect: no circuit was checked for free public outputs: no-output (the run has no -output)\n"
	saidNotSound = "gnarkspect: a circuit without a finding is not shown to be sound; what each check has shown: https://github.com/da1suk8/gnarkspect/blob/main/docs/checks.md#what-no-finding-says\n"
	// A run without -mutate has these two.
	plainRun = saidNoMutate + saidNotSound
	// The line of a circuit that -mutate has no witness for, and of one whose
	// witnesses could not be used.
	saidNoWitness = "gnarkspect: not checked for free hint outputs or free public outputs: no-witness (the package gives no witness for it)\n"
	saidNoUsable  = "gnarkspect: not checked for free hint outputs or free public outputs: witness-error (no witness of it could be used)\n"
)

// noIDs fails the test for each of the lines that has the id of a check: a
// line about a check that did not run names it in words, so that a program
// which looks for the id finds the findings of the check and not that line.
func noIDs(t *testing.T, lines []string) {
	t.Helper()
	for _, line := range lines {
		for _, id := range checks {
			if strings.Contains(line, id) {
				t.Errorf("a line that is not a finding has the id %s: %s", id, line)
			}
		}
	}
}

// The lines of a circuit about checks, by "package.Circuit", each less its
// "gnarkspect: " and joined with " | ", and the lines of the run with what
// follows them to the end of the report.
func checkLinesOf(t *testing.T, stdout string) (circuits map[string]string, tail string) {
	t.Helper()
	circuits = map[string]string{}
	var pkg, circuit string
	lines := strings.SplitAfter(stdout, "\n")
	for i, line := range lines {
		text := strings.TrimSuffix(line, "\n")
		switch {
		case strings.HasPrefix(text, "# "):
			pkg, circuit = strings.TrimPrefix(text, "# example.org/target/"), ""
		case strings.HasPrefix(text, "== "):
			circuit = pkg + "." + strings.TrimPrefix(text, "== ")
			circuits[circuit] = ""
		case strings.HasPrefix(text, "gnarkspect: not checked for "), strings.HasPrefix(text, "gnarkspect: checked in part for "):
			if circuit == "" {
				t.Errorf("a line about a circuit is under none: %s", text)
				continue
			}
			if circuits[circuit] != "" {
				circuits[circuit] += " | "
			}
			circuits[circuit] += strings.TrimPrefix(text, "gnarkspect: ")
			// It is the last of its circuit, but for another such line.
			if next := strings.Join(lines[i+1:], ""); next != "" && !strings.HasPrefix(next, "== ") && !strings.HasPrefix(next, "# ") &&
				!strings.HasPrefix(next, "gnarkspect: not checked for ") && !strings.HasPrefix(next, "gnarkspect: checked in part for ") &&
				!strings.HasPrefix(next, "gnarkspect: no circuit was checked for ") &&
				!strings.HasPrefix(next, "gnarkspect: a circuit without a finding") && !strings.HasPrefix(next, "note: ") {
				t.Errorf("a line about a circuit is not the last of its circuit: %s\nthen: %s", text, lines[i+1])
			}
		case strings.HasPrefix(text, "gnarkspect: no circuit was checked for "), strings.HasPrefix(text, "gnarkspect: a circuit without a finding"):
			if tail == "" {
				tail = strings.Join(lines[i:], "")
			}
		}
	}
	return circuits, tail
}

func TestRunCheckLines(t *testing.T) {
	if v := os.Getenv("GNARKSPECT_WANT_GNARK"); v != "" {
		t.Skipf("scripts/test-gnark-versions.sh runs the command on gnark %s itself", v)
	}
	dir := targetModule(t)
	checksModule(t, dir)
	files := t.TempDir()
	allow := filepath.Join(files, "allow.txt")
	write(t, allow, "# example.org/target/plain\n== Left\nskipped: not in this test\n")
	enter(t, dir)

	const (
		both       = "free hint outputs or free public outputs: "
		noWitness  = "not checked for " + both + "no-witness (the package gives no witness for it)"
		noUsable   = "not checked for " + both + "witness-error (no witness of it could be used)"
		noOutput   = "not checked for free public outputs: no-output (no name given with -output is a public input of it)"
		gnarksOwn  = "no-gnark-hints (the run saw only calls of gnark's own hints, which -gnark-hints replaces)"
		hintFailed = "undecided (a hint failed under every replacement)"
	)
	for _, tc := range []struct {
		name string
		args []string
		code int
		// The lines of each circuit of the report, and how the report ends
		// from the first line that is about the run.
		circuits map[string]string
		tail     string
	}{
		{
			// A circuit that did not compile, one with an empty slice and one
			// that is left out have their own lines, and none of these.
			name: "without -mutate",
			args: []string{"-allow", allow, "./plain"},
			code: exitError,
			circuits: map[string]string{
				"plain.Echo": "", "plain.Indexed": "", "plain.Left": "", "plain.Sized": "",
			},
			tail: plainRun + "gnarkspect: 4 circuits in 1 package: 0 with unconstrained inputs, 0 with unused hint outputs, 2 could not be checked, 1 skipped\n",
		},
		{
			// The run has no reason of its own: every circuit that has a
			// summary line says what did not run on it.
			name: "with -mutate and -output",
			args: []string{"-mutate", "-output", "Quotient", "-output", "In", "-output", "Flag", "-allow", allow, "./..."},
			code: exitError,
			circuits: map[string]string{
				"broken.Echo":  "not checked for " + both + "witnesses-failed (GnarkspectWitnesses of the package failed)",
				"div.Division": "",
				"div.Chain":    "not checked for free public outputs: " + hintFailed,
				// Two reasons, a line each.
				"div.Committed": "not checked for free hint outputs: calls-not-seen (its hint calls were made without the run seeing them) | " + noOutput,
				"div.Idle":      noWitness,
				"div.Named":     noUsable,
				"div.Never":     noUsable,
				"div.Nil":       "",
				"div.Square":    "",
				"div.Twice":     "checked in part for " + both + "witness-error (another witness of it could not be used)",
				"div.Zero":      "not checked for " + both + gnarksOwn,
				"plain.Echo":    noWitness,
				"plain.Indexed": "", "plain.Left": "", "plain.Sized": "",
			},
			tail: saidNotSound + "gnarkspect: 15 circuits in 3 packages: ",
		},
		{
			// Without -output the reason is the run's, and is not said again
			// under the circuits that were solved. Idle has another.
			name: "with -mutate alone",
			args: []string{"-mutate", "-circuit", "Division", "-circuit", "Idle", "-circuit", "Square", "./div"},
			code: exitClean,
			circuits: map[string]string{
				"div.Division": "", "div.Idle": noWitness, "div.Square": "",
			},
			tail: saidNoOutput + saidNotSound + "gnarkspect: 3 circuits in 1 package: ",
		},
		{
			// One circuit: no line counts it, and the report ends with what
			// a circuit without a finding is not.
			name:     "one circuit on which every check ran",
			args:     []string{"-mutate", "-gnark-hints", "-output", "Flag", "-circuit", "Zero", "./div"},
			code:     exitClean,
			circuits: map[string]string{"div.Zero": ""},
			tail:     saidNotSound,
		},
		{
			// No circuit of the run has a summary line: nothing was checked,
			// and the report has no line about checks.
			name:     "one circuit that could not be checked",
			args:     []string{"-circuit", "Sized", "./plain"},
			code:     exitError,
			circuits: map[string]string{"plain.Sized": ""},
		},
		{
			name:     "circuits that could not be checked and one left out",
			args:     []string{"-allow", allow, "-circuit", "Sized", "-circuit", "Indexed", "-circuit", "Left", "./plain"},
			code:     exitError,
			circuits: map[string]string{"plain.Indexed": "", "plain.Left": "", "plain.Sized": ""},
		},
		{
			name: "with -mutate-runs",
			args: []string{"-mutate", "-mutate-runs", "5", "-output", "Quotient", "-circuit", "Division", "-circuit", "Chain", "-circuit", "Zero", "./div"},
			code: exitClean,
			circuits: map[string]string{
				"div.Division": "not checked for free public outputs: mutate-runs (-mutate-runs was reached before a replacement that moves a public input)",
				"div.Chain":    "not checked for free hint outputs: " + hintFailed + " | " + noOutput,
				"div.Zero":     "not checked for free hint outputs: " + gnarksOwn + " | " + noOutput,
			},
			tail: saidNotSound + "gnarkspect: 3 circuits in 1 package: ",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if code := run(tc.args, &stdout, &stderr); code != tc.code {
				t.Errorf("exit status %d, want %d", code, tc.code)
			}
			circuits, tail := checkLinesOf(t, stdout.String())
			var own []string
			for _, line := range strings.Split(stdout.String(), "\n") {
				if strings.HasPrefix(line, "gnarkspect: ") {
					own = append(own, line)
				}
			}
			noIDs(t, own)
			if !reflect.DeepEqual(circuits, tc.circuits) {
				for name, want := range tc.circuits {
					if got, ok := circuits[name]; !ok || got != want {
						t.Errorf("%s:\n got %s\nwant %s", name, got, want)
					}
				}
				for name := range circuits {
					if _, ok := tc.circuits[name]; !ok {
						t.Errorf("%s is in the report and was not expected", name)
					}
				}
			}
			// A tail that does not end a line is cut inside the line that
			// counts the circuits, which is then the last.
			lines := strings.Count(tc.tail, "\n")
			if tc.tail != "" && !strings.HasSuffix(tc.tail, "\n") {
				lines++
			}
			if !strings.HasPrefix(tail, tc.tail) || strings.Count(tail, "\n") != lines {
				t.Errorf("the report ends with\n%s\nwant it to end with\n%s", tail, tc.tail)
			}
			// The run is said once, and not at all when nothing was checked.
			want := 1
			if tc.tail == "" {
				want = 0
				if strings.Contains(stdout.String(), "checked for ") {
					t.Errorf("the report has a line about checks, and no circuit of it was checked")
				}
			}
			if n := strings.Count(stdout.String(), "is not shown to be sound"); n != want {
				t.Errorf("the line about a circuit without a finding is there %d times, want %d", n, want)
			}
			if t.Failed() {
				t.Logf("stdout:\n%s\nstderr:\n%s", stdout.String(), stderr.String())
			}
		})
	}

	t.Run("a run that ends because a generated test did not run", func(t *testing.T) {
		// The test file of unbuilt does not compile, so its generated test
		// does not run: the run ends with exit status 2 and without the line
		// that counts. Echo of plain was checked, and the report still says
		// what no circuit was checked for.
		write(t, filepath.Join(dir, "unbuilt", "unbuilt.go"), `package unbuilt

import "github.com/consensys/gnark/frontend"

type Square struct {
	X frontend.Variable
	Y frontend.Variable `+"`gnark:\",public\"`"+`
}

func (c *Square) Define(api frontend.API) error {
	api.AssertIsEqual(api.Mul(c.X, c.X), c.Y)
	return nil
}
`)
		write(t, filepath.Join(dir, "unbuilt", "unbuilt_test.go"), "package unbuilt\n\nvar _ = undefined\n")
		var stdout, stderr bytes.Buffer
		if code := run([]string{"./plain", "./unbuilt"}, &stdout, &stderr); code != exitError {
			t.Errorf("exit status %d, want %d", code, exitError)
		}
		// Apart from the lines about the packages the run was not given.
		report := apartFromNotGiven(t, stdout.String())
		stdout.Reset()
		stdout.WriteString(report)
		if want := "# example.org/target/unbuilt\nerror: the generated test did not run\n" + plainRun; !strings.HasSuffix(stdout.String(), want) {
			t.Errorf("the report does not end with\n%s", want)
		}
		if !strings.Contains(stdout.String(), "== Echo\ngnarkspect: gnark ") || !strings.Contains(stderr.String(), "gnarkspect: go test: ") {
			t.Errorf("Echo was not checked, or the run did not end with the error of go test")
		}
		if t.Failed() {
			t.Logf("stdout:\n%s\nstderr:\n%s", stdout.String(), stderr.String())
		}
	})

	t.Run("the report is its own allow file", func(t *testing.T) {
		args := []string{"-mutate", "-mutate-runs", "5", "-output", "Quotient", "-circuit", "Division", "-circuit", "Chain", "-circuit", "Zero", "./div"}
		var report, stdout, stderr bytes.Buffer
		if code := run(args, &report, &stderr); code != exitClean {
			t.Fatalf("exit status %d, want %d\nstderr:\n%s", code, exitClean, stderr.String())
		}
		saved := filepath.Join(files, "report.txt")
		write(t, saved, report.String())
		stderr.Reset()
		if code := run(append([]string{"-allow", saved}, args...), &stdout, &stderr); code != exitClean || stderr.Len() != 0 {
			t.Errorf("exit status %d, want %d, and nothing on stderr\nstdout:\n%s\nstderr:\n%s", code, exitClean, stdout.String(), stderr.String())
		}
		if stdout.String() != report.String() {
			t.Errorf("with the report as the allow file the report is\n%s\nwant it as it was\n%s", stdout.String(), report.String())
		}
	})
}

func TestCheckLines(t *testing.T) {
	read := &reportResult{HintsChecked: true}
	solved := func(m mutationResult) []*mutationResult { return []*mutationResult{&m} }
	for _, tc := range []struct {
		name            string
		circuit         circuitResult
		mutate          bool
		outputs         int
		witnessesFailed bool
		want            []string
	}{
		{
			// Without -mutate the reason is the run's, and a circuit that
			// was checked has nothing of its own to say.
			name:    "a run without -mutate",
			circuit: circuitResult{Report: read},
		},
		{
			name:    "left out by the allow file",
			circuit: circuitResult{Skipped: true},
			mutate:  true, outputs: 1,
		},
		{
			name:    "not compiled",
			circuit: circuitResult{Errors: []string{"compile: ..."}, Stopped: reasonCompile},
			mutate:  true, outputs: 1,
		},
		{
			// The one reason a check on the compiled system has.
			name:    "hints that could not be read",
			circuit: circuitResult{Report: &reportResult{}},
			want: []string{
				"gnarkspect: not checked for unused hint outputs: hints-not-read (the hints of the system could not be read)",
			},
		},
		{
			name:    "no witness",
			circuit: circuitResult{Report: read},
			mutate:  true, outputs: 1,
			want: []string{
				"gnarkspect: not checked for free hint outputs or free public outputs: no-witness (the package gives no witness for it)",
			},
		},
		{
			// Without -output the run has a reason for the check that moves
			// a public input. A circuit without a witness has another, and
			// says it.
			name:    "no witness in a run without -output",
			circuit: circuitResult{Report: read},
			mutate:  true,
			want: []string{
				"gnarkspect: not checked for free hint outputs or free public outputs: no-witness (the package gives no witness for it)",
			},
		},
		{
			// The reason of the run is not said again under a circuit.
			name:    "solved in a run without -output",
			circuit: circuitResult{Report: read, Mutations: solved(mutationResult{Calls: 1, Mutations: 5, Tried: 5})},
			mutate:  true,
		},
		{
			name:    "solved, and no name of -output is an input of it",
			circuit: circuitResult{Report: read, Mutations: solved(mutationResult{Calls: 1, Mutations: 5, Tried: 5})},
			mutate:  true, outputs: 1,
			want: []string{
				"gnarkspect: not checked for free public outputs: no-output (no name given with -output is a public input of it)",
			},
		},
		{
			name:            "GnarkspectWitnesses failed",
			circuit:         circuitResult{Report: read},
			mutate:          true,
			outputs:         1,
			witnessesFailed: true,
			want: []string{
				"gnarkspect: not checked for free hint outputs or free public outputs: witnesses-failed (GnarkspectWitnesses of the package failed)",
			},
		},
		{
			// Two reasons: a line each, in the order of the checks.
			name:    "calls that were not seen, and no output",
			circuit: circuitResult{Report: read, Mutations: solved(mutationResult{Unseen: 1})},
			mutate:  true, outputs: 1,
			want: []string{
				"gnarkspect: not checked for free hint outputs: calls-not-seen (its hint calls were made without the run seeing them)",
				"gnarkspect: not checked for free public outputs: no-output (no name given with -output is a public input of it)",
			},
		},
		{
			name: "the limit reached before a public input was moved",
			circuit: circuitResult{Report: read, Mutations: solved(mutationResult{
				Calls: 1, Outputs: []string{"Quotient"}, Mutations: 71, Tried: 5, PublicMutations: 54,
			})},
			mutate: true, outputs: 1,
			want: []string{
				"gnarkspect: not checked for free public outputs: mutate-runs (-mutate-runs was reached before a replacement that moves a public input)",
			},
		},
		{
			name:    "nothing to replace with",
			circuit: circuitResult{Report: read, Mutations: solved(mutationResult{Calls: 1, Outputs: []string{"Quotient"}})},
			mutate:  true, outputs: 1,
			want: []string{
				"gnarkspect: not checked for free hint outputs or free public outputs: nothing-to-try (the library had no replacement to try)",
			},
		},
		{
			// A check that ran with one witness and not with another.
			name: "one witness of two",
			circuit: circuitResult{Report: read, Mutations: []*mutationResult{
				{Calls: 1, Outputs: []string{"Quotient"}, Mutations: 71, Tried: 71, PublicMutations: 54, PublicTried: 54},
				{Error: "the witness is nil"},
			}},
			mutate: true, outputs: 1,
			want: []string{
				"gnarkspect: checked in part for free hint outputs or free public outputs: witness-error (another witness of it could not be used)",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := tc.circuit.checkLines(tc.mutate, tc.witnessesFailed, runChecks(tc.mutate, tc.outputs))
			noIDs(t, got)
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(tc.want, "\n"))
			}
		})
	}

	// What a report says once, after its packages.
	for _, tc := range []struct {
		name    string
		mutate  bool
		outputs int
		want    string
	}{
		{name: "without -mutate", want: plainRun},
		{name: "with -mutate and no -output", mutate: true, want: saidNoOutput + saidNotSound},
		{name: "with -mutate and -output", mutate: true, outputs: 2, want: saidNotSound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lines := runLines(tc.mutate, tc.outputs)
			noIDs(t, lines)
			if got := strings.Join(lines, "\n") + "\n"; got != tc.want {
				t.Errorf("got\n%s\nwant\n%s", got, tc.want)
			}
		})
	}

	// Every reason a circuit that has a summary line can have for a check
	// has words: the reasons of a circuit without one are in its own lines.
	for _, reason := range []string{
		reasonHintsNotRead, reasonWitnessesFailed, reasonNoWitness, reasonWitnessError, reasonNoOutput,
		reasonNoGnarkHints, reasonCallsNotSeen, reasonUndecided, reasonMutateRuns, reasonNothingToTry,
	} {
		if reasonSaid[reason] == "" {
			t.Errorf("the reason %s has no words", reason)
		}
	}
}
