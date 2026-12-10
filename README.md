# gnarkspect

[![test](https://github.com/da1suk8/gnarkspect/actions/workflows/test.yml/badge.svg)](https://github.com/da1suk8/gnarkspect/actions/workflows/test.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/da1suk8/gnarkspect.svg)](https://pkg.go.dev/github.com/da1suk8/gnarkspect)

A static analyzer for [gnark](https://github.com/Consensys-Incorporated/gnark) constraint
systems. It walks a compiled constraint system and reports declared inputs that
appear in no constraint, and hint outputs that nothing reads.

gnark calls `CheckUnconstrainedWires()` after every compile and ships an option
to bypass it, but from v0.9.0 on the implementation is empty:

```go
// constraint/core.go
func (system *System) CheckUnconstrainedWires() error {
	// TODO @gbotrel
	return nil
}
```

**Status: early.** `gnarkspect.Analyze` runs two checks, on both R1CS (Groth16)
and SparseR1CS (PLONK):

- **Unconstrained inputs.** Declared inputs, public or secret, that appear in
  no constraint. For a public input under Groth16 this is a soundness defect:
  the verifier accepts any value for it. Under PLONK the verifier accepts only
  the value the proof was made with, but the circuit relates that value to
  nothing.
- **Unused hint outputs.** Values a hint computed that no constraint and no
  other hint reads. This is not a soundness defect in itself, but it is usually
  a constraint somebody meant to write.

It works on circuits in any Go module that pins gnark v0.9.0 to v0.16.5; the
circuit is compiled by that module's own gnark.

The input check is proposed upstream in
[Consensys-Incorporated/gnark#1827](https://github.com/Consensys-Incorporated/gnark/pull/1827),
a pull request that is not merged yet. gnarkspect follows its rules and is
stricter in two places, described under
[What counts as constrained](#what-counts-as-constrained). Apart from findings
that come from those two rules, an unconstrained input reported here is a
circuit that patch would refuse to compile. For hint outputs that patch logs a
warning with a count; gnarkspect says which hint and which output.

## Checking a circuit in another module

There are two ways, and both compile the circuit with the gnark its module
pins:

- [One command](#with-one-command), which changes nothing in the module. Use it
  for a first look, and to keep the check running in CI.
- [A test file](#with-a-test-file) kept in the module. Use it for a circuit
  the command does not compile the way the project does: with compile options,
  build tags, or a compile function of the project's own.

### With one command

```bash
cd /path/to/their/module                   # the directory that holds their go.mod

go run github.com/da1suk8/gnarkspect/cmd/gnarkspect@latest
```

The command goes through every package below the current directory. In each,
it finds the types that have a `Define(frontend.API) error` method, compiles
each from its zero value, and prints a report for it. A package without such a
type is passed over. The method is found as well when it is written with a
name the package has declared for the interface, as `Define(api API) error`
is after `type API = frontend.API`.

```
# example.org/zkapp/circuit
== Transfer
gnarkspect: gnark v0.14.0, R1CS, 3 constraints, 2 public and 4 secret inputs: 2 unconstrained; no hints
circuit/transfer.go:12: unconstrained-input: public input "Amount" (wire 2) appears in no constraint
circuit/merkle.go:9: unconstrained-input: secret input "Proof_Path_2" (wire 6) appears in no constraint
```

`#` names the package and `==` the circuit. The lines under them are described
in [What it prints](#what-it-prints); the line of an input starts with the file
and the line the input is declared at. To check less than the whole module,
name the packages, as for `go test`: `./circuit`, `./zk/...`.

Nothing in the module is written to: not `go.mod`, not `go.sum`, and no file is
added. The command writes the test file of the [next section](#with-a-test-file)
into a temporary directory and has the go command read it from there, together
with a copy of `go.mod` that has gnarkspect in it (`go test -overlay -modfile`).
It stops if adding gnarkspect would move the module's gnark.

The zero value is not always the circuit you run. A circuit with a slice of
inputs has to be sized first; gnark compiles the empty slice without complaint
and declares no input for it. That goes for a `[]frontend.Variable` and for a
slice of anything that has one in it, a `[]Leaf` or a `[][]frontend.Variable`.
The command reports an empty slice as an error instead of a report on the
wrong circuit:

```
# example.org/zkapp/merkle
== Merkle
error: Path: empty []frontend.Variable. gnark leaves an empty slice out of the circuit, so a report would not be about the circuit you run. Declare func GnarkspectCircuits() map[string]frontend.Circuit in a _test.go file of the package, and return the circuit from it with the slice sized.
```

Two slices are not reported. One is a slice under a field tagged `gnark:"-"`:
gnark leaves that field out of the circuit, sized or not. The other is a slice
that was made with no element, as `make([]frontend.Variable, 0)` is and the
nil slice of a zero value is not. That one is taken to be meant: gnark's own
placeholders for a proof and for a verifying key make their slices so when
the circuit that is proved has no commitment.

A `Define` that reads an element of the slice does not get that far: it fails
on the empty slice, and gnark's error does not name the slice. The report then
has a second `error:` line that does:

```
# example.org/zkapp/batch
== Batch
error: compile: parse circuit: runtime error: index out of range [0] with length 0
frontend.parseCircuit[...].func2
	compile.go:151
runtime.goPanicIndex
	panic.go:115
batch.(*Batch).Define
	batch.go:12
error: Leaves: empty []frontend.Variable. That may be why the compile failed. Declare func GnarkspectCircuits() map[string]frontend.Circuit in a _test.go file of the package, and return the circuit from it with the slice sized.
```

That function is where a module says, once, how its circuits are made; see
[Circuits that have to be set up](#circuits-that-have-to-be-set-up). For one
run, or in a module you would rather not add a file to, name the circuit with
`-circuit`, and the package it is in. `-circuit` takes a type name, or any Go
expression that gives a circuit inside that package:

```bash
go run github.com/da1suk8/gnarkspect/cmd/gnarkspect@latest -circuit 'NewMerkle(3)' ./merkle
```

The expression may give a pointer to the circuit or the circuit itself, and
either alone or with an error, so a function the package already has for
setting a circuit up can be called as it is. An error that is not nil is
reported as the reason the circuit could not be checked.

The expression can name other packages the way the package's own files do, as
in `-circuit 'NewMerkle(config.Default())'`: a name that one of those files, a
test file included, imports a package under stands for that package. A name
they do not settle is an error that says why: no file imports a package under
it, or two files import different ones. `-import` then says which package is
meant, with `-import rand=math/rand`, or with `-import math/bits` for the name
the package has itself. It has to be a package the module can already import,
the standard library included: gnarkspect adds nothing but itself to the copy
of `go.mod`.

| Flag | |
|---|---|
| `-circuit` | A type name (`Transfer`) or an expression (`'NewMerkle(3)'`, `'&Merkle{Path: make([]frontend.Variable, 3)}'`). May be repeated. Needs exactly one package, whose `GnarkspectCircuits` is then not called. Default: every type with a `Define` method, and what `GnarkspectCircuits` returns. |
| `-import` | `[name=]path`: the package a name stands for in a `-circuit` expression, for a name the files of the package do not settle. Without `name=` it is the name the package has. May be repeated. |
| `-builder` | `r1cs` (Groth16, the default) or `scs` (PLONK). |
| `-curve` | The curve whose scalar field the circuit is compiled over, as gnark-crypto names it: `bn254` (the default), `bls12-381`, `bw6-761`, and so on. |
| `-allow` | A file of findings to accept as they are, and of circuits to leave out. See [Accepting a finding](#accepting-a-finding) and [Leaving a circuit out](#leaving-a-circuit-out). |
| `-gnark-hints` | List the unused outputs of gnark's own hints as well. By default they are only counted; see [Unused hint outputs](#unused-hint-outputs). |
| `-each` | Print every finding on a line of its own. By default findings that belong together share a line; see [What it prints](#what-it-prints). |
| `-json` | Print one JSON document in place of the report. See [JSON output](#json-output). |

The exit status is 0 when no input is unconstrained, 1 when one is, and 2 when
a circuit could not be checked or the `-allow` file has an entry that matches
nothing. `go run` turns every failure into 1; install the command to get the
status itself, and a shorter line to type:

```bash
go install github.com/da1suk8/gnarkspect/cmd/gnarkspect@latest
```

```bash
gnarkspect
```

#### Circuits that have to be set up

A run without arguments goes through every package, and `-circuit` serves one
package at a time. So a circuit that cannot be compiled from its zero value is
written down in the package it is defined in: add a function named
`GnarkspectCircuits` to one of the package's `_test.go` files, and the command
calls it.

```go
// merkle/circuits_test.go
package merkle

import "github.com/consensys/gnark/frontend"

func GnarkspectCircuits() map[string]frontend.Circuit {
	return map[string]frontend.Circuit{
		"Merkle": NewMerkle(3),
	}
}
```

```bash
gnarkspect
```

```
# example.org/zkapp/circuit
== Transfer
gnarkspect: gnark v0.14.0, R1CS, 3 constraints, 2 public and 4 secret inputs: 2 unconstrained; no hints
circuit/transfer.go:12: unconstrained-input: public input "Amount" (wire 2) appears in no constraint
circuit/merkle.go:9: unconstrained-input: secret input "Proof_Path_2" (wire 6) appears in no constraint
# example.org/zkapp/merkle
== Merkle
gnarkspect: gnark v0.14.0, R1CS, 4 constraints, 1 public and 4 secret inputs: 0 unconstrained; no hints
gnarkspect: 2 circuits in 2 packages: 1 with unconstrained inputs, 0 with unused hint outputs, 0 could not be checked
```

- A key is the name its circuit is reported under, after `==`, and the name an
  [accepted finding](#accepting-a-finding) goes under. To check a circuit at
  two sizes, return it under two names: `"Merkle/3"`, `"Merkle/20"`. The
  circuits of a package are printed in the order of their names.
- The function returns only what the command cannot make itself. The other
  types of the package that have a `Define` method are still found, and
  compiled from their zero value. A type is no longer compiled from its zero
  value once the function returns a circuit of that type, or uses the type's
  name as a key.
- It is Go, in the package itself (`package merkle`, not `package merkle_test`).
  It can use what the package does not export, and return a circuit that is
  defined in a `_test.go` file.
- It needs nothing from gnarkspect, so the module does not have to require
  gnarkspect, and it is compiled every time the package's tests are: a
  constructor that changes breaks the build there, not the next check.

[`example/circuits_test.go`](example/circuits_test.go) is one such function.

#### Accepting a finding

Some findings are meant: an input that the contract calling the verifier binds,
for one. So that such a finding does not fail every run, copy its line from the
report into a file, under the `#` and `==` lines it was printed under:

```
// Amount is bound by the contract that calls the verifier.
# example.org/zkapp/circuit
== Transfer
circuit/transfer.go:12: unconstrained-input: public input "Amount" (wire 2) appears in no constraint
```

and name the file with `-allow`:

```bash
gnarkspect -allow gnarkspect.allow
```

```
# example.org/zkapp/circuit
== Transfer
gnarkspect: gnark v0.14.0, R1CS, 3 constraints, 2 public and 4 secret inputs: 1 unconstrained, 1 allowed; no hints
circuit/merkle.go:9: unconstrained-input: secret input "Proof_Path_2" (wire 6) appears in no constraint
```

- An accepted finding is counted in the summary and no longer listed, and it
  does not change the exit status.
- A finding is recognised by its check, the name in quotes and, for a hint, the
  output numbers. The file and line in front are not read, and can be left
  out; the rest of the line is not read either. Both move when the circuit
  changes, the wire ids with every edit. A reason can go after the name, or on
  a line of its own that starts with `//`. A whole report can be saved as the
  file: its summary, note and error lines are not read.
- A line about several inputs is copied like any other:

  ```
  circuit/merkle.go:9: unconstrained-input: 20 secret inputs "Proof_Path_*" (first at wire 6) appear in no constraint
  ```

  The `*` in the name stands for any index, so the entry accepts every input
  the line is about. How many there are is not read: the entry still holds
  when the path is sized to 32. To accept more or less than the line does,
  change the name. `"Rows_*_*"` in place of `"Rows_1_*"` accepts every row,
  and `"Proof_Path_3"` accepts one input; `-each` prints the line of each. A
  `*` stands for an index only where it is a whole part of the name, with a
  `_` or an end of the name on each side: `"Proof_Path_1*"` is taken as it is
  written.
- An entry that matches nothing is an error, with exit status 2. Left in the
  file, it would hide its finding the day that comes back:

  ```
  gnarkspect.allow:4: Transfer in example.org/zkapp/circuit has no finding unconstrained-input: "Amount"; delete the line
  ```

- Entries about a package the run does not check are not looked at, so one
  file serves a run on `./...` and a run on one package.

#### Leaving a circuit out

Some circuits are not there to be checked: one that a benchmark sizes and
runs, say, which then fails every run that starts from its zero value. In the
same file, a `skipped` line under the name of the circuit leaves it out:

```
# example.org/zkapp/batch
== Batch
skipped: sized by the benchmark that runs it
```

```bash
gnarkspect -allow gnarkspect.allow
```

```
# example.org/zkapp/batch
== Batch
skipped: sized by the benchmark that runs it
```

- The circuit is not compiled. The report names it and repeats the line, so a
  report that is saved as the file still leaves it out.
- What comes after `skipped: ` is a reason and is not read. `skipped` alone is
  enough.
- Like an accepted finding, the entry is an error once the package has no
  circuit of that name.
- A whole package is left out by naming the others on the command line.

#### In CI

One step of a GitHub Actions job, after the steps that check out the module
and set up Go:

```yaml
      - name: gnarkspect
        run: go run github.com/da1suk8/gnarkspect/cmd/gnarkspect@v0.10.1 -allow gnarkspect.allow
```

- Name a release, not `@latest`. A release that reports more would otherwise
  fail the job on a day the circuits did not change.
- The step fails when an input is unconstrained, when a circuit could not be
  checked, and when the allow file has an entry that matches nothing. `go run`
  exits with 1 for all three, and the report in the log says which it was. For
  the exit status itself, 1 or 2, install the command in the step and run it:

  ```yaml
        run: |
          go install github.com/da1suk8/gnarkspect/cmd/gnarkspect@v0.10.1
          gnarkspect -allow gnarkspect.allow
  ```

- `gnarkspect.allow` is a file of the repository: the findings that are
  [accepted](#accepting-a-finding) and the circuits that are
  [left out](#leaving-a-circuit-out). Leave `-allow` out as long as there are
  none.
- For a module that is not at the root of the repository, give the step a
  `working-directory`. The file names in the report start from there.

#### JSON output

`-json` prints one JSON document in place of the report, for a program to
read. This is [`example/`](example), with two of its circuits named to keep
the document short:

```bash
gnarkspect -json -circuit OneHintOutputUnused -circuit OneInputUnused .
```

```json
{
	"exit_status": 1,
	"summary": {
		"packages": 1,
		"circuits": 2,
		"with_unconstrained_inputs": 1,
		"with_unused_hint_outputs": 1,
		"not_checked": 0,
		"skipped": 0
	},
	"packages": [
		{
			"package": "github.com/da1suk8/gnarkspect/example",
			"circuits": [
				{
					"circuit": "OneHintOutputUnused",
					"gnark": "v0.10.0",
					"system": "R1CS",
					"constraints": 2,
					"public_inputs": 2,
					"secret_inputs": 0,
					"hints_checked": true,
					"hint_outputs": 2,
					"unused_in_gnark_hints": 0,
					"findings": [
						{
							"check": "unused-hint-output",
							"kind": "hint output",
							"name": "github.com/da1suk8/gnarkspect/example.divMod",
							"wire": 4,
							"output": 1,
							"key": "unused-hint-output:github.com/da1suk8/gnarkspect/example.divMod#1",
							"allowed": false
						}
					]
				},
				{
					"circuit": "OneInputUnused",
					"gnark": "v0.10.0",
					"system": "R1CS",
					"constraints": 2,
					"public_inputs": 2,
					"secret_inputs": 1,
					"hints_checked": true,
					"hint_outputs": 0,
					"unused_in_gnark_hints": 0,
					"findings": [
						{
							"check": "unconstrained-input",
							"kind": "public",
							"name": "Nonce",
							"wire": 2,
							"key": "unconstrained-input:Nonce",
							"allowed": false,
							"position": {
								"file": "circuit.go",
								"line": 37,
								"column": 2
							}
						}
					]
				}
			]
		}
	]
}
```

- `exit_status` is the status the command exits with, which means what it
  means without `-json`. It is in the document because `go run` makes every
  failure a 1.
- `summary` counts circuits, like the last line of the report.
- A circuit that was checked has the numbers of its summary line, and
  `findings`, a list that may be empty. `system` is `R1CS` or `SparseR1CS`.
  The `note:` line of a SparseR1CS report is not in the document; `system` and
  the `kind` of a finding say what it is about. When `hints_checked` is false,
  the hints could not be read and `hint_outputs` is 0.
- A circuit that could not be checked has `errors` in their place: the text of
  its `error:` lines. A circuit that was [left out](#leaving-a-circuit-out)
  has `"skipped": true`, and the `reason` if the file gives one. A package has
  `errors` of its own when its `GnarkspectCircuits` could not be used.
- A finding has its `check`; the `kind` of its wire, which is `public`,
  `secret` or `hint output`; the `name` of the input or of the hint function;
  the `wire`; and its `key`, which is what `Report.Allow` takes. A hint output
  has its `output` number as well. An input has the `position` it is declared
  at, with the file named from the current directory, and no `position` if
  that was not found; see [What it prints](#what-it-prints).
- An [accepted](#accepting-a-finding) finding is listed with `"allowed": true`.
- Each finding is listed on its own, under its own name: the inputs and the
  hint calls that the report puts on one line are not put together here. An
  entry of the allow file that stands for several inputs marks each of them
  `"allowed": true`. The unused outputs of gnark's own hints are counted in
  `unused_in_gnark_hints` and are listed only with `-gnark-hints`, each with
  `"in_gnark": true`.
- Entries of the allow file that match nothing are listed in
  `stale_allow_entries`, each with its `file`, `line` and `message`. They are
  printed on standard error as well, as without `-json`.
- A run that fails before it has anything to report prints no document. The
  reason is on standard error, and the exit status is 2.

What the command does not do yet:

- It looks for circuit types in a package's non-test files. A circuit defined
  in a `_test.go` file has to be returned by `GnarkspectCircuits` or named with
  `-circuit`.
- It turns Go workspaces off (`GOWORK=off`), because `-modfile` cannot be used
  inside one. A module that only builds inside its workspace needs the test
  file below.
- It compiles without build tags and with no `frontend.CompileOption` of the
  project's. The one option it passes is `frontend.IgnoreUnconstrainedInputs()`:
  a gnark that checks for unconstrained inputs itself would otherwise fail the
  compile and leave no system to report on. On v0.9.0 to v0.16.5 that option
  changes nothing.

### With a test file

gnarkspect is a library, and the command above only writes and runs a test that
calls it. The same test, added to the module by hand, can compile the circuit
exactly the way the project does and can stay there. It goes inside the module
for two reasons:

- The circuit is then compiled with exactly the gnark and the other dependency
  versions that module pins, including its `replace` directives, which Go
  ignores when the module is imported from another one.
- The test can reach circuits in `internal` packages, which code outside the
  module cannot import.

The steps below were run against a scratch module pinning gnark v0.14.0.
[`example/`](example) is a module pinning v0.10.0 where they are already done.

**1. Add gnarkspect to the module.**

```bash
cd /path/to/their/module                   # the directory that holds their go.mod

go list -m github.com/consensys/gnark      # note the version
go get github.com/da1suk8/gnarkspect
go list -m github.com/consensys/gnark      # must print the same version
```

This adds a `require` line to their `go.mod`. gnarkspect asks for gnark v0.9.0
and Go 1.19, which any module using a supported gnark already meets or exceeds,
so their gnark stays where it was. The second `go list` confirms it, and so
does every report (see below).

To use a local checkout of gnarkspect instead of a published version, point the
module at it before the `go get`:

```bash
go mod edit -replace github.com/da1suk8/gnarkspect=/path/to/gnarkspect
```

**2. Add one test file** next to the circuit, in the circuit's package, as
`gnarkspect_test.go`:

```go
package circuit // the package the circuit is in

import (
	"fmt"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/da1suk8/gnarkspect"
)

func TestGnarkspect(t *testing.T) {
	// Compile the way the project does: same field, same builder, same options,
	// plus IgnoreUnconstrainedInputs. A gnark that checks for unconstrained
	// inputs itself fails the compile without it and leaves nothing to report
	// on; on a gnark without that check the option changes nothing.
	ccs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &Transfer{},
		frontend.IgnoreUnconstrainedInputs())
	if err != nil {
		t.Fatal(err)
	}
	report, err := gnarkspect.Analyze(ccs)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Print(report)
	// Err is non-nil when an input is unconstrained. Unused hint outputs are
	// printed with the rest of the report but do not fail the test.
	if report.Err() != nil {
		t.Fail()
	}
}
```

To accept a finding in the test, name it by its key before looking at `Err`.
`Allow` returns the keys that matched nothing:

```go
	// Nonce is bound by the contract that calls the verifier.
	if stale := report.Allow("unconstrained-input:Nonce"); len(stale) > 0 {
		t.Errorf("allowed, but not reported: %v", stale)
	}
```

The key of an input is `unconstrained-input:<name>`, the key of a hint output
`unused-hint-output:<hint>#<output>`; `Finding.Key` returns it. A `*` in place
of an index stands for any index, as it does in a line of the report:
`unconstrained-input:Proof_Path_*` accepts every element of the path.

If the project has its own function that returns the compiled constraint
system, call that instead of `frontend.Compile`. A system the project wrote to
disk and reads back with `ReadFrom` works as well.

Pass the builder straight to `frontend.Compile`, as above. From gnark v0.13 on
`r1cs.NewBuilder` and `scs.NewBuilder` are generic, and storing one in a
variable or a struct field first does not compile.

**3. Run it.**

```bash
go test -run TestGnarkspect -v ./path/to/package
```

**4. Put the module back** when you are done:

```bash
git restore go.mod go.sum
rm path/to/package/gnarkspect_test.go
```

### What it prints

One summary line, then one line for each unconstrained input, then the unused
hint outputs. The command prints the same lines under a `# ` line that names
the package and a `== ` line that names the circuit:

```
gnarkspect: gnark v0.14.0, R1CS, 3 constraints, 2 public and 4 secret inputs: 2 unconstrained; no hints
unconstrained-input: public input "Amount" (wire 2) appears in no constraint
unconstrained-input: secret input "Proof_Path_2" (wire 6) appears in no constraint
```

- The summary names the gnark the test binary was built against. For a circuit
  compiled in the test, that is the gnark that compiled it. Check that it is
  the version the module pins.
- Each finding says whether the input is public or secret, and gives the name
  gnark recorded for it: the path of the field in the circuit struct joined
  with underscores (`Proof.Path[2]` is `Proof_Path_2`), or the name in the
  field's `gnark:"..."` tag if it has one.
- On SparseR1CS, which PLONK proves, a line follows the inputs when one of
  them is public. It says what that finding means there, which is not what it
  means under Groth16. It is not a finding and is not counted:

  ```
  note: for a public input, a PLONK verifier accepts only the value the proof was made with, but the circuit relates that value to nothing
  ```

  `report.Note()` returns the line, and nothing when the report has none.

- The summary ends with the hints: `no hints`, or how many wires hints write
  to and how many of those nothing reads. `hints not checked` means the system
  is not laid out the way gnark lays one out, so its hints could not be read;
  the inputs were still checked.
- `, 1 allowed` after either count is a finding that was
  [accepted](#accepting-a-finding). It is counted and not listed.
- A circuit with nothing to report prints the summary line alone.
- Inputs whose names differ only in an index share a line: the elements of an
  array, or one field of each element. The line gives their name with a `*`
  where the index is, and says how many they are:

  ```
  unconstrained-input: 3 secret inputs "Proof_Path_*" (first at wire 6) appear in no constraint
  ```

  The summary still counts inputs, not lines. Only an index that is not the
  same in all of them becomes a `*`: `"Rows_1_*"` is the second row, and says
  nothing about the first. The wire is that of the first input, and so is the
  place the command puts in front. An element of a name that is made of
  digits is taken to be an index, so the fields `Round_1` and `Round_2` share
  a line as well.

  A circuit that verifies another proof has such inputs by the hundred. One
  made with gnark's `std/recursion/plonk` (v0.14.0, a BN254 proof verified
  over BN254) has 1,440 unconstrained inputs under its verifying key, on 8
  lines. These are two of them:

  ```
  recplonk/rec.go:21: unconstrained-input: 8 secret inputs "VerifyingKey_Kzg_G2_*_P_X_A0_Limbs_*" (first at wire 101) appear in no constraint
  recplonk/rec.go:21: unconstrained-input: 352 secret inputs "VerifyingKey_Kzg_G2_*_Lines_1_*_R0_A0_Limbs_*" (first at wire 1173) appear in no constraint
  ```

  `-each` prints every finding on a line of its own; in a test, print each of
  `report.Findings`. `report.Lines()` returns the lines with the findings each
  is about. The error that `report.Err()` returns puts the same inputs
  together, as `Proof_Path_* (secret, 3 inputs, first at wire 6)`.
- The command starts the line of an input with the place the input is declared
  at, written the way a compiler writes one, so that an editor or a CI log
  leads there:

  ```
  circuit/merkle.go:9: unconstrained-input: secret input "Proof_Path_2" (wire 6) appears in no constraint
  ```

  The place is the line of the struct field, in a file named from the
  directory the command is run in. For a field of a struct inside the circuit
  it is the innermost field that is declared in a package of the run:
  `Proof_Path_2` is at `Path`, in the struct that `Proof` is. If that struct
  comes from another module, or from a package the run was not pointed at, it
  is at `Proof`, in the circuit's own struct. An input whose field was not
  found has its line without a place. A hint has none: a compiled system does
  not record where a hint was called from.
- A run of the command on more than one circuit ends with a line that counts
  them:

  ```
  gnarkspect: 6 circuits in 2 packages: 1 with unconstrained inputs, 0 with unused hint outputs, 1 could not be checked, 1 skipped
  ```

  A circuit that could not be checked is one with an `error:` line. The
  outputs of gnark's own hints and accepted findings are not counted here, and
  `, 1 skipped` is there only when a circuit was
  [left out](#leaving-a-circuit-out).

What an unconstrained public input means depends on the proof system:

- Under Groth16 the verifier accepts any value for it. There is one case
  where it does not: the input is committed, no constraint reads that
  commitment, and the circuit has a second commitment. gnark's verifier then
  checks the commitments together in a way that depends on the input, and
  rejects another value. As under PLONK, no constraint relates the input to
  anything.
- Under PLONK the verifier accepts only the value the proof was made with,
  because every public input enters the equation it checks. But no constraint
  relates that value to anything else in the circuit.

An unconstrained secret input cannot be forged by a verifier. In all three
cases the circuit does not say what its declaration says.
[docs/motivation.md](docs/motivation.md#2-the-bug-class-is-real-in-the-current-release)
has the reason for the difference.

A circuit that drops a value it took from a hint prints this (`example/`, on
gnark v0.10.0):

```
gnarkspect: gnark v0.10.0, R1CS, 2 constraints, 2 public and 0 secret inputs: 0 unconstrained; 2 hint outputs: 1 unused
unused-hint-output: output 1 of hint "github.com/da1suk8/gnarkspect/example.divMod" is read by no constraint and no other hint (wire 4)
```

Outputs are numbered from 0 in the order the hint returns them. A hint called
many times would repeat the same line, so calls that leave the same outputs
unused share one line, which says how many calls there are and where the first
one is. `-each` prints a line for each output of each call.

The unused outputs of gnark's own hints are counted in the summary and not
listed, because nothing in the circuit can be changed about them. A product in
a non-native field (`emulated.Field.Mul`, on gnark v0.14.0) prints one line:

```
gnarkspect: gnark v0.14.0, R1CS, 390 constraints, 0 public and 12 secret inputs: 0 unconstrained; 332 hint outputs: 0 unused, 4 unused in gnark's own hints
```

`-gnark-hints` lists them as well; in a test, print `report.Verbose()`. This
line is from ECDSA verification:

```
unused-hint-output: outputs 1, 2, 3, 4 of hint "github.com/consensys/gnark/std/math/emulated.mulHint" are read by no constraint and no other hint in 8 calls (first at wire 1639)
```

### What counts as constrained

The rules of upstream's `CheckUnconstrainedWires`:

- A term with a zero coefficient does not constrain its wire.
- A wire that is only read as the input of a hint is not constrained. A hint is
  computed by the solver; nothing enforces it.
- In R1CS, wire 0 holds the constant 1. It is not an input and is never
  reported. In SparseR1CS there is no such wire, and wire 0 is checked like any
  other input.

And two rules where gnarkspect is stricter than upstream. Each can add a
finding that upstream would not report, and never removes one.

- In an R1CS constraint `L ⋅ R == O`, a factor that is identically zero (it has
  no term with a non-zero coefficient) does not constrain the other factor.
  `L ⋅ 0 == O` only says that `O` is zero, so the wires of `L` are not counted.
  Upstream counts them. gnark's frontend is not known to emit such a
  constraint; the rule is there so that one would not hide an input.
- Under Groth16, an input the circuit only commits to (`Commit` of
  `frontend.Committer`) is constrained in one case: it is public, and a
  constraint reads the commitment, directly or through a later commitment that
  includes it. Upstream counts every wire a commitment includes. The other
  cases are reported:
  - A public input whose commitment no constraint reads. The verifier hashes
    the input into the commitment's value, but nothing depends on that value,
    and a proof verifies against any value of the input.
  - A secret input, whether or not a constraint reads the commitment. A wire
    that is in no constraint has no weight in the commitment, so the
    commitment, and a challenge the circuit takes from it, is the same
    whatever the input is.

  One constraint that mentions the input is enough to change either.
  `internal/evidence` shows each case with a proof, on every supported gnark.
  Under PLONK the builder writes a constraint for every committed wire, and
  the rules above are all there is.

This is a structural check. It does not ask whether the constraints that
mention a wire pin it to one value.

### Unused hint outputs

A hint is a Go function the prover runs outside the circuit. Nothing in a proof
enforces what it returns, so the circuit has to constrain every value it takes
from one. An output that nothing reads is a value the circuit asked for and
then dropped.

An output counts as read when one of these holds:

- A constraint mentions it, by the rules above.
- A Groth16 commitment includes it.
- Another hint takes it as input. A chain of hints is fine as long as something
  reads the end of it.

This is the rule upstream uses for its warning. What a finding means depends on
whose hint it is:

- **A hint in your own code.** Look at the call: usually a constraint is
  missing. `OneHintOutputUnused` in [`example/`](example) computes a quotient
  and a remainder and forgets the remainder.
- **A hint of gnark's own** (the name starts with `github.com/consensys/gnark/`).
  This is how the library is written, not something your circuit did, so the
  report counts these and lists them only on request. Circuits built from
  gnark's native gadgets gave no finding on v0.16.5; non-native arithmetic
  does. The line above is from ECDSA verification: `emulated.mulHint` returns
  remainder limbs that gnark ignores on purpose when it uses the hint for an
  equality check. The measurements are in
  [docs/gnark-constraint-api.md](docs/gnark-constraint-api.md#hints).

  One case is not told apart: a circuit that itself calls a hint function gnark
  exports (`solver.InvZeroHint`, for one) and drops what it returns. A compiled
  system does not record where a hint was called from, so that call is counted
  with gnark's own.

Because of the second case, `Report.Err()` is about inputs alone, and the test
above fails only on those. To fail on the outputs of your own hints as well,
fail on any finding in `report.Findings` whose `InGnark()` is false.

What this check does not cover:

- An output that is read is not thereby constrained enough. Deciding that is
  the harder problem `Analyze` leaves alone. The library has a prototype that
  goes after it one case at a time, `MutateHints`: it solves the system with a
  witness, replaces what one hint call returned, and reports a replacement
  that every constraint accepts. The command does not run it yet.
  [docs/hint-mutation.md](docs/hint-mutation.md) has what it was measured to
  find and not to find.
- Only hints made with `NewHint` are checked. gnark has other instructions the
  solver computes without a constraint of their own (lookup tables, and batch
  inversion from v0.15.0). Their outputs are not checked, and a hint
  output that only they read would be reported as unread.

## Supported gnark versions

| gnark | |
|---|---|
| v0.9.0 – v0.16.5 | Supported. Every release tag in the range is tested. |
| after v0.16.5 | Not released yet. gnark's `master` is tested once a week. A gnark that makes the input check itself, as [Consensys-Incorporated/gnark#1827](https://github.com/Consensys-Incorporated/gnark/pull/1827) does, was tried from that branch: the command still prints its report, because it compiles with `frontend.IgnoreUnconstrainedInputs()`. |
| v0.8.x | Not supported. gnark's own check is still implemented there: compile without `frontend.IgnoreUnconstrainedInputs()` and `frontend.Compile` fails on an input that appears in no constraint. Its rules are not the same as gnarkspect's in every case. |

Details, and why `go.mod` pins the oldest of these rather than the newest, are
in [docs/gnark-versions.md](docs/gnark-versions.md).

## Development

```bash
go test ./...                      # against the gnark in go.mod, the oldest supported
scripts/test-gnark-versions.sh     # the same tests and the command against every supported gnark, plus example/
```

CI runs both on every push, with one job for each gnark release. A second
workflow runs the script against gnark's `master` once a week
(`scripts/test-gnark-versions.sh master`), so that a change there shows before
it is in a release.

- [docs/motivation.md](docs/motivation.md) — why this project exists.
- [docs/gnark-constraint-api.md](docs/gnark-constraint-api.md) — notes on the
  gnark API the implementation is built on.
- [docs/gnark-versions.md](docs/gnark-versions.md) — what differs between gnark
  releases and how gnarkspect stays compatible with all of them.
- [docs/hint-mutation.md](docs/hint-mutation.md) — `MutateHints`, a prototype
  the library has and the command does not: what it finds, and what it misses.

## License

Apache-2.0. See [LICENSE](LICENSE).
