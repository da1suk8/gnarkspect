# The command

`gnarkspect` checks every circuit of a Go module with one command, and changes
nothing in the module. The first run, the report it prints and the exit status
are in the [README](../README.md#with-one-command), and so is the step for
[CI](../README.md#in-ci). This is the rest.

## When the zero value is not the circuit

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

## Flags

| Flag | |
|---|---|
| `-circuit` | A type name (`Transfer`) or an expression (`'NewMerkle(3)'`, `'&Merkle{Path: make([]frontend.Variable, 3)}'`). May be repeated. Needs exactly one package, whose `GnarkspectCircuits` is then not called. Default: every type that is not generic and has its `Define` method in a non-test file, and what `GnarkspectCircuits` returns. |
| `-import` | `[name=]path`: the package a name stands for in a `-circuit` expression, for a name the files of the package do not settle. Without `name=` it is the name the package has. May be repeated. |
| `-builder` | `r1cs` (Groth16, the default) or `scs` (PLONK). |
| `-curve` | The curve whose scalar field the circuit is compiled over, as gnark-crypto names it: `bn254` (the default), `bls12-381`, `bw6-761`, and so on. |
| `-allow` | A file of findings to accept as they are, of circuits to leave out, and of types that are passed over on purpose. See [Accepting a finding](#accepting-a-finding), [Leaving a circuit out](#leaving-a-circuit-out) and [A type that is not there to be checked](#a-type-that-is-not-there-to-be-checked). |
| `-gnark-hints` | List the unused outputs of gnark's own hints as well. By default they are only counted; see [Unused hint outputs](checks.md#unused-hint-outputs). With `-mutate`, replace what gnark's own hints return too. |
| `-each` | Print every finding on a line of its own. By default findings that belong together share a line; see [What it prints](report.md). |
| `-json` | Print one JSON document in place of the report. See [JSON output](#json-output). |
| `-mutate` | Solve each circuit the module gives a witness for, in a function named `GnarkspectWitnesses`, and replace what its hints return: a replacement every constraint accepts is reported. A prototype; see [From the command](hint-mutation.md#from-the-command). |
| `-output` | With `-mutate`: the name of a public input that is a result of its circuit, to be moved together with the hints. A finding about one makes the exit status 1. May be repeated. |
| `-mutate-runs` | With `-mutate`: how many replacements to try for one witness at most. Default: 1000. |

## Circuits that have to be set up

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
gnarkspect: no circuit was checked for free hint outputs or free public outputs: no-mutate (the run has no -mutate)
gnarkspect: a circuit without a finding is not shown to be sound; what each check has shown: https://github.com/da1suk8/gnarkspect/blob/main/docs/checks.md#what-no-finding-says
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
- It is also where a type the command makes no circuit of gets one: a type
  whose `Define` is in a `_test.go` file, and a generic type, which the
  function returns instantiated, as `&Outer[Params]{}`. A run names such a
  type as [passed over](report.md#types-that-were-passed-over) until the
  function returns a circuit of it or uses its name as a key, or the allow
  file says that the type is
  [not there to be checked](#a-type-that-is-not-there-to-be-checked).

[`example/circuits_test.go`](../example/circuits_test.go) is one such function.

## Accepting a finding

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
gnarkspect: no circuit was checked for free hint outputs or free public outputs: no-mutate (the run has no -mutate)
gnarkspect: a circuit without a finding is not shown to be sound; what each check has shown: https://github.com/da1suk8/gnarkspect/blob/main/docs/checks.md#what-no-finding-says
```

- An accepted finding is counted in the summary and no longer listed, and it
  does not change the exit status.
- A finding is recognised by its check, the name in quotes and, for a hint, the
  output numbers. The file and line in front are not read, and can be left
  out; the rest of the line is not read either. Both move when the circuit
  changes, the wire ids with every edit. A reason can go after the name, or on
  a line of its own that starts with `//`. A whole report can be saved as the
  file: its summary, note and error lines are not read, and neither is any
  other line of it that starts with `gnarkspect: `.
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
- What `-mutate` finds is accepted the same way, by a line copied from the
  report. What is read of such a line, and what an entry then stands for, is
  in [hint-mutation.md](hint-mutation.md#accepting-a-finding).

## Leaving a circuit out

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

## A type that is not there to be checked

A run names the types it
[passed over](report.md#types-that-were-passed-over): the ones that have a
`Define` method and that it made no circuit of.

```
note: 2 types that have a Define method were passed over, and no line of the report is about them. To have one checked, return a circuit of it from GnarkspectCircuits, in a _test.go file of its package, or give -circuit an expression for it.
note: example.org/zkapp/merkle: Define is in a _test.go file: pathCircuit (merkle/path_test.go:14), rootCircuit (merkle/root_test.go:40)
```

Some of them are not circuits to check: one that a test wraps a gadget in,
say, to run it. In the same file, a `passed over` line under the `#` line of
the package says so, with the name of the type as the report writes it:

```
# example.org/zkapp/merkle
passed over: pathCircuit (merkle/path_test.go:14)
passed over: rootCircuit: wraps Root for the tests of Root
```

```bash
gnarkspect -allow gnarkspect.allow
```

- The run no longer names the type. The first `note:` line counts the types
  that are left, a package and a reason with none left has no line, and when
  no type is left the report has none of these lines.
- One line is about one type. What is read is its name, up to the first
  character that cannot be part of a Go name. The rest of the line is not
  read: the place the report gives in brackets, which moves when the file
  changes, or a reason after a `:`.
- The line is about the package it is under, by its `#` line. It needs no
  `==` line, and after one it is about the package all the same.
- The entry stands for every type of that name that the run names under the
  package: the type of the package itself, and the one of its external test
  package if that has a type of the same name.
- A report prints no `passed over` line, and its `note:` lines are not read.
  So a report that is saved as the file accepts none of these types: a type
  is accepted by a line that someone wrote for it.
- Like an accepted finding, the entry is an error, with exit status 2, once
  the run passes over no type of that name in the package: the type is gone,
  it is compiled from its zero value now, or `GnarkspectCircuits` accounts
  for it. Left in the file, the entry would keep the run silent the day a
  type of that name is passed over again:

  ```
  gnarkspect.allow:3: example.org/zkapp/merkle has no type rootCircuit that the run passes over; delete the line
  ```

- Four entries are not judged: one about a package the run does not check;
  any of them in a run with `-circuit`, which names no type as passed over;
  one about a type that may be accounted for by a `GnarkspectCircuits`
  that did not return, which the run does not name either; and one that
  names no type the run found in a package with a file that does not parse.
  The run [reads past such a file](report.md#types-that-were-passed-over)
  without a word and names none of its types, so the type may be there, and
  an entry about a type that is gone stays in the file until the file
  parses again. An entry about a type the run did find is judged: a file of
  the package cannot declare that name again. The package and its external
  test package declare their types apart, so a type found in one does not
  answer for a file of the other that does not parse.
- A run that finds no circuit to check has no report, and says which
  entries of the file match nothing under its error, on standard error:
  these, and every entry about a circuit of a package of the run, which has
  none. A run in
  which a generated test did not run (`error: the generated test did not
  run`) ends with the go command's errors and says nothing about any entry
  of the file, of this kind or another.
- `skipped` is not the line for such a type. It leaves out a circuit that
  has a `==` line in the report, and one that names a type that was passed
  over is an entry that matches nothing. Its error says what to write,
  unless the file has that line already:

  ```
  gnarkspect.allow:3: example.org/zkapp/merkle has no circuit pathCircuit; delete the line. pathCircuit is a type the run passes over, and not a circuit of the report: the line that says it is not there to be checked is "passed over: pathCircuit", under the "# " line of its package
  ```

- The entry changes nothing about the circuits that are checked, and the
  exit status is what their findings make it. With `-json` the type is still
  in `passed_over`, with `"allowed": true`.

## JSON output

`-json` prints one JSON document in place of the report, for a program to
read. This is [`example/`](../example), with two of its circuits named to keep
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
					"checks": [
						{
							"check": "unconstrained-input",
							"status": "ran"
						},
						{
							"check": "unused-hint-output",
							"status": "ran"
						},
						{
							"check": "free-hint-output",
							"status": "not-run",
							"reason": "no-mutate"
						},
						{
							"check": "free-public-output",
							"status": "not-run",
							"reason": "no-mutate"
						}
					],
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
							"allowed": false,
							"call_sites": [
								{
									"file": "circuit.go",
									"line": 67,
									"column": 29
								},
								{
									"file": "circuit.go",
									"line": 94,
									"column": 29
								}
							]
						}
					]
				},
				{
					"circuit": "OneInputUnused",
					"checks": [
						{
							"check": "unconstrained-input",
							"status": "ran"
						},
						{
							"check": "unused-hint-output",
							"status": "ran"
						},
						{
							"check": "free-hint-output",
							"status": "not-run",
							"reason": "no-mutate"
						},
						{
							"check": "free-public-output",
							"status": "not-run",
							"reason": "no-mutate"
						}
					],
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
- Every circuit has `checks`, which says of each check whether it ran on the
  circuit, and why not when it did not; see
  [Which checks ran](#which-checks-ran). A check that did not run has no
  finding, and that says nothing about the circuit.
- A circuit that was checked has the numbers of its summary line, and
  `findings`, a list that may be empty. `system` is `R1CS` or `SparseR1CS`.
  The `note:` line of a SparseR1CS report is not in the document; `system` and
  the `kind` of a finding say what it is about. When `hints_checked` is false,
  the hints could not be read and `hint_outputs` is 0.
- A circuit that could not be checked has `errors` in their place: the text of
  its `error:` lines. A circuit that was [left out](#leaving-a-circuit-out)
  has `"skipped": true`, and the `reason` if the file gives one. A package has
  `errors` of its own when its `GnarkspectCircuits` could not be used, and
  when the go command [could not load it](#a-package-that-does-not-load).
- A finding has its `check`; the `kind` of its wire, which is `public`,
  `secret` or `hint output`; the `name` of the input or of the hint function;
  the `wire`; and its `key`, which is what `Report.Allow` takes. A hint output
  has its `output` number as well. An input has the `position` it is declared
  at, with the file named from the current directory, and no `position` if
  that was not found; see [What it prints](report.md). A hint output has
  `call_sites`, where the source passes the hint to `NewHint`, each written
  like a `position`, and no `call_sites` if none was found. They are where to
  look: which of them the finding is about is not known, and it may be a
  call the source does not show.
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
- With `-mutate`, a circuit that has a witness has `mutations` as well, and
  `summary` has `mutation`; see [hint-mutation.md](hint-mutation.md#json).
  Each witness that could be used says there, hint by hint, how many calls
  and outputs the replacements reached and what they left out, and why.
- `passed_over` lists the types that were passed over, which have a
  `Define` method and no circuit in the run; see
  [Types that were passed over](report.md#types-that-were-passed-over). Each
  has its `package`, its `type`, the `reason`, which is `test-file`, `generic`
  or `external-test-package`, whether it is `allowed`, and the `position` it
  is declared at, written like that of an input. `"allowed": true` is a type
  that the allow file says is
  [not there to be checked](#a-type-that-is-not-there-to-be-checked): the
  text report has no line about it, and the document still lists it. The
  list is not there when no type was passed over, and `summary` does not
  count it:

  ```json
  	"passed_over": [
  		{
  			"package": "example.org/zkapp/merkle",
  			"type": "pathCircuit",
  			"reason": "test-file",
  			"allowed": false,
  			"position": {
  				"file": "merkle/path_test.go",
  				"line": 14,
  				"column": 6
  			}
  		}
  	]
  ```
- A run that fails before it has anything to report prints no document. The
  reason is on standard error, and the exit status is 2.

### Which checks ran

A report without a finding reads the same whether a check found nothing or
never ran. So that a program does not take the one for the other, every
circuit of the document has `checks`, under its name: one entry for each
check there is, always the same four in the same order. This is
`OneHintOutputUnused` of [`example/`](../example) in a run with
`-mutate -output Quotient`. The package gives a witness for it, and it has no
public input named `Quotient`:

```json
"circuit": "OneHintOutputUnused",
"checks": [
	{
		"check": "unconstrained-input",
		"status": "ran"
	},
	{
		"check": "unused-hint-output",
		"status": "ran"
	},
	{
		"check": "free-hint-output",
		"status": "ran"
	},
	{
		"check": "free-public-output",
		"status": "not-run",
		"reason": "no-output"
	}
],
```

- `check` is what a finding has as its `check`: the two checks of the
  compiled system, then the two of [`-mutate`](hint-mutation.md#from-the-command).
  The last two are there in a run without `-mutate` as well, as checks that
  did not run.
- `status` is `ran`, `not-run` or `ran-in-part`. `reason` says why the check
  did not run, or ran in part, and is not there for `ran`. An entry has one
  reason: the first that stopped the check.
- `ran` is said of the check, not of the circuit: it does not say that the
  circuit is sound. [What no finding says](checks.md#what-no-finding-says)
  has what each check has shown when it ran and found nothing.
- For the two checks of `-mutate`, `ran` says that at least one replacement
  of that check was tried and that the constraints accepted or rejected it.
  It does not say how many were tried, of which hints, with which of the
  witnesses or for which of the inputs named with `-output`. The numbers of
  each witness are in [`mutations`](hint-mutation.md#json), and those of
  each hint under it, with what was not tried of the hint and why, in
  [`hints`](hint-mutation.md#how-far-it-went-in-each-hint). A circuit that calls no hint has
  `ran` too, once it was solved with a witness: there is nothing to replace
  in it, as it has no hint output for nothing to read.
- `ran-in-part` is of the two checks of `-mutate`: the check ran with one
  witness of the circuit, and another witness could not be used.
- A package that has `errors` and no circuits has no `checks`: which circuits
  it has is not known.

A circuit with no compiled system to check has the same reason in all four
entries, and the text in its `errors`:

| `reason` | |
|---|---|
| `skipped` | The allow file [leaves the circuit out](#leaving-a-circuit-out). It has no `errors`. |
| `no-circuit` | There was no circuit to compile: the `-circuit` expression or `GnarkspectCircuits` gave nil, an error or a panic. |
| `compile-failed` | gnark did not compile the circuit. |
| `empty-slice` | The circuit compiled with an [empty slice](#when-the-zero-value-is-not-the-circuit) left out of it, so the system is not that of the circuit that is run. |
| `not-analyzed` | The library could not read the compiled system. No system that gnark compiles is known to end here. |

`unconstrained-input` has no other reason: it runs on every system that is
read. `unused-hint-output` has one:

| `reason` | |
|---|---|
| `hints-not-read` | The system is not laid out the way gnark lays one out, so its hints could not be read. The summary line of the report says `hints not checked`, and `hints_checked` is false. |

The two checks of `-mutate` have these, looked at in this order:

| `reason` | |
|---|---|
| `no-mutate` | The run has no `-mutate`. |
| `witnesses-failed` | The `GnarkspectWitnesses` of the package panicked, and no circuit of the package was solved. The `errors` of the package have the text. |
| `no-witness` | The package gives no witness for the circuit: it has no `GnarkspectWitnesses`, or the function has no key of the circuit's name. |
| `witness-error` | No witness of the circuit could be used, or the function has the circuit's name with no witness under it. The text is the `error` of each witness in `mutations`. With `ran-in-part`: one witness could be used and another not. |
| `no-output` | Of `free-public-output` alone: no name given with `-output` is a public input of the circuit. A run without `-output` has it for every circuit that was solved. |
| `hints-not-read` | The solver made no hint call that the run saw, and the hints of the system could not be read, so whether it has one is not known. |
| `undecided` | Replacements were tried, and under every one a hint failed or the solver made no call with the inputs it is about, so that the constraints did not decide it. For `free-public-output` those are the replacements that move the public input: an input that the hint itself takes cannot be moved along with what the hint returns. `hints` in `mutations` says which of the two it was, hint by hint ([`hint-failed`, `call-not-made`](hint-mutation.md#how-far-it-went-in-each-hint)). |
| `no-gnark-hints` | Every hint call the run saw is of a hint of gnark's own. Those are left as they are without `-gnark-hints`, so nothing was replaced. |
| `calls-not-seen` | Every hint call of the circuit was made without the run seeing it; `hint_calls_not_seen` counts them. |
| `mutate-runs` | Of `free-public-output` alone: the run reached `-mutate-runs` before the first replacement that moves a public input. Those are tried after the ones that keep the witness as it is. |
| `nothing-to-try` | The library had no replacement for what the hints of the circuit returned. No circuit is known to end here. |

Where one witness of a circuit could be used and another could not, the
entry is what the witnesses that could be used make it: `ran-in-part` with
`witness-error` if the check ran with them, and `not-run` with the reason it
did not run with them otherwise.

The text report says this of the circuits that have a summary line, with a
line for each reason and only of the checks that did not run or ran in part:
[Checks that did not run](report.md#checks-that-did-not-run). A reason that
comes from how the command was run, `no-mutate` or `no-output` for want of
the flag, is said there once for the run and not under each circuit. A
circuit without a summary line has its `skipped` line or its `error:` lines
there, and no line about checks.

## A package that does not load

The command first has the go command list the packages it is given
(`go list`). When the go command exits with an error there, the run checks
the packages that loaded and names each of the others in the report as not
checked, with the go command's reason. The exit status is 2, whatever the
report says of the packages that were checked.

A module has the two packages of the report under
[Circuits that have to be set up](#circuits-that-have-to-be-set-up) and a
third, `tool`, which imports a package that no module provides. Standard
error starts with the go command's own errors and ends with the packages
that did not load. That line is the last one in every run that gets past
the listing, also when the run then ends with an error of its own:

```
gnarkspect: go list ./...: exit status 1
tool/gen.go:3:8: no required module provides package example.org/zkapp/gone; to add it:
	go get example.org/zkapp/gone
gnarkspect: not checked: 1 of the 3 packages matching ./... did not load: example.org/zkapp/tool
```

The report is the one of the two packages, then the third with its line.
After the [lines about the run](report.md#checks-that-did-not-run), the last
line counts it:

```
# example.org/zkapp/tool
error: not checked: the go command could not load the package or one it imports: tool/gen.go:3:8: no required module provides package example.org/zkapp/gone; to add it: go get example.org/zkapp/gone
gnarkspect: no circuit was checked for free hint outputs or free public outputs: no-mutate (the run has no -mutate)
gnarkspect: a circuit without a finding is not shown to be sound; what each check has shown: https://github.com/da1suk8/gnarkspect/blob/main/docs/checks.md#what-no-finding-says
gnarkspect: 2 circuits in 3 packages: 1 with unconstrained inputs, 0 with unused hint outputs, 1 could not be checked
```

- A package loaded when the go command found no error in it or in a package
  it imports. A package that imports `tool` is not checked either, and its
  line has the error of `tool`.
- A package that did not load has one `error:` line, under its `#` line, in
  the place the go command listed it at among the others. The line has one
  error the go command has about the package, with the lines of that error
  joined into one: the error of the package itself when it has one, else
  the first of those of the packages it imports, in the order of their
  text. When there are others, the line ends with how many, as in
  `(and 2 more)`. The text is the go command's, and can have the absolute
  path of a directory in it.
- An argument that names no package is taken the same way when the go
  command has an error about it, such as a directory that is not there or
  one that has no Go file. The go command has no import path for it, so it
  is named as it was given (`# ./nothere`, and `"package": "./nothere"`
  with `-json`), once for each time it was given, and it counts as a
  package that did not load. A pattern that matches no package and that the
  go command only warns about, such as `./empty/...` for a directory that
  is there (`go: warning: "./empty/..." matched no packages`), is not named
  and not counted, as in a run in which every package loads.
- How many circuits such a package has is not known. It is one of the
  packages the last line counts, and one of those that could not be checked.
  The last line is there in such a run when the report has one circuit as
  well. As in any run, it is not there when a generated test did not run.
- With `-json`, the package is in `packages` with the line in its `errors`
  and with no circuits, and `summary` counts it as the last line does.
- An entry of the [allow file](#accepting-a-finding) about a package that
  did not load is not judged, like one about a package the run was not
  given. An entry about a package that loaded is judged as in any run.
- A package that did not load may have a `GnarkspectCircuits`, and the run
  does not know what that returns. So the generic types that the other
  packages declare in non-test files are not named as
  [passed over](report.md#types-that-were-passed-over), as when a function
  did not return.
- When no package that loaded has a circuit to check, the run has no report.
  Standard error has the go command's errors, then the error of a run that
  found no circuit, then the line that names the packages that did not
  load.

In three cases the run stops at the listing: no package is checked, there
is no report, standard error has the go command's errors and the exit
status is 2. One is that no package of the module loaded. Another is that
the go command lists no package even when it is asked for the ones with
errors: a `go.mod` that it says has to be updated
(`go: updates to go.mod needed`) is such an error. The third is that a
package that loaded is of another module, which no run can be given: the
error that says so follows the go command's
(`gnarkspect: github.com/consensys/gnark/frontend is not in the module of
the current directory`), and the line about the packages that did not load
is not there.

Which errors make the listing fail is the go command's to decide. Go 1.25
fails the listing above, of three packages, and does not fail the listing
of `./tool` alone. Nor does the listing load what a test file imports. So
a run can still stop at a later step, when gnarkspect is added and the
packages that have a circuit are loaded again, with their test files. With
that go command, a package with a circuit that is given alone and has such
an import, or that has one in a test file, ends there with the go command's
errors of that step (`gnarkspect: go list: exit status 1`) and with nothing
checked, also when other packages loaded.

## What the command does not do yet

- It looks for circuit types in a package's non-test files. A circuit defined
  in a `_test.go` file has to be returned by `GnarkspectCircuits` or named with
  `-circuit`, and so has a circuit of a generic type. The run says which types
  those are, under
  [Types that were passed over](report.md#types-that-were-passed-over), and
  compiles none of them itself.
- It finds a circuit type by a method `Define` that is written on the type
  by name. A type that has `Define` through a type it embeds, one whose
  `Define` takes `API` by a dot import, one in a file that imports `"C"`, and
  in a non-test file one whose receiver is written with brackets around the
  type (`func (c *(Transfer)) Define`) are not compiled and are not among the
  types the run says it passed over; see the end of
  [Types that were passed over](report.md#types-that-were-passed-over).
- It turns Go workspaces off (`GOWORK=off`), because `-modfile` cannot be used
  inside one. A module that only builds inside its workspace needs the
  [test file](test-file.md).
- It compiles without build tags and with no `frontend.CompileOption` of the
  project's. The one option it passes is `frontend.IgnoreUnconstrainedInputs()`:
  a gnark that checks for unconstrained inputs itself would otherwise fail the
  compile and leave no system to report on. On v0.9.0 to v0.16.5 that option
  changes nothing.
