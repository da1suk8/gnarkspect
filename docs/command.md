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
| `-circuit` | A type name (`Transfer`) or an expression (`'NewMerkle(3)'`, `'&Merkle{Path: make([]frontend.Variable, 3)}'`). May be repeated. Needs exactly one package, whose `GnarkspectCircuits` is then not called. Default: every type that is not generic and has its `Define` method in a non-test file, and what `GnarkspectCircuits` returns, the one of the package and the one of its [external test package](#circuits-of-an-external-test-package). |
| `-external-circuit` | Like `-circuit`, for a circuit of the package's [external test package](#circuits-of-an-external-test-package): a type name (`wrapper`) or an expression written as in a file of that package (`'newWrapper(3)'`, `'&rec.Outer{}'`). May be repeated. Needs exactly one package, and does not go with `-circuit`. |
| `-import` | `[name=]path`: the package a name stands for in a `-circuit` or `-external-circuit` expression, for a name the files of the package do not settle. Without `name=` it is the name the package has. May be repeated. |
| `-builder` | `r1cs` (Groth16, the default) or `scs` (PLONK). |
| `-curve` | The curve whose scalar field the circuit is compiled over, as gnark-crypto names it: `bn254` (the default), `bls12-381`, `bw6-761`, and so on. |
| `-allow` | A file of findings to accept as they are, of circuits to leave out, and of types that are passed over on purpose. See [Accepting a finding](#accepting-a-finding), [Leaving a circuit out](#leaving-a-circuit-out) and [A type that is not there to be checked](#a-type-that-is-not-there-to-be-checked). |
| `-gnark-hints` | List the unused outputs of gnark's own hints as well. By default they are only counted; see [Unused hint outputs](checks.md#unused-hint-outputs). With `-mutate`, replace what gnark's own hints return too. |
| `-each` | Print every finding on a line of its own. By default findings that belong together share a line; see [What it prints](report.md). |
| `-json` | Print one JSON document in place of the report. See [JSON output](#json-output). |
| `-mutate` | Solve each circuit the module gives a witness for, in a function named `GnarkspectWitnesses`, and replace what its hints return: a replacement every constraint accepts is reported. A prototype; see [From the command](hint-mutation.md#from-the-command). |
| `-output` | With `-mutate`: the name of a public input that is a result of its circuit, to be moved together with the hints. A finding about one makes the exit status 1. May be repeated. |
| `-mutate-runs` | With `-mutate`: how many replacements to try for one witness at most, of the fixed ones and, apart from them, of the ones [made from the constraints](hint-mutation.md#replacements-made-from-the-constraints), so up to twice as many in all. With `-gnark-hints` the fixed ones of gnark's own hints have as many again, apart from those of the other hints: up to three times as many in all. Default: 1000. |
| `-compare` | Check nothing, and say what changed between two documents that earlier runs printed with `-json`, given as the two arguments, the old one first. Only `-json` goes with it. See [Comparing two runs](#comparing-two-runs). |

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
- It is Go, in the package itself (`package merkle`). It can use what the
  package does not export, and return a circuit that is defined in a
  `_test.go` file. A function of the same name in `package merkle_test` is
  called as well, for the circuits of that package:
  [Circuits of an external test package](#circuits-of-an-external-test-package).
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

### Circuits of an external test package

The `_test.go` files of a directory that say `package rec_test` are the
external test package of `rec`: another package, which imports `rec` like
any other and sees only what `rec` exports. A circuit type that is declared
there is one the package itself cannot name, so no `GnarkspectCircuits` of
`package rec` can return it and no `-circuit` expression can give it. The
command calls a `GnarkspectCircuits` that the external test package
declares, in the same way. Here `rec` has a circuit `Outer`, which a
function in `package rec` sizes, and its external test package has
`wrapper`:

```go
// rec/circuits_test.go
package rec_test

import "github.com/consensys/gnark/frontend"

func GnarkspectCircuits() map[string]frontend.Circuit {
	return map[string]frontend.Circuit{
		"wrapper": newWrapper(3),
	}
}
```

```bash
gnarkspect ./rec
```

```
# example.org/zkapp/rec
== Outer
gnarkspect: gnark v0.14.0, R1CS, 1 constraints, 1 public and 3 secret inputs: 0 unconstrained; no hints
# example.org/zkapp/rec_test [example.org/zkapp/rec.test]
== wrapper
gnarkspect: gnark v0.14.0, R1CS, 1 constraints, 1 public and 4 secret inputs: 1 unconstrained; no hints
rec/outer_test.go:12: unconstrained-input: secret input "Salt" (wire 5) appears in no constraint
note: 4 types that have a Define method are declared in 2 packages of the module that the run was not given: 2 in non-test files and 2 in _test.go files. -json lists every such type, under not_in_run. To have a run look at a package, give it to the run; a run on ./... in the directory of go.mod is given every package that is counted here.
note: example.org/zkapp/circuit: not given to the run: Transfer (circuit/transfer.go:10)
note: example.org/zkapp/merkle: not given to the run: Merkle (merkle/merkle.go:8), pathCircuit (merkle/path_test.go:14), rootCircuit (merkle/root_test.go:40)
gnarkspect: no circuit was checked for free hint outputs or free public outputs: no-mutate (the run has no -mutate)
gnarkspect: a circuit without a finding is not shown to be sound; what each check has shown: https://github.com/da1suk8/gnarkspect/blob/main/docs/checks.md#what-no-finding-says
gnarkspect: 2 circuits in 2 packages: 1 with unconstrained inputs, 0 with unused hint outputs, 0 could not be checked
```

- The run was given `./rec`, and the module has the packages `circuit` and
  `merkle` as well: the `note:` lines are about the types those declare. See
  [Packages the run was not given](report.md#packages-the-run-was-not-given).
- The circuits are reported under a `#` line of their own, with the name
  the go command gives the external test package:
  `example.org/zkapp/rec_test [example.org/zkapp/rec.test]`. It is not the
  import path `example.org/zkapp/rec_test`, which is the one of a directory
  `rec_test` and may be a package of the module as well. The same name is the
  `package` of the [JSON document](#json-output), and the `#` line an
  [accepted finding](#accepting-a-finding) of such a circuit goes under.
  The two packages are counted as two in the last line.
- The external test package is in the run when it declares the function, and
  not otherwise: without it the report has no `#` line for it, and the types
  with a `Define` method that it declares are named as
  [passed over](report.md#types-that-were-passed-over).
- The entries of an [allow file](#accepting-a-finding) under that `#` line
  are looked at in a run that has the external test package, like those of
  any package, and in no other. A run where it does not declare the function
  does not look at them, nor does a run with `-circuit`, which is of the
  circuits of `rec`; a run with `-external-circuit` does, and does not look
  at those under `# example.org/zkapp/rec`. An entry that is not looked at
  is not said to match nothing either, so the file that one of these runs
  takes serves the others.
- Only what the function returns is checked. No type of the external test
  package is compiled from its zero value, and a type of it that has a
  `Define` method and that the function does not account for is named as
  passed over.
- The function gives the circuits of its own package and stands in for no
  type of `rec`. A type of `rec` that is compiled from its zero value still
  is, under `# example.org/zkapp/rec`, when the function returns a circuit
  of it too, and that circuit is then reported twice: once from its zero
  value under the package, once as the function made it under the external
  test package. A type of `rec` that has to be sized is sized by a
  `GnarkspectCircuits` in `package rec` itself. When only the function of
  `rec_test` is there, and returns `"Outer": rec.New(3)` as well, the
  report has

  ```
  # example.org/zkapp/rec
  == Outer
  error: Proof: empty []frontend.Variable. gnark leaves an empty slice out of the circuit, so a report would not be about the circuit you run. Declare func GnarkspectCircuits() map[string]frontend.Circuit in a _test.go file of package rec itself, and return the circuit from it with the slice sized. The function that package rec_test declares gives the circuits under "# example.org/zkapp/rec_test [example.org/zkapp/rec.test]", and stands in for no type here.
  # example.org/zkapp/rec_test [example.org/zkapp/rec.test]
  == Outer
  gnarkspect: gnark v0.14.0, R1CS, 1 constraints, 1 public and 3 secret inputs: 0 unconstrained; no hints
  ```

  The two are kept apart because a finding is accepted by the package and
  the circuit it is under: were a circuit of `rec` to move under the other
  package when a function there returns it, the lines of an allow file
  about it would stop matching.
- A type of `rec` whose `Define` is in a `_test.go` file is not compiled
  from its zero value, so a circuit of it that the function of `rec_test`
  returns is reported once, and the type is then not named as passed over.
- A package can have both functions. Each gives the circuits of its own
  package, and a name can be used in both: the circuits are told apart by
  the `#` line they are under. Not when a file of `rec_test` imports `rec`
  with a dot: the function of `rec` is then a name of that file as well, to
  Go the two are one name declared twice, and the module does not compile.
  The run ends with exit status 2 and the compiler's error.
- The go command builds the tests of `rec` and of `rec_test` into one test
  binary. When either does not compile, neither has a report, and both have
  `error: the generated test did not run`. The files of `rec_test` can
  import `rec` under its name or with a dot (`. "example.org/zkapp/rec"`):
  the tests the command generates for the two packages share no exported
  name.
- The test the command generates for a package is named
  `TestGnarkspectGenerated`, and the go command is asked for that name. The
  one for an external test package has a second name, and the go command is
  asked for both, but for the exception that follows. The second name is
  `TestGnarkspectGeneratedExternal`, or that with a number after it, the
  first from 2 that gives a name no file has (`…External2`), when a file
  has the name already, anywhere in its text. The files looked at are, of
  every package the command is given that loaded (`./...` when it is given
  none), whether the run checks the package or not: its Go files, with its
  test files and those of its external test package. And, of any other
  package that an external test package the command generates a test for
  imports with a dot: its files other than test files. A file the go
  command leaves out of its package, for a build constraint or for its
  name, is not looked at. No file of those has the name chosen, so the go
  command, asked for it, runs no test of the module's own.
- The exception: one of those files has `TestGnarkspectGenerated` followed
  by the end of the file or by an ASCII character that is not a letter, a
  digit or an underscore. That is the name itself or a longer one that ends
  with it, in a comment or a string as well. One such file is enough, in a
  package the run does not check as well. Both generated tests are then
  named `TestGnarkspectGenerated`, and the go command is asked for that one
  name. A run that generates both does not compile where `rec_test` imports
  `rec` with a dot, and a test of the module's own with that name does not
  compile beside a generated test of the same package, `rec` or `rec_test`.

For one run, `-external-circuit` names the circuits of the external test
package as `-circuit` names those of the package: a type name, or an
expression that is compiled in the external test package, where the package
itself is named as its files import it.

```bash
gnarkspect -external-circuit 'newWrapper(3)' ./rec
```

```
# example.org/zkapp/rec_test [example.org/zkapp/rec.test]
== newWrapper(3)
gnarkspect: gnark v0.14.0, R1CS, 1 constraints, 1 public and 4 secret inputs: 1 unconstrained; no hints
rec/outer_test.go:12: unconstrained-input: secret input "Salt" (wire 5) appears in no constraint
note: the run is of the circuits that -circuit or -external-circuit names: the other types that have a Define method, in the package and in the other packages of the module, were not looked for.
gnarkspect: no circuit was checked for free hint outputs or free public outputs: no-mutate (the run has no -mutate)
gnarkspect: a circuit without a finding is not shown to be sound; what each check has shown: https://github.com/da1suk8/gnarkspect/blob/main/docs/checks.md#what-no-finding-says
```

- The run is of the circuits the flag names. The package itself is not in
  it, the function of the external test package is not called, and no type
  is named as passed over. The `note:` line says so: a run with `-circuit`
  or `-external-circuit` has it in place of the lines about the types that
  were passed over and about the
  [packages the run was not given](report.md#packages-the-run-was-not-given).
- A name is looked up in the package the flag is for. `-circuit` is never
  compiled in the external test package and `-external-circuit` never in
  the package, also when only one of the two has the name; a name that both
  have is the type of the package with `-circuit` and the type of the
  external test package with `-external-circuit`. The two flags do not go
  together: the circuits of the two packages are two runs.
- An expression names the package itself by the name the files of the
  external test package import it under (`rec.New(3)`), or without a name
  when they import it with a dot (`New(3)`). Other packages are named as
  for `-circuit`, and `-import` settles a name that the files do not.
- A circuit that has to be sized and is given by its type name is an error
  that ends with `Give -external-circuit an expression that sizes it.`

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
  package if that has a type of the same name. In a run that has the
  external test package, because it declares `GnarkspectCircuits`, a type of
  it is also accepted by an entry under the `#` line that names that
  package, `# example.org/zkapp/rec_test [example.org/zkapp/rec.test]`. In
  any other run the entries under that line are not looked at.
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
  any of them in a run with `-circuit` or `-external-circuit`, which names
  no type as passed over;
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
- A package has its import path as `package`. An
  [external test package](#circuits-of-an-external-test-package) has the
  name its `#` line has, as in
  `"package": "example.org/zkapp/rec_test [example.org/zkapp/rec.test]"`,
  and is an entry of `packages` when it is in the run: it declares
  `GnarkspectCircuits`, or `-external-circuit` names circuits of it.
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
- `not_in_run` lists the packages of the module that the run was not given
  and that have a type with a `Define` method; see
  [Packages the run was not given](#packages-the-run-was-not-given).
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
| `mutate-runs` | Of `free-public-output` alone: there are replacements that move a public input, and none of them was tried. Of the fixed ones, `-mutate-runs` or more that keep the witness as it is come before the first that moves a public input ([the order](hint-mutation.md#from-the-command)); with `-gnark-hints`, which bounds those of gnark's own hints and those of the other hints apart, that is so of each of the two that has one that moves a public input. The ones [made from the constraints](hint-mutation.md#replacements-made-from-the-constraints) have runs of their own, and none that was tried moves a public input. |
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

### Packages the run was not given

A run is of the packages it is given, and its document says nothing of the
circuits of the others. So that the document is not read as one about every
circuit of the module, `not_in_run` names the types that have a `Define`
method in the packages the run was not given. The text report counts the
same types and names the first of them:
[Packages the run was not given](report.md#packages-the-run-was-not-given).
This is from a run on `./circuit` in a module that has the package `merkle`
as well:

```bash
gnarkspect -json ./circuit
```

```json
	"not_in_run": [
		{
			"package": "example.org/zkapp/merkle",
			"types": [
				{
					"type": "Merkle",
					"position": {
						"file": "merkle/merkle.go",
						"line": 8,
						"column": 6
					}
				},
				{
					"type": "pathCircuit",
					"position": {
						"file": "merkle/path_test.go",
						"line": 14,
						"column": 6
					}
				}
			]
		}
	],
```

- The packages are the ones the go command lists for `./...` in the
  directory of the module's `go.mod`, less the ones the run was given. A
  nested module, a directory named `testdata` and a directory whose name
  starts with `_` or `.` have no package among them. A package the run was
  given through a symbolic link to its directory is not among them either.
- None of them is loaded or compiled, and a package that does not compile is
  listed like any other.
- `types` has the types that the two searches of a run find in the source
  of the package: the ones a run given the package would compile from their
  zero value, and the ones it would name as
  [passed over](report.md#types-that-were-passed-over) unless a
  `GnarkspectCircuits` accounts for them. The package's own
  `GnarkspectCircuits` is not called, so a type of a test file that it
  returns a circuit of is in the list. A type of an external test package
  is under the package it tests. Each has its `type` and the `position` it
  is declared at, written like that of an input; a type whose declaration
  is in a file of `not_read` has the position of its `Define`. A file that
  a build constraint leaves out, by a line of it or by its name
  (`_plan9.go`), is not read, as in a package of the run. The types that
  neither of those searches finds, which the end of that section lists, are
  not in `types` either.
- A package whose circuits are the ones its `GnarkspectCircuits` returns,
  of types declared in other packages, is not in the list.
- A generic type is not in the list when a package of the run returns a
  circuit of it from its `GnarkspectCircuits`: it is accounted for, as a
  [passed-over](report.md#types-that-were-passed-over) type of a package of
  the run is. When that function did not return, the type is in the list.
  A type that is not generic is in the list also when a package of the run
  returns a circuit of it: a run that is given the type's package as well
  compiles the type from its zero value too, and has that circuit besides.
- `not_read`, a list of the package that is not there otherwise, names the
  files of it that were not read for what they declare: a file that cannot
  be read, a file that is not a regular file, a file that would take what
  the run reads of the package past 16 MiB, and in a package where a file
  has the word `Define` or is one of those, each file that does not parse.
  What such a file declares is not known and not in `types`, which is then
  not all the package may have, and is `[]` when no type was found.
- The list comes after `summary` and before `packages`. It is `[]` when the
  run looked and no such package has such a type or such a file, as in a run
  on `./...` in the directory of `go.mod`. A document without `not_in_run`
  is of a run that did not look, for one of the two reasons below, or of a
  release that does not have the field.
- A run with `-circuit` or `-external-circuit` is of the circuits it names,
  and its document has no `not_in_run`. Its text report says in one line
  that the other types were not looked for.
- When the go command does not list every package of the module, because it
  fails, because it cannot read a directory, or because a directory with Go
  files has a name that no import path can have (`has space`), the document
  has no `not_in_run`, and standard error says so:
  `gnarkspect: the packages of the module that the run was not given could not be listed, so the document has no not_in_run:`
  and the go command's error. The text report says in one line that the
  packages could not be listed, and standard error has
  `gnarkspect: the packages of the module that the run was not given could not be listed, so the report does not name the types in them:`
  and the go command's error.
- The list is not a finding and not an error: `summary` does not count it,
  the exit status is what it is without it, and
  [`-compare`](#comparing-two-runs) does not compare it.
- The text report has the types in `note:` lines: it counts every one,
  names the ones of at most 5 packages, at most 5 of each, and names at
  most 5 files of `not_read`. The document lists them all. See
  [Packages the run was not given](report.md#packages-the-run-was-not-given).

## Comparing two runs

A report says what one run checked and found. On a pull request the
question is also what changed from its base, and a report does not say
that: that a check which ran on the base does not run now, that a circuit
is no longer checked, that [`-mutate`](hint-mutation.md#from-the-command)
went less far in a hint. A finding that the report of the pull request does
not have may be gone because the circuit was fixed, or because less of it
was checked. `-compare` reads two documents that earlier runs printed with
[`-json`](#json-output), the old one first, and says what changed from the
first to the second:

```bash
gnarkspect -json -mutate > new.json
gnarkspect -compare old.json new.json
```

It checks nothing, and needs no module. Here a pull request on a module made
`Transfer` forget `Amount`, deleted the circuit `Legacy`, took the witness of
`Bits` out of `GnarkspectWitnesses`, and had the hint of `Limbs` return five
values where it returned four. Both documents are of runs with `-mutate`:

```
worse: check-ran-less: Bits in example.org/zkapp/circuit: free-hint-output: old ran, new not-run (no-witness)
neither: check-reason: Bits in example.org/zkapp/circuit: free-public-output: old not-run (no-output), new not-run (no-witness)
worse: gone-witness: Bits in example.org/zkapp/circuit: witness 1: not in the new document
worse: gone-circuit: Legacy in example.org/zkapp/circuit
worse: hint-checked-less: Limbs in example.org/zkapp/circuit: witness 1: hint example.org/zkapp/circuit.toLimbs: many-outputs: old 0 of 1 calls and 0 of 44 mutations, new 1 of 1 calls and 0 of 25 mutations
worse: new-finding: Transfer in example.org/zkapp/circuit: unconstrained-input:Amount
gnarkspect: 5 worse, 0 better, 1 neither, 0 not comparable
```

The report of the new run has the finding about `Amount`, and says that
`Bits` was not checked for free hint outputs. It says nothing of `Legacy`,
which is not in it. Its line for the witness of `Limbs` counts 25
replacements tried where the old one counted 44, and does not say why: with
five outputs, no two of them are changed together
([`many-outputs`](hint-mutation.md#how-far-it-went-in-each-hint)).
[What it prints](report.md#comparing-two-runs) has what each line says.

- `-compare` is in the command from release v0.19.0 on. It is for two
  documents that `gnarkspect -json` printed, of releases from v0.5.0 on,
  the first to print `exit_status` and the `check` and the `key` of a
  finding. What this section says of the changes, their verdicts and the
  exit status is said of such documents. Releases before v0.16.0 print no
  `checks`, and releases before v0.18.0 no `hints`: those parts are then
  `not-comparable`. Fields that a later release adds are not compared.
- The exit status is 0 when nothing is worse, 1 when something is, and 2
  when a part of the two documents could not be compared
  (`not-comparable`), whatever else changed.
- A file that cannot be read, or that `-compare` refuses as
  [What -compare refuses](#what--compare-refuses) lists, ends the run with
  exit status 2, the reason on standard error, and nothing on standard
  output.
- `-json` prints the difference as a JSON document:
  [JSON of the difference](#json-of-the-difference). No other flag goes with
  `-compare`, and the two files come after the flags.
- A document does not say how its run was made, so compare two runs made
  the same way, on the same packages. A run without `-mutate` has no
  witness: compared with one that has, its witnesses are gone and the
  checks of `-mutate` ran less. A run with `-gnark-hints` lists findings
  about gnark's own hints that one without it does not. It also replaces
  what gnark's own hints return, which the run without it leaves as it is
  (`no-gnark-hints`): from the run without it to the run with it,
  `no-gnark-hints` going away is `hint-checked-more`, and each reason the
  hint gains for some of its calls, as `many-outputs`, is
  `hint-checked-less`, though more was checked. A run with another allow file has other findings accepted.
- Releases before v0.20.0 make no replacement
  [from the constraints](hint-mutation.md#replacements-made-from-the-constraints).
  From a run of one of them to a run of a later release with the same flags,
  these replacements alone can make lines, though the circuit is the same:
  - a finding that only they make is a `new-finding`;
  - a check of `-mutate` that did not run can run because of them, which is
    `check-ran-more`, or not run for another reason, which is `check-reason`;
  - `constraints-not-read`, `many-constraints` and `many-directions` are never
    in the old document, so each is `hint-checked-less` for a hint that has it;
  - `mutate-runs`, `hint-failed` and `call-not-made` count the replacements
    they hold for, and only the later release has these among them and among
    the `mutations` of the hint. So the [part](#what-is-compared) of the hint
    that one of them holds for can be larger in the new document
    (`hint-checked-less`), smaller (`hint-checked-more`) or the same (no line).
    For `mutate-runs` it is larger when the old run tried every replacement it
    had for the hint and the new one did not. When neither did, it can be any
    of the three.

  Such a line does not say that the circuit changed, nor that less of it was
  checked, and it counts for the exit status like any other. To see what
  changed in the circuit, make the old document again with the later release.
  Documents of releases before v0.18.0 have no `hints`, which is
  `not-comparable` as above.
- Releases up to v0.21.0 bound the fixed replacements of gnark's own hints
  and those of the other hints together, and later ones bound each apart
  ([`-mutate-runs`](hint-mutation.md#from-the-command)). From a run of one of
  them to a run of a later release, both with `-gnark-hints` and with more
  fixed replacements for a witness than `-mutate-runs`, the later run has
  tried the fixed replacements that the earlier one tried, and others,
  though the circuit is the same. That alone can make lines such as
  `new-finding`, `check-ran-more`, `hint-checked-more` for a hint with
  `mutate-runs`, and `hint-checked-less` for a hint with `call-not-made`,
  where a replacement that only the later run tried is undecided. It can
  also make a `gone-finding` beside a `new-finding`: where the earlier run
  listed findings about two outputs of a hint together, the later one can
  list a finding about one of the two alone in their place. As above, such a
  line does not say that the circuit changed.

### What -compare refuses

`-compare` refuses a file, as above, when:

- it is empty, or holds only white space;
- it is not JSON, its JSON is not an object, or something follows the
  object;
- it has no `exit_status` or no `packages`, or has `null` for either;
- a field of the table below holds a JSON value of another type than the
  table gives, other than `null`; an entry of one of the lists of the
  table is neither an object nor `null`; or a number there has a fraction
  or an exponent, or on a 64-bit platform is not from -2^63 to 2^63-1;
- a package has no `package`, a circuit no `circuit`, a check no `check`,
  a hint no `hint`, or a reason of `not_checked` no `reason`: the field is
  not there, is `null` or is `""`;
- a finding, of the circuit or of a witness, has no `key` or no `check`,
  in the same way;
- a hint has no `not_checked`, or has `null` for it;
- it has a circuit twice in one package, a check twice in a circuit, a
  witness twice in a circuit, a hint twice under a witness, or a reason
  twice in the `not_checked` of a hint.

| Of | Field | JSON type |
|---|---|---|
| the document | `exit_status` | number |
| the document | `packages`, `passed_over` | list |
| a package, an entry of `packages` | `package` | string |
| a package | `circuits` | list |
| a circuit, an entry of `circuits` | `circuit` | string |
| a circuit | `checks`, `findings`, `mutations` | list |
| a check, an entry of `checks` | `check`, `status`, `reason` | string |
| a finding, an entry of `findings` | `check`, `key` | string |
| a finding | `allowed`, `in_gnark` | `true` or `false` |
| a witness, an entry of `mutations` | `witness` | number |
| a witness | `error` | string |
| a witness | `hints`, `findings` | list |
| a hint, an entry of `hints` | `hint` | string |
| a hint | `calls`, `mutations` | number |
| a hint | `not_checked` | list |
| a reason, an entry of `not_checked` | `reason` | string |
| a reason | `calls`, `mutations` | number |
| an entry of `passed_over` | `package`, `type`, `reason` | string |

A run given the same `-circuit` twice prints that circuit twice, and
`-compare` refuses its document too. Of any other file that no release of
gnarkspect printed, nothing is promised: whether `-compare` refuses it, and
what it says of it.

### What is compared

A thing is compared by what names it in both documents: a circuit by its
package and its name, a check by its `check`, a finding by its `key`, a
witness by its number, a hint by its name, and a reason of `not_checked` by
its word. A check, the reason of a check, or a reason of `not_checked`,
that this release does not know is compared like any other: of the words
of a document, only a status of a check or an exit status that this
release does not know is `not-comparable`. Each change is one of these,
with its verdict:

| `change` | Verdict | When |
|---|---|---|
| `exit-status` | `worse`, `better`, `not-comparable` | The `exit_status` of one document is 2 and that of the other is not: `worse` when the new one is 2. A status of 1 is the findings, which have lines of their own. When both are 2 there is no line, and a reason for 2 that only the new run has, as a package that does not load, is said only by what it does to the circuits: a package that had circuits and no longer loads has each of them gone. It is `not-comparable` when the status of one document is not 0, 1 or 2, also when both documents have that status. |
| `gone-circuit` | `worse` | A circuit of the old document is not in the new one. |
| `new-circuit` | `neither` | A circuit of the new document is not in the old one. Its findings are each a `new-finding`. Its checks and its witnesses are not compared, as the old document has nothing to compare them with. |
| `check-ran-less` | `worse` | A check of a circuit went from `ran` to `ran-in-part` or `not-run`, or from `ran-in-part` to `not-run`. |
| `check-ran-more` | `better` | A check of a circuit went the other way. |
| `check-reason` | `neither` | A check of a circuit has the same status and another reason. |
| `new-finding` | `worse`, `neither` | A circuit has a finding of that key in the new document and none in the old. It is `worse` when it is counted. |
| `gone-finding` | `better`, `neither` | A circuit has a finding of that key in the old document, and none in the new one where the new one looked for it. It is `better` when it was counted. |
| `finding-allowed` | `neither` | The allow file accepts a finding in the new document and not in the old. |
| `finding-not-allowed` | `neither` | The allow file accepts a finding in the old document and not in the new. |
| `gone-witness` | `worse` | A witness that the old run could use is not in the new document, or the new run could not use it. |
| `new-witness` | `better` | A witness that the new run could use is not in the old document, or the old run could not use it. |
| `hint-checked-less` | `worse` | A reason of `not_checked` holds for a larger part of the calls of its hint, or of its mutations, than it did. |
| `hint-checked-more` | `better` | A reason of `not_checked` holds for a smaller part of the calls of its hint, or of its mutations, and for a larger part of neither. |
| `new-hint` | `neither` | The solver called a hint with a witness of the new document and not with that witness of the old. |
| `gone-hint` | `neither` | The solver called a hint with a witness of the old document and not with that witness of the new. |
| `checks` | `not-comparable` | One of the documents has no `checks` for a circuit both have (releases before v0.16.0 print none). Or one of them has no entry for a check that the other has, or the status of a check in one of them is not `ran`, `ran-in-part` or `not-run`, as a later release may print: also when both documents say the same of the check. |
| `hints` | `not-comparable` | One of the documents has no `hints` for a witness both runs could use (releases before v0.18.0 print none). |

- A finding is counted when the last line of a report counts it: it is not
  [accepted](#accepting-a-finding), and it is not about a hint of gnark's
  own, unless it is a `free-public-output`. So a new `unused-hint-output` or
  `free-hint-output` is `worse`, though it leaves the exit status of a run
  alone. One that the allow file accepts is `neither`, and so is the change
  when the allow file starts or stops accepting a finding: that is written
  in the allow file, not in the circuit. The findings of a key are those of
  the circuit and those of each witness that could be used, together, so
  that findings of one key in several calls of a hint, or under several
  witnesses, are one. It is counted when one of them is, and accepted when
  each of them is.
- The new document looked for a finding when it says that the finding's
  check ran on the circuit, or ran in part, and, for a finding of
  `-mutate`, when each witness the old document has it under is one the
  new run could use. Where it did not look, a finding of the old document
  has no line: a line about the check, `check-ran-less` or
  `not-comparable`, or `gone-witness`, says why. That the
  check ran does not say that every replacement was tried. A finding of
  `-mutate` can be gone because the run reached `-mutate-runs` before its
  replacement, or because that replacement is undecided now, and its hint
  then has `mutate-runs`, `hint-failed` or `call-not-made` in `not_checked`
  in the new document.
- A witness is one that the run could use: one that has an `error` counts
  as not there. It is known by its number, which is its place among those
  of the circuit, so a witness put in before another moves it. The hints
  of a witness that both runs could use are compared, and only those.
- The part of its hint a reason holds for is its `calls` out of the
  `calls` of the hint, and its `mutations` out of the `mutations` of the
  hint, as whole numbers: 2 of 4 calls is as large a part as 4 of 8. A
  reason that a document does not have holds there for 0 calls and 0
  mutations, and the part of the calls of a hint that has none is 0, as
  is the part of the mutations of a hint that has none.
  So a reason that holds in both documents for every call of its hint, and
  for the same part of its mutations, has no line, however many calls
  there are; and a reason that is new to a hint, for some of its calls or
  mutations, is `hint-checked-less`, as one that is gone is
  `hint-checked-more`.
- Not compared: the numbers of a summary line and the gnark and the system
  of a circuit; where a finding is, its wire, its values and how many
  findings have its key; the numbers of a witness and of a hint but through
  the reasons; the text of `errors`; `stale_allow_entries`,
  `outputs_not_found`, `not_in_run` and `summary`. A stale entry or an
  output not found makes the exit status of its run 2, which is compared as
  the table says: not when the other run ends with 2 as well.
  `passed_over` names, in the `old` or `new` of a `gone-circuit` or a
  `new-circuit`, the reason the other document passes over a type of the
  circuit's name in its package, as when a type's `Define` moved to a test
  file. For a circuit of an
  [external test package](#circuits-of-an-external-test-package) that is the
  type the other document passes over as `external-test-package` in the
  package it tests, as when the function that gives the circuit was added.
  It is not compared otherwise.
- Not compared either: whether a finding is about a hint of gnark's own
  (`in_gnark`), but through whether a finding that is new or gone is
  counted. A finding that both documents have is compared by `allowed`
  alone, so one that is counted in one document and not in the other
  because its `in_gnark` differs has no line.

### JSON of the difference

`gnarkspect -compare -json old.json new.json` prints one document. This is
the start of the one about the pull request above:

```json
{
	"exit_status": 1,
	"summary": {
		"worse": 5,
		"better": 0,
		"neither": 1,
		"not_comparable": 0
	},
	"changes": [
		{
			"verdict": "worse",
			"change": "check-ran-less",
			"package": "example.org/zkapp/circuit",
			"circuit": "Bits",
			"check": "free-hint-output",
			"old": {
				"status": "ran"
			},
			"new": {
				"status": "not-run",
				"reason": "no-witness"
			}
		},
```

and two more of its changes:

```json
		{
			"verdict": "worse",
			"change": "hint-checked-less",
			"package": "example.org/zkapp/circuit",
			"circuit": "Limbs",
			"witness": 1,
			"hint": "example.org/zkapp/circuit.toLimbs",
			"reason": "many-outputs",
			"old": {
				"calls": 0,
				"hint_calls": 1,
				"mutations": 0,
				"hint_mutations": 44
			},
			"new": {
				"calls": 1,
				"hint_calls": 1,
				"mutations": 0,
				"hint_mutations": 25
			}
		},
		{
			"verdict": "worse",
			"change": "new-finding",
			"package": "example.org/zkapp/circuit",
			"circuit": "Transfer",
			"check": "unconstrained-input",
			"key": "unconstrained-input:Amount",
			"new": {
				"allowed": false
			}
		}
```

- `exit_status` is the status the command exits with, as in a document of
  a run, and `summary` counts the changes of each verdict.
- `changes` has the changes in the order of the text, and is `[]` when
  nothing changed.
- `verdict` is `worse`, `better`, `neither` or `not-comparable`, and
  `change` is a word of the table above.
- What changed is named by those of `package`, `circuit`, `check`, `key`,
  `witness`, `hint` and `reason` that it has: a finding has its `check` and
  its `key`, and a reason of `not_checked` its `witness`, its `hint` and
  the `reason`. A change of `exit-status` has none of them.
- `old` and `new` say what each document has of what changed:
  - of `exit-status`, the `exit_status`;
  - of a check, its `status`, and its `reason` when it has one;
  - of a finding, whether the allow file accepts it (`allowed`), and
    `"in_gnark": true` when it is about a hint of gnark's own. A finding
    that is new has no `old`, and one that is gone no `new`;
  - of a reason of `not_checked`, the `calls` and the `mutations` it holds
    for, and the `hint_calls` and the `hint_mutations` of its hint;
  - of a hint that is new, `new` with its `calls`, its `mutations` and its
    `not_checked`, and of one that is gone, `old` with the same;
  - of a witness that is gone, `new` with its `error` when the new
    document has it with one, and of one that is new, `old` with its
    `error` when the old document has it with one. There is nothing
    otherwise;
  - of a circuit that is gone, `new` with `passed_over` and the reason the
    new document gives for passing over a type of the circuit's name in its
    package, when it does; of a circuit that is new, `old` with the reason
    the old document gives. There is nothing otherwise.
- A part that is `not-comparable` because a document does not have it has
  `missing_in`: `old`, `new` or `both`, and no `old` or `new`. Of `checks`,
  it has `check` when one check is missing, and none when a document has no
  `checks` for the circuit. Any other `not-comparable` has `old` and `new`
  as a change of that part has them: an exit status or a check.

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
  `-circuit`, and so has a circuit of a generic type. A circuit whose type is
  declared in an external test package has to be returned by a
  `GnarkspectCircuits` of that package or named with `-external-circuit`.
  The run says which types those are, under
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
