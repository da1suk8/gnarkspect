# What it prints

One summary line, then one line for each unconstrained input, then the unused
hint outputs. The command prints the same lines under a `# ` line that names
the package and a `== ` line that names the circuit. The package is named by
its import path, and an
[external test package](command.md#circuits-of-an-external-test-package) as
the go command names it, `example.org/zkapp/rec_test [example.org/zkapp/rec.test]`:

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
  [accepted](command.md#accepting-a-finding). It is counted and not listed.
- A circuit with no finding prints the summary line and no line of a
  finding. The command may print lines of its own under it: one for each
  witness in a run with [`-mutate`](hint-mutation.md#from-the-command), and
  what the circuit was [not checked for](#checks-that-did-not-run).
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
  found has its line without a place.
- Under the first line of a circuit that is about a hint, the command lists
  where the source passes that hint to `NewHint`:

  ```
  unused-hint-output: output 1 of hint "example.org/zkapp/circuit.divMod" is read by no constraint and no other hint (wire 4)
  note: hint "example.org/zkapp/circuit.divMod" is passed to NewHint at circuit/divide.go:21 and circuit/split.go:40; a compiled system does not record which call a finding is about, and it may be one that is not listed
  ```

  The line of the finding itself is as the library prints it, with no place
  in front: a compiled system has the name of the hint function and not where
  it was called from. The calls are looked up in the source of the packages
  of the run by that name: a call of a function or method whose own name
  starts with `NewHint`, with the hint function among its arguments, by its
  name or by `pkg.Name`. No types are checked.

  The list is of the calls the source shows, which need not be all there
  are. Not on it: a hint that is a method, a function literal or a generic
  function; a hint that reaches `NewHint` in a variable or a parameter; a
  call that comes after the function around it has declared a variable of
  the hint's name; a call in a package the run is not pointed at, which is
  where gnark calls its own hints. A call of anything else whose name starts
  with `NewHint` is on it. So the finding may be about a call that is not listed, also
  when one is, and a hint with no call found has no such line. The list is
  where to look. It is not part of the finding, of its key or of the exit
  status, and an allow file does not read it. The findings of
  [`-mutate`](hint-mutation.md#from-the-command) have the same line.
- After the last package, the command names the types it
  [passed over](#types-that-were-passed-over): the ones that have a `Define`
  method and that it made no circuit of.
- After those, a run that is given some of the packages of a module counts
  the types with a `Define` method that the other packages declare, and
  names the first of them; see
  [Packages the run was not given](#packages-the-run-was-not-given).
- After those, a run in which a circuit has a summary line says what no
  circuit was checked for, and that a circuit without a finding is not
  shown to be sound; see [Checks that did not run](#checks-that-did-not-run).
- A run of the command on more than one circuit, or in which
  [a package did not load](command.md#a-package-that-does-not-load), ends
  with a line that counts them:

  ```
  gnarkspect: 6 circuits in 2 packages: 1 with unconstrained inputs, 0 with unused hint outputs, 1 could not be checked, 1 skipped
  ```

  A circuit that could not be checked is one with an `error:` line, and a
  package that did not load counts as one. The
  outputs of gnark's own hints and accepted findings are not counted here, and
  `, 1 skipped` is there only when a circuit was
  [left out](command.md#leaving-a-circuit-out).

What an unconstrained input means under each proof system is in
[checks.md](checks.md#what-an-unconstrained-input-means).

## Checks that did not run

A report without a finding reads the same whether a check found nothing or
never ran. So the command says which checks did not run, and why. A check
that no such line names ran on every circuit that has a summary line.

The lines name a check by what it finds, in the words of the line that
counts the circuits: `unconstrained inputs`, `unused hint outputs`,
`free hint outputs` and `free public outputs` are the checks
`unconstrained-input`, `unused-hint-output`, `free-hint-output` and
`free-public-output` of [checks.md](checks.md#what-no-finding-says). They do
not have the id of a check, so that a program which looks for an id in the
report, to find the findings of that check, does not take one of these lines
for a finding.

A reason that holds for every circuit of the run is said once, after the
packages. This is the end of a run on [`example/`](../example) without
`-mutate`:

```
gnarkspect: no circuit was checked for free hint outputs or free public outputs: no-mutate (the run has no -mutate)
gnarkspect: a circuit without a finding is not shown to be sound; what each check has shown: https://github.com/da1suk8/gnarkspect/blob/main/docs/checks.md#what-no-finding-says
gnarkspect: 5 circuits in 1 package: 1 with unconstrained inputs, 1 with unused hint outputs, 0 could not be checked
```

- The first line names what no circuit was checked for, then the reason:
  `no-mutate` for the two checks of
  [`-mutate`](hint-mutation.md#from-the-command) in a run without it, and
  `no-output` for free public outputs in a run with `-mutate` and no
  `-output`. A run with both has no such line.
- The second line is there once in every run in which a circuit has a
  summary line, with findings or without. It leads to
  [What no finding says](checks.md#what-no-finding-says), which has what each
  check has shown when it ran and found nothing.
- Both come after the types that were passed over and the lines about the
  [packages the run was not given](#packages-the-run-was-not-given), and
  before the line that counts the circuits. Where the report has no such
  line, they are its last
  lines: in a run on one circuit in which every package loaded, and in a run
  that stops because a generated test did not run
  (`error: the generated test did not run`).
- A run in which no circuit has a summary line has neither. Each circuit of
  it was left out or did not get as far as the checks, and its `skipped`
  line or its `error:` lines say so.

A circuit has a line of its own for a check that did not run on it for
another reason. Such lines are the last under the `== ` line of the circuit.
This is a circuit of `example/` in a run with `-mutate -output Quotient`:

```
== AllInputsUsed
gnarkspect: gnark v0.10.0, R1CS, 3 constraints, 2 public and 1 secret inputs: 0 unconstrained; no hints
gnarkspect: not checked for free hint outputs or free public outputs: no-witness (the package gives no witness for it)
```

- The line names what the circuit was not checked for, then the reason:
  first the word that the `checks` of the
  [`-json` document](command.md#which-checks-ran) have for it, which a
  program can match and which that section explains, then in brackets what
  it says.
- Checks that did not run for different reasons have a line each.
- `checked in part for` in place of `not checked for` is of the checks of
  `-mutate`: the check ran with a witness of the circuit, and another witness
  of it could not be used.
- A reason of the run is not said again under a circuit. A circuit can have
  another reason for the same check: in a run with `-mutate` and no
  `-output`, a circuit without a witness has `no-witness` for both checks.
- A circuit without a summary line has no such line. It was
  [left out](command.md#leaving-a-circuit-out), or it did not get as far as
  the checks, and its `skipped` line or its `error:` lines say why. A circuit
  that has a summary line and `error:` lines as well, because a witness of
  it could not be used, has such a line under them.
- These lines start with `gnarkspect: `, like a summary line, so a report
  that is saved as an allow file still reads as one. They are not findings
  and not errors: the exit status is what it is without them.
- They say whether a check of `-mutate` ran, not how far it went. The line
  of each witness counts the replacements that were tried. Which hints they
  reached, how many of their calls and outputs, and what they left out and
  why, is in the `-json` document alone:
  [How far it went in each hint](hint-mutation.md#how-far-it-went-in-each-hint).

## Packages the run was not given

A run is of the packages it is given. So that its report is not read as one
about every circuit of the module, a run that was given some of the packages
says how many types with a `Define` method the other packages declare, and
names the first of them. The lines come after the types that were passed
over and before the lines about the run. These are the ones of
`gnarkspect ./circuit` in a module that has the package `merkle` as well:

```
note: 2 types that have a Define method are declared in 1 package of the module that the run was not given: 1 in non-test files and 1 in _test.go files. -json lists every such type, under not_in_run. To have a run look at a package, give it to the run; a run on ./... in the directory of go.mod is given every package that is counted here.
note: example.org/zkapp/merkle: not given to the run: Merkle (merkle/merkle.go:8), pathCircuit (merkle/path_test.go:14)
```

The packages and the types are the ones the `-json` document lists as
[`not_in_run`](command.md#packages-the-run-was-not-given), which has the
rules: the packages the go command lists for `./...` in the directory of the
module's `go.mod`, less the ones the run was given, and in them the types
that a run given the package would compile from their zero value or name as
[passed over](#types-that-were-passed-over). None of those packages is
loaded or compiled.

- The first line counts the types and the packages that declare them, the
  types of non-test files apart from those of `_test.go` files. A type of a
  non-test file is one that a run given its package compiles from its zero
  value, or passes over as generic. A type of a test file is one that such a
  run has a circuit of only when a `GnarkspectCircuits` returns one or
  `-circuit` names it; a type that a test wraps a gadget in is among them.
- Under it is a line for each package, with its types and, in brackets, the
  file and the line each is declared at; a type whose declaration was not
  found has the place of its `Define`. The file is named from the directory
  the command is run in.
- The lines say where a type is declared, and that the run was not given
  its package. They do not say that the report has nothing about the type:
  a type that is not generic is counted and named also when a package of
  the run returns a circuit of it from its `GnarkspectCircuits`, and the
  report then has that circuit under the package that returns it. A generic
  type that such a circuit accounts for is not counted.
- A run on `./...` in the directory of `go.mod` is given every package that
  the first line counts. It is not given what the go command does not list
  there, and no line counts that either: a nested module, a directory named
  `testdata`, a directory whose name starts with `_` or `.`, and a file that
  a build constraint leaves out.
- A run that was given every package the go command lists has no such
  line. Neither has a run that was given some of them when no other package
  declares such a type and every file of the others was read: the report
  has no line that says the run looked and found none. The `-json` document
  says it, with `"not_in_run": []`.

The lines stop naming, so that the report of a run on one package of a large
module stays short. What they do not name is counted, and the `-json`
document lists all of it:

- At most 5 packages have a line: first the ones that have a type in a
  non-test file, in the order the go command lists them, then the others.
- A line names at most 5 types, those of non-test files first, and counts
  the others: `, and 7 more`.
- The packages without a line are counted in a last line, with their types:

  ```
  note: and 72 more packages that the run was not given, which have 29 of those types in non-test files and 395 in _test.go files
  ```

  The first line counts the types of every package, with a line or without.

A file that was not read for what it declares has a line after the first.
The files are the ones the `-json` document lists as
[`not_read`](command.md#packages-the-run-was-not-given): a file that cannot
be read, a file that is not a regular file, a file that would take what the
run reads of its package past 16 MiB, and a file that does not parse.

```
note: 3 files of 2 packages of the module that the run was not given were not read for what they declare, and the types declared there are not known: broken/broken.go, broken/other.go, shut/shut.go
```

The types of such a package are not all known, which is not the same as
none: the first line counts the ones that were found, and a package in which
none was found is in this line alone. When no type was found in any package,
this is the only line. It names at most 5 files and counts the others:
`, and 2 more, which -json lists under not_read`.

The names in these lines are those of files the run was not asked to look
at, and a file name can hold a line break. A name of a file, a package or a
type that has a character that is not printable, a space, a comma, a bracket
or a double quote is written in double quotes as a Go string, with a line
break as `\n`: `"merkle/odd\nname.go"`. So each of these lines is one line
that starts with `note: `, whatever the files of those packages are named.
The `-json` document has the name itself, as a JSON string.

A run that did not look says so in one line, in the same place:

- A run with `-circuit` or `-external-circuit` is of the circuits it names:

  ```
  note: the run is of the circuits that -circuit or -external-circuit names: the other types that have a Define method, in the package and in the other packages of the module, were not looked for.
  ```

- When the go command does not list every package of the module, the run
  has not seen them all, and counts none:

  ```
  note: the packages of the module that the run was not given could not be listed, so the types that have a Define method in them are not known; standard error says why.
  ```

  Standard error has
  `gnarkspect: the packages of the module that the run was not given could not be listed, so the report does not name the types in them:`
  and the go command's error.

A run that finds no circuit at all to check has no report, and none of these
lines on either stream.

The lines are not findings and not errors. They are not counted in the last
line and they do not change the exit status. An allow file does not read
them, so a report that is saved as the allow file still reads as one, and no
line of an allow file and no flag takes them out of the report: an entry
about a package the run was not given is not looked at. Where CI has a job
for each package, the report of each job has the lines about the packages of
the other jobs; one job on `./...` has none.

## Types that were passed over

A run without `-circuit` makes a circuit of a type, from its zero value, when
the type's `Define` is written in a non-test file of its package and the type
is not generic. A type that has a `Define` method and is not one of those is
passed over: the report has no `==` line for it, and nothing in the counts
says it is there. So that a report is not read as one about every circuit of
the module, the command names those types after the last package:

```
note: 3 types that have a Define method were passed over, and no line of the report is about them. To have one checked, return a circuit of it from GnarkspectCircuits, in a _test.go file of its package, or give -circuit an expression for it.
note: example.org/zkapp/merkle: Define is in a _test.go file: pathCircuit (merkle/path_test.go:14)
note: example.org/zkapp/rec: generic, so a circuit of it needs type arguments: Outer (rec/outer.go:21)
note: example.org/zkapp/rec: declared in package rec_test; to have one checked, return a circuit of it from a GnarkspectCircuits declared in that package, or give -external-circuit an expression for it: wrapper (rec/outer_test.go:9)
```

The first line says how many types there are and what to do about one. What
it says to do works for a type of the package itself; when every type named
is of an external test package, the line ends after the count, and the line
of those types says what works for them. Under it is a
line for each package and each reason, with the types and, in brackets, the
file and the line each is declared at; a type whose declaration was not found
has the place of its `Define`. The file is named from the directory the
command is run in.

- `Define is in a _test.go file`: the type, or its `Define`, is in a test file
  of the package. Return a circuit of it from
  [`GnarkspectCircuits`](command.md#circuits-that-have-to-be-set-up), or name
  it with `-circuit`, as `-circuit pathCircuit ./merkle`.
- `generic`: the type has type parameters, in a test file or not, and the
  command has no arguments for them. Return an instantiated circuit from
  `GnarkspectCircuits`, as `&Outer[Params]{}`, or give `-circuit` that
  expression.
- `declared in package rec_test`: the type is in the external test package,
  the `_test.go` files of the directory that say `package rec_test`. The
  `GnarkspectCircuits` of the package itself cannot return it, and a
  `-circuit` expression, which is compiled in the package itself, cannot
  name it. Return a circuit of it from a `GnarkspectCircuits` that is
  declared in `package rec_test`, or name it with `-external-circuit`, as
  `-external-circuit wrapper ./rec`:
  [Circuits of an external test package](command.md#circuits-of-an-external-test-package).
  The type is named under the package it tests, as the two share a
  directory. No type of an external test package is compiled from its zero
  value.

A type is not named when `GnarkspectCircuits` returns a circuit of it, or
uses the type's name as a key, which is the rule a type stops being compiled
from its zero value by. The function may be the one of another package of
the run: a generic type declared in one package is accounted for by a
circuit of it that another package returns. A generic type is known by its
name alone: a type that a function declares under the same name, and that
has type arguments, counts as it. A type that is not generic is known by
what it is, whatever a function calls a type of its own. The function of an
external test package accounts in the same way for the types of that
package. It also accounts for a type of the package it tests whose `Define`
is in a `_test.go` file, by returning a circuit of that type. When the `GnarkspectCircuits` of a package
did not return, because it failed (`error: GnarkspectCircuits: ...`) or
because the generated test did not run
(`error: the generated test did not run`), the run does not know what it
returns: no type of that package is named but those of its external test
package, and no generic type that a package of the run declares in a
non-test file, since that function may be the one that returns a circuit of
it. When the function that did not return is the one of an external test
package, no type of that package is named, and no type of the package it
tests either. A package that the go command
[could not load](command.md#a-package-that-does-not-load) may have the
function, and the run does not know what it returns either: no such generic
type is named. A package without the function has its types named all the same. A run with `-circuit` is of the
circuits it names, and has no such lines.

The lines are not findings and not errors. They are not counted in the last
line, they do not change the exit status, and an allow file does not read
them: a report that is saved as the allow file still reads as one. With
`-json` the types are in the `passed_over` list of the
[document](command.md#json-output), which also has the ones the allow file
accepts.

A type that is not there to be checked, such as one that a test wraps a
gadget in, is taken out of these lines by a line of the allow file, under
the `#` line of its package:

```
# example.org/zkapp/merkle
passed over: pathCircuit
```

The first line then counts the types that are left, and a run in which none
is left has no such lines. The entry is an error once the run passes over no
type of that name; see
[A type that is not there to be checked](command.md#a-type-that-is-not-there-to-be-checked).

A run that finds no circuit at all to check ends with exit status 2 and an
error on standard error. The types that were passed over are named
under that error, on standard error as well, and after them the entries of
the allow file that match nothing:

```
gnarkspect: no type in example.org/zkapp/merkle has a Define(frontend.API) error method; a circuit defined in a _test.go file has to be returned by GnarkspectCircuits or named with -circuit
note: 1 type that has a Define method was passed over, and no line of the report is about it. To have it checked, return a circuit of it from GnarkspectCircuits, in a _test.go file of its package, or give -circuit an expression for it.
note: example.org/zkapp/merkle: Define is in a _test.go file: pathCircuit (merkle/path_test.go:14)
```

The types are found the way the circuit types are, by reading the source: a
method named `Define` with one parameter written `pkg.API`, or with a name the
package has declared for that, and the result `error`. No types are checked,
and a test file that does not parse is passed over without a word. So is a
file that a build constraint leaves out of the build: a type in a file that
starts with `//go:build integration` is named only by a run that has the tag,
as with `GOFLAGS=-tags=integration`.

Both searches go by what is written: a method named `Define`, declared on
the type by its name, in a file they read. A `Define` written on an alias
of a type of the package (`type helper = real`) is taken for the type's, and
the type is named as `real`. A type is in no line, neither
compiled nor named, when:

- it has `Define` through a type it embeds, as
  `type Wrapper struct{ Base; Extra frontend.Variable }` has the one of
  `Base`;
- its `Define` takes `API` by a dot import
  (`import . "github.com/consensys/gnark/frontend"`);
- its `Define` is in a file that imports `"C"`, which neither search reads;
- it is in a non-test file and its receiver is written with brackets around
  the type, as `func (c *(Transfer)) Define`, which the search for the types
  to compile does not look through.

`-circuit` and `GnarkspectCircuits` take a circuit of any of them. A type
that embeds a circuit and is returned by `GnarkspectCircuits` accounts for
itself only: the type it embeds stays named where it was.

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

With `-mutate`, a circuit the module gives a witness for has more lines under
these: one for each witness, which starts with `gnarkspect: witness 1 of 2:`,
and under it the lines of what solving the circuit with other values found.
The last line of the report then counts those circuits too. They are in
[hint-mutation.md](hint-mutation.md#from-the-command).

## Comparing two runs

`gnarkspect -compare old.json new.json` prints no report. It prints a line
for each change from one document of `-json` to the other, then a line that
counts them. [Comparing two runs](command.md#comparing-two-runs) has where
this comes from, the words, and when each is said:

```
worse: check-ran-less: Bits in example.org/zkapp/circuit: free-hint-output: old ran, new not-run (no-witness)
neither: check-reason: Bits in example.org/zkapp/circuit: free-public-output: old not-run (no-output), new not-run (no-witness)
worse: gone-witness: Bits in example.org/zkapp/circuit: witness 1: not in the new document
worse: gone-circuit: Legacy in example.org/zkapp/circuit
worse: hint-checked-less: Limbs in example.org/zkapp/circuit: witness 1: hint example.org/zkapp/circuit.toLimbs: many-outputs: old 0 of 1 calls and 0 of 44 mutations, new 1 of 1 calls and 0 of 25 mutations
worse: new-finding: Transfer in example.org/zkapp/circuit: unconstrained-input:Amount
gnarkspect: 5 worse, 0 better, 1 neither, 0 not comparable
```

A line is made of parts with `: ` between them:

- the verdict, `worse`, `better`, `neither` or `not-comparable`, and the
  change, so that a program can match the start of a line;
- where the change is: the circuit and its package (`Bits in
  example.org/zkapp/circuit`), then for what `-mutate` did the witness
  (`witness 1`) and the hint (`hint example.org/zkapp/circuit.toLimbs`). A
  line about the exit status has none of these;
- what changed there: the check, the key of the finding, or the reason of
  `not_checked`;
- what each document has, where there is something to say:
  - `old ...`, `new ...`: the exit status, the status of a check with its
    reason in brackets, or the calls and the mutations of its hint a reason
    holds for;
  - of a witness, `not in the new document` or `could not be used in the
    new run`, and the same of the old;
  - of a finding that is new or gone and is not counted, `allowed` or `of
    gnark's own hint`;
  - of a hint that is new or gone, `not checked: ` and the reasons of its
    `not_checked`, when it has one;
  - of a circuit that is new or gone, the reason the other document passes
    over a type of its name: `the new document passes over a type of this
    name: test-file`;
  - of a part that is not comparable because a document does not have it,
    which document that is: `the old document has no checks`, `the new
    document has no such check`, `neither document has hints`. Another
    part that is not comparable has `old ...`, `new ...`, as above.

The line about the exit status comes first. Then the changes are in the
order of the names of the packages, and in a package in that of the names
of the circuits. Those of a circuit are: that it is new or gone; its
checks, in the order the old document has them, then those only the new one
has; its findings in the order of their keys; then what changed of its
witnesses, in the order of their numbers: that a witness is gone or new, or
the hints of one that both runs could use, in the order of their names,
each with its reasons in the order the old document has them, then those
only the new one has.

The last line counts the changes of each verdict. It is there when nothing
changed, with each count 0.
