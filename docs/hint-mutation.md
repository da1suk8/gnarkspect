# Hint mutation (prototype)

What `gnarkspect.MutateHints` was measured to find and not to find, and what
it has to work around in gnark. Run on 2026-12-08, and on 2026-12-09 for the
public inputs named as outputs; nothing here is from memory. The function is a
prototype. The command runs it with `-mutate`, on the circuits a module gives
a witness for: see [From the command](#from-the-command).

## What it is

`Analyze` reads a compiled system. `MutateHints` solves one, with a witness,
once as it is and then once for every mutation: the outputs of one hint call
are replaced, and the solver says whether every constraint still holds. An
accepted mutation is a second assignment for the same inputs, with the values
to show for it:

```
gnarkspect: gnark v0.9.0, 3 hint calls, 2 of gnark's own left as they are; 17 of 17 mutations tried: 1 accepted
free-hint-output: outputs 0, 1 of hint "github.com/da1suk8/gnarkspect/internal/circuits.DivModHint" can be 2, 7 in place of 3, 2 with every constraint still satisfied (inputs 17, 5)
```

That is `internal/circuits.UnboundedRemainder`: a quotient and a remainder
from a hint, both held to 8 bits, the remainder not held below the divisor.

A second kind of finding needs to be asked for. `MutateOptions.Outputs` names
the public inputs that are results of the circuit, and for each of them
mutations that move it along with a hint output are tried as well
([below](#public-inputs-named-as-outputs)):

```
gnarkspect: gnark v0.9.0, 3 hint calls, 2 of gnark's own left as they are, "Quotient" named as an output; 71 of 71 mutations tried: 1 accepted
free-public-output: public input "Quotient" can be 2 in place of 3 for the same secret inputs, with outputs 0, 1 of hint "github.com/da1suk8/gnarkspect/internal/circuits.DivModHint" 2, 7 in place of 3, 2 (inputs 17, 5)
```

## From the command

`gnarkspect -mutate` does this for every circuit the module gives a witness
for, and prints what it finds under the circuit. The command cannot make a
witness itself, so a package says what its circuits are solved with: a
function named `GnarkspectWitnesses` in one of its `_test.go` files, beside
[`GnarkspectCircuits`](command.md#circuits-that-have-to-be-set-up) if it has
one. This is the one of [`example/`](../example/circuits_test.go):

```go
func GnarkspectWitnesses() map[string][]frontend.Circuit {
	return map[string][]frontend.Circuit{
		// 15 = 3⋅5 + 0. The remainder is the output the circuit drops.
		"OneHintOutputUnused": {&OneHintOutputUnused{Total: 15, Parts: 5}},
		// 17 = 3⋅5 + 2, and 2⋅5 + 7 as well.
		"RemainderNotBounded": {&RemainderNotBounded{Total: 17, Parts: 5, Quotient: 3}},
	}
}

func init() {
	solver.RegisterHint(divMod)
}
```

- A key is the name a circuit is reported under, after `==`. The values are
  that circuit with its inputs set to values that satisfy it, the way
  `frontend.NewWitness` takes them: one for each witness to solve the circuit
  with. A finding is about the witness it was found with, so a circuit with
  branches wants a witness for each.
- A circuit that is not named is checked as without `-mutate`, and so is a
  package without the function; the report says so under each such circuit
  that has a summary line. A key that is the name of no circuit is an
  error, and so is `-mutate` when no package of the run has the function.
- The solver needs the function of every hint a circuit calls. gnark registers
  its own. A hint of the module that is handed to the prover with
  `solver.WithHints`, and registered nowhere, is registered for the run in an
  `init` of a `_test.go` file, as above. A hint the solver lacks is an error
  that names it.
- Like `GnarkspectCircuits`, the function is in the package itself, not in
  `package x_test`; it needs nothing from gnarkspect; and it is compiled
  whenever the package's tests are.

```bash
gnarkspect -mutate -output Quotient
```

```
# github.com/da1suk8/gnarkspect/example
== AllInputsUsed
gnarkspect: gnark v0.10.0, R1CS, 3 constraints, 2 public and 1 secret inputs: 0 unconstrained; no hints
gnarkspect: not checked for free hint outputs or free public outputs: no-witness (the package gives no witness for it)
== OneHintOutputUnused
gnarkspect: gnark v0.10.0, R1CS, 2 constraints, 2 public and 0 secret inputs: 0 unconstrained; 2 hint outputs: 1 unused
unused-hint-output: output 1 of hint "github.com/da1suk8/gnarkspect/example.divMod" is read by no constraint and no other hint (wire 4)
note: hint "github.com/da1suk8/gnarkspect/example.divMod" is passed to NewHint at circuit.go:67 and circuit.go:94; a compiled system does not record which call a finding is about, and it may be one that is not listed
gnarkspect: witness 1 of 1: 1 hint call; 15 of 15 mutations tried: 2 accepted
free-hint-output: output 1 of hint "github.com/da1suk8/gnarkspect/example.divMod" can be 1 in place of 0 with every constraint still satisfied (inputs 15, 5)
gnarkspect: not checked for free public outputs: no-output (no name given with -output is a public input of it)
== OneInputUnused
gnarkspect: gnark v0.10.0, R1CS, 2 constraints, 2 public and 1 secret inputs: 1 unconstrained; no hints
circuit.go:37: unconstrained-input: public input "Nonce" (wire 2) appears in no constraint
gnarkspect: not checked for free hint outputs or free public outputs: no-witness (the package gives no witness for it)
== RemainderNotBounded
gnarkspect: gnark v0.10.0, R1CS, 21 constraints, 3 public and 0 secret inputs: 0 unconstrained; 18 hint outputs: 0 unused
gnarkspect: witness 1 of 1: 3 hint calls, 2 of gnark's own left as they are, "Quotient" named as an output; 71 of 71 mutations tried: 1 accepted
free-public-output: public input "Quotient" can be 2 in place of 3 for the same secret inputs, with outputs 0, 1 of hint "github.com/da1suk8/gnarkspect/example.divMod" 2, 7 in place of 3, 2 (inputs 17, 5)
note: hint "github.com/da1suk8/gnarkspect/example.divMod" is passed to NewHint at circuit.go:67 and circuit.go:94; a compiled system does not record which call a finding is about, and it may be one that is not listed
== SliceOfInputs
gnarkspect: gnark v0.10.0, R1CS, 1 constraints, 1 public and 3 secret inputs: 0 unconstrained; no hints
gnarkspect: not checked for free hint outputs or free public outputs: no-witness (the package gives no witness for it)
gnarkspect: a circuit without a finding is not shown to be sound; what each check has shown: https://github.com/da1suk8/gnarkspect/blob/main/docs/checks.md#what-no-finding-says
gnarkspect: 5 circuits in 1 package: 1 with unconstrained inputs, 1 with unused hint outputs, 0 could not be checked; 2 mutated: 1 with free hint outputs, 1 with free public outputs
```

`RemainderNotBounded` is the division of [What it is](#what-it-is) with its
quotient published. Both checks on the compiled system pass it, and so does
`-mutate` without `-output`: the witness fixes the quotient, and the remainder
follows from it.

- Each witness has a line under the summary line of its circuit: the hint
  calls the solver made, how many of them were of gnark's own hints, and how
  many replacements were tried and accepted. Its findings follow. The last
  line of the report counts the circuits that were solved with a witness, and
  those with a finding of each kind.
- A circuit on which one of the two checks did not run, for a reason that is
  its own and not the run's, says so in the last lines under its summary,
  with the reason:
  [Checks that did not run](report.md#checks-that-did-not-run). Three
  circuits of the example have no witness, and `OneHintOutputUnused` has no
  public input named `Quotient`, so nothing of it was moved.
- A `note:` line under the first finding of a circuit lists where the source
  passes the hint to `NewHint`. `divMod` is called in two places, one in each
  circuit, and both are listed under each: which call a finding is about is
  not recorded. See [What it prints](report.md) for how the calls are found
  and which are not.
- `-output` names a public input that is a result of the circuit
  ([below](#public-inputs-named-as-outputs)), and may be repeated. A name goes
  for every circuit with a witness that has a public input of that name. A
  name none of them has is an error: left alone, a misspelt name would turn
  the check off without a word.
- `-gnark-hints` replaces what gnark's own hints return as well, and lists
  what that finds ([gnark's own hints](#gnarks-own-hints)).
- `-mutate-runs` is how many replacements are tried for one witness at most.
  The default is the library's, 1000. A run that stops short says so in the
  line of the witness: `40 of 87 mutations tried`. The replacements that
  move a public input named with `-output` are tried after the others, so a
  run that stops short may have tried none of them.
- Findings about the same outputs of one hint, in calls that were given other
  inputs, share a line, which ends with `; likewise in 2 other calls`. A
  circuit that calls a hint in a loop has one for every turn. `-each` prints
  a line for each.
- A witness that could not be used is an `error:` line that says why: it does
  not satisfy the circuit, it is of another type, a hint has no function.

The exit status is 1 when a `free-public-output` is found, as it is for an
unconstrained input: the same secret inputs prove another public result. A
`free-hint-output` is listed and counted and leaves the exit status alone.
Many of them are how a library is written, the inverse `IsZero` asks for
when its input is 0 among them, and the command cannot tell those from a
defect ([Not done](#not-done)); it hides none of them. A witness that could
not be used makes the status 2.

### Accepting a finding

A finding of either kind is accepted like any other: its line is copied into
the [`-allow` file](command.md#accepting-a-finding), under the `#` and `==`
lines it was printed under. A whole report can be saved as the file.

```
# github.com/da1suk8/gnarkspect/example
== OneHintOutputUnused
// The remainder is dropped on purpose.
free-hint-output: output 1 of hint "github.com/da1suk8/gnarkspect/example.divMod" can be 1 in place of 0 with every constraint still satisfied (inputs 15, 5)
```

- What is read is the check, the output numbers, the name of the hint and,
  for a `free-public-output`, the name of the public input. The values and
  the inputs of the call are not read. They come from the witness, and a
  witness made of random values has others on every run.
- So an entry accepts those outputs in every call of the hint, under every
  witness of the circuit. A compiled system does not record where a hint was
  called from, and an entry cannot be narrower than that.
- An accepted finding is counted in the line of its witness, `; 1 finding
  allowed`, and no longer listed or counted in the last line.
- An entry that matches nothing is an error, with exit status 2, as for the
  other checks. What a run finds depends on how it is made: without `-output
  Quotient` the finding about `Quotient` is not looked for, and its entry
  matches nothing. Keep the flags of the run with the file. A run without
  `-mutate` solves nothing and does not look at the entries of these two
  checks, so one file serves a run with it and a run without.
- An entry under a circuit whose witness could not be used is not reported:
  the run has the error to report, and nothing to say about the entry.

### JSON

With [`-json`](command.md#json-output), a circuit that has a witness has
`mutations`, one object for each witness. This is `RemainderNotBounded` in
the run above:

```json
"mutations": [
	{
		"witness": 1,
		"hint_calls": 3,
		"gnark_hint_calls": 2,
		"gnark_hints_mutated": false,
		"hint_calls_not_seen": 0,
		"outputs": [
			"Quotient"
		],
		"mutations": 71,
		"tried": 71,
		"accepted": 1,
		"rejected": 70,
		"undecided": 0,
		"hints": [
			{
				"hint": "github.com/consensys/gnark/std/math/bits.nBits",
				"in_gnark": true,
				"calls": 2,
				"calls_tried": 0,
				"hint_outputs": 16,
				"hint_outputs_tried": 0,
				"mutations": 0,
				"tried": 0,
				"accepted": 0,
				"rejected": 0,
				"undecided": 0,
				"public_mutations": 0,
				"public_tried": 0,
				"public_undecided": 0,
				"not_checked": [
					{
						"reason": "no-gnark-hints",
						"calls": 2,
						"mutations": 0
					}
				]
			},
			{
				"hint": "github.com/da1suk8/gnarkspect/example.divMod",
				"calls": 1,
				"calls_tried": 1,
				"hint_outputs": 2,
				"hint_outputs_tried": 2,
				"mutations": 71,
				"tried": 71,
				"accepted": 1,
				"rejected": 70,
				"undecided": 0,
				"public_mutations": 54,
				"public_tried": 54,
				"public_undecided": 0,
				"not_checked": []
			}
		],
		"findings": [
			{
				"check": "free-public-output",
				"hint": "github.com/da1suk8/gnarkspect/example.divMod",
				"outputs": [
					0,
					1
				],
				"inputs": [
					"17",
					"5"
				],
				"calls": 1,
				"from": [
					"3",
					"2"
				],
				"to": [
					"2",
					"7"
				],
				"public_input": "Quotient",
				"public_from": "3",
				"public_to": "2",
				"key": "free-public-output:Quotient@github.com/da1suk8/gnarkspect/example.divMod#0,1",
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
	}
]
```

- `witness` counts the witnesses of the circuit from 1. A witness that could
  not be used has `error` in place of everything else.
- The numbers are those of the witness's line. `outputs` are the names given
  with `-output` that the circuit has. `undecided` counts the replacements
  under which a hint failed, or the solver made no call with the inputs they
  are about, so that the constraints did not decide them.
- `hints` says, for each hint the solver called, how far the replacements
  went in its calls, and what of them no constraint was asked about and why:
  [How far it went in each hint](#how-far-it-went-in-each-hint).
- A finding has its `check`, the `hint`, the `outputs` that were replaced, the
  `inputs` of the call, how many `calls` had those inputs, and the values
  `from` the hint and the ones it was replaced `to`. A `free-public-output`
  has the `public_input` that moved and its two values as well. Values are
  decimal strings, because no JSON number holds a field element, and are
  reduced modulo the field: what the text prints as -1 is the order of the
  field less 1 here. `call_sites` are where the source passes the hint to
  `NewHint`, as for a [hint output](command.md#json-output), and are left out
  when none was found.
- `key` is what `MutationReport.Allow` takes. An accepted finding is listed
  with `"allowed": true`, and one about a hint of gnark's own with
  `"in_gnark": true`. Each finding is listed on its own, the ones that share
  a line in the text too.
- `summary` has `mutation` in a run with `-mutate`: the `circuits` that were
  solved with a witness, and how many are `with_free_hint_outputs` and
  `with_free_public_outputs`.
- A name given with `-output` that no circuit with a witness has is listed in
  `outputs_not_found`, and printed on standard error as without `-json`.
- Whether the two checks ran on a circuit is in its `checks`, for a circuit
  without a witness too, which has no `mutations`: `not-run` with the reason
  `no-witness`. A circuit that was solved and had nothing replaced, because
  the hint calls the run saw are all of gnark's own hints, has `not-run` as
  well, with `no-gnark-hints`. See [Which checks ran](command.md#which-checks-ran).

### How far it went in each hint

`checks` says whether a check of `-mutate` ran on a circuit. `hints` says how
far it went inside it, witness by witness: one object for each hint the
solver called, in the order of their names, the hints of gnark's own among
them. Above, the two calls of gnark's `nBits`, which `api.ToBinary` makes,
were left as they are, and all 71 replacements of the one call of `divMod`
were tried.

- `hint` is the name of the hint function, and `in_gnark` is there for one
  of gnark's own. Calls the run did not see are under the name of the
  function registered under the id they call, which is the one the solver
  ran.
- `calls` counts the calls the solver made of the hint, the ones the run did
  not see among them, and `hint_outputs` the values those calls returned.
  `calls_tried` and `hint_outputs_tried` count the ones that a replacement
  which was tried was about, decided or not. Calls of one hint with equal
  inputs are replaced together, and each of them is counted.
- `mutations`, `tried`, `accepted`, `rejected` and `undecided` are the numbers
  of the witness, for the calls of this hint. `public_mutations`,
  `public_tried` and `public_undecided` are the part of them that moves a
  public input named with `-output`. Those are tried after the others.
- `not_checked` says what of the calls no constraint was asked about, and
  why: one entry for each reason of the table below that holds, in the
  order of the table, with the `calls` it holds for and the `mutations` it
  is about. It is `[]` when none holds.

A hint call is in one object, and in one only. The `calls` of the objects
add up to `hint_calls` and `hint_calls_not_seen`, and their `hint_outputs` to
the `hint_outputs` of the circuit when its `hints_checked` is true. Their
other numbers add up to those of the witness.

| `reason` | `calls` | `mutations` |
|---|---|---|
| `no-gnark-hints` | Calls of a hint of gnark's own, left as they are without `-gnark-hints`. Nothing they returned was replaced. | 0 |
| `calls-not-seen` | Calls the solver made without the run seeing them, so that nothing they returned was replaced. gnark v0.9.0 calls the hint of a commitment that way. | 0 |
| `many-outputs` | Calls with more than 4 outputs. Each output is replaced on its own, and no two of them together. | 0 |
| `no-nonzero-input` | Calls with 2 to 4 outputs and no input that is not 0. One output of a pair is moved by an input of the call, so no two are changed together. | 0 |
| `many-inputs` | Calls with 2 to 4 outputs and more than 4 different inputs that are not 0. Pairs are moved by the first 4 of them alone. | 0 |
| `mutate-runs` | Calls with replacements that were not tried: the run reached `-mutate-runs`, 1000 unless it is given, first. | the replacements not tried |
| `hint-failed` | Calls with replacements under which a hint returned an error or panicked. The solve failed in the hint, which does not say whether the constraints hold. | those replacements, which are undecided |
| `call-not-made` | Calls with replacements under which the solver made no call with the inputs they are about, so that nothing was replaced. That is a public input named with `-output` that is an input of the call, or a hint before the call that does not return the same values twice. | those replacements, which are undecided |

- A reason with 0 `mutations` is about replacements that were never made.
  No number counts them, and none counts the values that the library has no
  replacement for at all: those are said in
  [Changing one output is not enough](#changing-one-output-is-not-enough)
  and [What it cannot see](#what-it-cannot-see).
- The solver runs every hint call of a system on every solve, so a witness
  that could be used made every call there is. One that could not be used
  has `error` and no `hints`.
- Lookup tables and batch inversion are not hint calls, and have no object.
- `undecided` in the `checks` of a circuit is `hint-failed` or
  `call-not-made` here, for every replacement of the check.
- The text report has none of this but the line of each witness, which
  counts the replacements and the calls of gnark's own hints and of hints
  not seen.

### From a test

A test that calls `MutateHints` itself has the same to work with.
`FreeHintOutput.Key` is the key of a finding, `MutationReport.Allow` sets
aside the findings with the keys it is given and returns the keys that
matched nothing, and `MutationReport.Lines` are the lines as the report puts
them together. A hint the solver has no function for comes back as a
`*MissingHintError` with the names. `PublicInputs` lists the names
`MutateOptions.Outputs` takes. `MutationReport.NbPublicMutations`,
`NbPublicTried` and `NbPublicUndecided` count, among the mutations, the ones
that move a public input named in `Outputs`: a run that `MaxRuns` cut short
may have tried none of them. `MutationReport.Hints` has a `MutatedHint` for
each hint, with the numbers of [How far it went in each hint](#how-far-it-went-in-each-hint)
and its `NotChecked` reasons, whose words are the constants
`NotCheckedGnarkHints` to `NotCheckedCallNotMade`.

## Changing one output is not enough

The first version of the idea was to move one output by 1. On the circuit
above that finds nothing, and the reason is general: a value tied to another
by an equation cannot move alone.

| Mutation of (quotient, remainder) = (3, 2), for 17 / 5 | `UnboundedRemainder` | `BoundedRemainder` |
|---|---|---|
| (3, 3) | rejected | rejected |
| (4, 2) | rejected | rejected |
| (2, 7) | **accepted** | rejected |

The same on R1CS and SparseR1CS, on gnark v0.9.0 and v0.16.5. So the mutations
tried are of two kinds: one output replaced (by itself plus 1, minus 1, its
negation, 0, 1), and two outputs of one call moved together, one by 1 and the
other by an input of the call the other way. The second kind is aimed at
exactly this division. It is a catalogue, and a relation it has no entry for
goes unseen.

## What it cannot see

- **A result pinned by a public input that is not named as an output.** gnark
  has no outputs: what a circuit computes and publishes is a public input like
  any other, fixed by the witness, and a mutation that keeps the witness as it
  is cannot move it. With the quotient above asserted equal to a public input
  (`internal/circuits.PublishedQuotient`), none of the 17 mutations is
  accepted, and the circuit still accepts 2 as the quotient of 17 by 5 when
  given 2. Tools for circom ask whether the outputs are determined by the
  inputs; a gnark system has to be told which public inputs are the outputs,
  and `MutateOptions.Outputs` is where. With `Quotient` named, the mutations
  of the [next section](#public-inputs-named-as-outputs) move it along with
  the hint, and the case is seen: `Quotient` can be 2 with the hint returning
  2 and 7. Still not seen: a result nobody named; a result computed from a
  hint output in a way the catalogue has no entry for (twice the quotient, a
  hash of it); and a result that is also an input of the hint whose output it
  pins, since moving it changes the call's inputs and the mutation comes out
  undecided.
- **A branch the witness does not take.** A finding is about one witness.
- **What is not a hint.** `api.Div` calls no hint on v0.16.5: the solver gets
  the quotient from the constraint itself. Lookup tables and batch inversion
  are instructions of their own.

## Public inputs named as outputs

For each public input named in `MutateOptions.Outputs`, three more kinds of
mutation are tried after the two above, each moving that input in the witness
together with outputs of one hint call:

| Kind | What moves | For a result that is |
|---|---|---|
| one output replaced by one of its five values, the public input set to the same value | the output and the input together | the hint output itself (`hint-raw`, `ci-smoke`) |
| the pair above, the public input moved by what one of the two outputs is moved by | the pair and the input | the quotient, or the remainder (`hint-remainder`) |
| one output replaced by one of its five values, the public input set to 0, 1, itself plus 1 or itself minus 1 | the output and the input, apart | computed from the output, as a flag is from an inverse (`zero-test`) |

A mutation that leaves the public input as it is, or that an earlier kind
already has, is left out. The witness is taken apart with `Vector()` and put
back together with `witness.New` and `Fill` for each such mutation; the one
given to `MutateHints` is never written to. An accepted mutation is reported
as `free-public-output`, with the input and both values: the same secret
inputs prove another public result.

Measured on 2026-12-09 on the labelled fixtures of
[shramee/zk-audit](https://github.com/shramee/zk-audit) (`testdata/`), each
compiled to R1CS on BN254 with the gnark the fixture pins (v0.14.0), with a
valid assignment made by hand. "Before" is the run of the same day with the
witness fixed. It saw the defect in 1 of the 6 defective circuits,
hint-helper: 4 went unseen for the reason above, and limb-unchecked for one of
its own. The two safe circuits are the control. The output named is the public
input each circuit's comment calls its result.

| Fixture | Label | Output named | Before: mutations, accepted, findings | After: mutations, accepted, findings |
|---|---|---|---|---|
| hint-remainder, 17 / 5 | bug: remainder never bounded, `Quotient` published | `Quotient` | 17, 0, 0 | 71, 2, **1**: `Quotient` 2 with (q, r) = (2, 7) |
| safe-hint, 17 / 5 | ok: r < Size | `Quotient` | 17, 0, 0 | 71, 0, 0 |
| hint-raw, Seed 41 | bug: `Score` is the hint output, nothing ties it to Seed | `Score` | 5, 0, 0 | 26, 5, **1**: `Score` 43 in place of 42 |
| ci-smoke, Square 49 | bug: `RootVal` never squared | `RootVal` | 5, 0, 0 | 26, 5, **1**: `RootVal` 8 in place of 7 |
| zero-test, Value 7 Blocked 0 | bug: `Value⋅blocked == 0` missing | `Blocked` | 5, 0, 0 | 18, 1, **1**: `Blocked` 1 with the inverse 0 |
| zero-test, Value 0 Blocked 1 | the same | `Blocked` | 2, 2, 1 (the inverse of 0) | 7, 2, the same 1 |
| safe-zero, Value 7 Blocked 0 | ok | `Blocked` | 5, 0, 0 | 18, 0, 0 |
| safe-zero, Value 0 Blocked 1 | ok | `Blocked` | 2, 2, 1 (the inverse of 0) | 7, 2, the same 1 |
| hint-helper, Reading 5 | bug: bits neither boolean nor recomposed | `Parity` | 18, 15, 7 (bits 0 to 6) | 62, 18, 8: the 7, and `Parity` 2 with bit 7 as 2 |
| limb-unchecked, Amount 2^32 + 5 | bug: high limb never bounded | none: `Amount` is an input | 12, 0, 0 | 12, 0, 0 |

The four that were unseen are seen, which makes 5 of the 6, and the safe
circuits accept nothing new.
The finding about the inverse of 0 under Value 0 is the one `IsZero` is known
for, in the defective and the safe circuit alike; it is `free-hint-output`,
not a result that moved. `limb-unchecked` needs a mutation that moves the low
limb by 1 and the high one by 1/2^32, which no kind has.

The same three kinds on `internal/circuits`, on R1CS and SparseR1CS, on
gnark v0.9.0 and v0.16.5: `PublishedQuotient` 71 mutations, 1 accepted;
`PublishedHintOutput` 26 and 5; `PublishedZeroFlag` 10 and 2, one finding
each. The counts are in `mutate_test.go`, with how they come about.

## What gnark offers, v0.9.0 to v0.16.5

| | |
|---|---|
| `IsSolved(witness.Witness, ...solver.Option) error` on the compiled system | every release, same signature |
| `solver.OverrideHint`, `GetRegisteredHints`, `GetHintID`, `GetHintName` | every release |
| `solver.WithNbTasks` | not in v0.9.0. The solver runs a level of instructions on several goroutines, and there the order of hint calls cannot be fixed |
| `System.Levels` | `[][]int` in v0.9.0 and v0.10.0, `[][]uint32` from v0.11.0 |
| `UnsatisfiedConstraintError` | one type for each curve |
| `Groth16Commitment.HintID`, `PlonkCommitment.HintID` | in v0.9.0, gone in v0.16.5 |
| `witness.Witness.Vector()`, `Public()`; `witness.New`, `Witness.Fill` | every release, same signatures. `Vector()` is a slice of the field's own element type, one per curve, so it is read through reflection and the `BigInt` method every element type has; `Fill` takes `*big.Int` through `SetInterface` |
| `Field()`, `GetNbPublicVariables()`, `VariableToString()` on the compiled system | every release. The names are the ones `Analyze` prints, and what `Outputs` takes; R1CS has the constant wire first, SparseR1CS does not |
| `frontend.NewWitness(assignment, field)`, `solver.RegisterHint` | every release, same signatures. The command makes its witnesses with the first, and a package registers its hints with the second |
| the solver's error for a hint it has no function for | `solver missing hint(s): [...]` on every release, with the names in the order of a map. `MissingHintError` has them in the order the circuit calls them |

What follows from it:

- **Calls are told apart by their inputs.** A hint function is handed its
  inputs and nothing else, and neither the order of calls nor the levels can
  be relied on across releases. Calls of one hint with equal inputs are
  mutated together and reported as one, and a finding has no wire id.
- **A failed solve is sorted by what the wrappers saw**, not by the type of
  the error: if a hint returned an error or panicked, or the solver made no
  call with the inputs the mutation is about, the mutation is undecided;
  otherwise a constraint rejected it.
- **gnark's logger is turned off for the run.** The solver logs a failed solve
  as an error through the global logger, which `solver.WithLogger` does not
  reach.
- **A hint registered under an id of its own is not seen.** v0.9.0 registers
  the commitment placeholder that way (`solver.RegisterNamedHint`), so a
  circuit with a commitment reports `1 not seen` there.
  `MutationReport.NbUnseen` is how many more hint instructions the system
  has than calls the wrappers saw. `MutationReport.Hints` makes the same
  comparison id by id, and puts the calls not seen under the name of the
  function registered under their id:
  `frontend/cs.Bsb22CommitmentComputePlaceholder` on v0.9.0.

## gnark's own hints

Measured on v0.16.5 with `GnarkHints` set, each gadget in a circuit of its
own:

| Circuit | Hint calls | Mutations | Accepted | Undecided | What was accepted |
|---|---|---|---|---|---|
| `api.IsZero(0)` | 1 | 2 | 2 | 0 | the output of `solver.InvZeroHint` for 0 |
| `api.IsZero(5)` | 1 | 5 | 0 | 0 | |
| `api.Div(6, 3)` | 0 | 0 | 0 | 0 | |
| `api.Cmp(3, 5)` and `api.AssertIsLessOrEqual(3, 5)` | 765 | 1028 | 2 | 0 | the same, in 755 calls |
| `api.ToBinary(13)`, 254 bits | 1 | 511 | 0 | 0 | |
| `emulated.Field.Mul(6, 7)` in secp256k1's base field, R1CS | 35 | 373 | 13 | 5 | `internal/hints.Randomize`; outputs 1 to 4 of `emulated.mulHint` |
| the same, SparseR1CS | 35 | 517 | 11 | 228 | `Bsb22CommitmentComputePlaceholder`; outputs 1 to 4 of `emulated.mulHint` |

The first four rows are the same on both shapes. Everything accepted is how
the library is written: the inverse of zero is a value `IsZero` does not need,
the outputs of `mulHint` are the ones `Analyze` already counts as unused, and
the other two stand in for a challenge and a commitment the proof system
fixes outside the constraints. Not one accepted mutation in a gadget that
decomposes bits. This is why gnark's own hints are left alone unless asked
for.

The 1028 solves of the comparison circuit (5077 constraints, R1CS) took 0.3
seconds.

Measured again on 2026-12-09 on a Groth16 circuit of our own, gnark v0.16.3
on BN254: two EdDSA verifications, about twenty Poseidon2 hashes, nine 32-bit
decompositions and eight `IsZero`, 28,596 R1CS constraints, 34 hint calls, all
of them gnark's. With `GnarkHints` off there is nothing to try. With it on,
3,088 mutations were tried in 8.4 seconds, 2 were accepted, and the one finding
was the inverse of zero again: in the circuit's own `IsZero` and in the
`IsZero` pair with which `eddsa.Verify` compares a point to the identity. The
same on SparseR1CS (47,950 constraints), in 2.6 seconds. A second witness that
takes the other branch of the circuit changed nothing but the count of
mutations.

## Not done

- The command takes a witness from `GnarkspectWitnesses` and nowhere else.
  The tests a module already has make witnesses as well, for `test.Assert` or
  for a prover, and the command does not borrow those.
- `-output` is a name for the whole run. Where one circuit has a result under
  a name and another an input under the same name, the command line cannot
  tell them apart; `-circuit` narrows a run to the one that is meant.
- A finding about the inverse of 0, or a value a selector of 0 drops, reads
  like one about a defect. Telling them apart would take looking at whether
  the accepted mutation changed any wire but the hint's outputs. Until then
  the command lists every `free-hint-output` and fails on none.
- A key has the hint and the outputs, not the call: an entry of the allow
  file accepts those outputs wherever the circuit calls the hint.
- A result computed from a hint output outside the catalogue: twice the
  quotient, a limb moved by 1/2^32.
- An output that nothing reads is reported by both checks.
