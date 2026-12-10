# Hint mutation (prototype)

What `gnarkspect.MutateHints` was measured to find and not to find, and what
it has to work around in gnark. Run on 2026-12-08, and on 2026-12-09 for the
public inputs named as outputs; nothing here is from memory. The function is a
prototype: the library has it, the command does not.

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

What follows from it:

- **Calls are told apart by their inputs.** A hint function is handed its
  inputs and nothing else, and neither the order of calls nor the levels can
  be relied on across releases. Calls of one hint with equal inputs are
  mutated together and reported as one, and a finding has no wire id.
- **A failed solve is sorted by what the wrappers saw**, not by the type of
  the error: if a hint returned an error or panicked, the mutation is
  undecided; otherwise a constraint rejected it.
- **gnark's logger is turned off for the run.** The solver logs a failed solve
  as an error through the global logger, which `solver.WithLogger` does not
  reach.
- **A hint registered under an id of its own is not seen.** v0.9.0 registers
  the commitment placeholder that way (`solver.RegisterNamedHint`), so a
  circuit with a commitment reports `1 not seen` there. The count comes from
  comparing the calls the wrappers saw with the hint instructions of the
  system.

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

- The command has no flag for it, nor for the outputs. It would need a
  witness for each circuit, which a module would have to supply the way it
  supplies `GnarkspectCircuits`; the outputs could be a flag, since they are
  names.
- A finding of either kind has no key, so it cannot be accepted in an
  `-allow` file, and `-json` does not carry it.
- A finding about the inverse of 0, or a value a selector of 0 drops, reads
  like one about a defect. Telling them apart would take looking at whether
  the accepted mutation changed any wire but the hint's outputs.
- A result computed from a hint output outside the catalogue: twice the
  quotient, a limb moved by 1/2^32.
- An output that nothing reads is reported by both checks.
- The path that counts calls as not seen has no test: which hints take it
  depends on the gnark release.
