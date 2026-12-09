# Hint mutation (prototype)

What `gnarkspect.MutateHints` was measured to find and not to find, and what
it has to work around in gnark. Run on 2026-12-08; nothing here is from
memory. The function is a prototype: the library has it, the command does not.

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

- **A value pinned by a public input.** gnark has no outputs: what a circuit
  computes and publishes is a public input like any other, fixed by the
  witness. If the quotient above were asserted equal to a public input, no
  mutation would be accepted, and the circuit would still accept 2 as the
  quotient of 17 by 5 when given 2. Tools for circom ask whether the outputs
  are determined by the inputs; that question cannot be put to a gnark system
  without being told which public inputs are the outputs.
- **A branch the witness does not take.** A finding is about one witness.
- **What is not a hint.** `api.Div` calls no hint on v0.16.5: the solver gets
  the quotient from the constraint itself. Lookup tables and batch inversion
  are instructions of their own.

## What gnark offers, v0.9.0 to v0.16.5

| | |
|---|---|
| `IsSolved(witness.Witness, ...solver.Option) error` on the compiled system | every release, same signature |
| `solver.OverrideHint`, `GetRegisteredHints`, `GetHintID`, `GetHintName` | every release |
| `solver.WithNbTasks` | not in v0.9.0. The solver runs a level of instructions on several goroutines, and there the order of hint calls cannot be fixed |
| `System.Levels` | `[][]int` in v0.9.0 and v0.10.0, `[][]uint32` from v0.11.0 |
| `UnsatisfiedConstraintError` | one type for each curve |
| `Groth16Commitment.HintID`, `PlonkCommitment.HintID` | in v0.9.0, gone in v0.16.5 |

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

- The command has no flag for it. It would need a witness for each circuit,
  which a module would have to supply the way it supplies
  `GnarkspectCircuits`.
- A finding has no key, so it cannot be accepted in an `-allow` file, and
  `-json` does not carry it.
- An output that nothing reads is reported by both checks.
- The path that counts calls as not seen has no test: which hints take it
  depends on the gnark release.
