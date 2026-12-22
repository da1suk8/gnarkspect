# The checks

What the two checks of `gnarkspect.Analyze` report, and by which rules.

## What an unconstrained input means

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
[motivation.md](motivation.md#2-the-bug-class-is-real-in-the-current-release)
has the reason for the difference.

## What counts as constrained

The rules of upstream's `CheckUnconstrainedWires`:

- A term with a zero coefficient does not constrain its wire.
- A wire that is only read as the input of a hint is not constrained. A hint is
  computed by the solver; nothing enforces it.
- In R1CS, wire 0 holds the constant 1. It is not an input and is never
  reported. In SparseR1CS there is no such wire, and wire 0 is checked like any
  other input.
- Under Groth16, an input the circuit only commits to (`Commit` of
  `frontend.Committer`) is constrained in one case: it is public, and a
  constraint reads the commitment, directly or through a later commitment that
  includes it. The other cases are reported:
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

And one rule where gnarkspect is stricter than upstream. It can add a finding
that upstream would not report, and never removes one.

- In an R1CS constraint `L ⋅ R == O`, a factor that is identically zero (it has
  no term with a non-zero coefficient) does not constrain the other factor.
  `L ⋅ 0 == O` only says that `O` is zero, so the wires of `L` are not counted.
  Upstream counts them. gnark's frontend is not known to emit such a
  constraint; the rule is there so that one would not hide an input.

This is a structural check. It does not ask whether the constraints that
mention a wire pin it to one value.

## Unused hint outputs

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
  missing. `OneHintOutputUnused` in [`example/`](../example) computes a quotient
  and a remainder and forgets the remainder.
- **A hint of gnark's own** (the name starts with `github.com/consensys/gnark/`).
  This is how the library is written, not something your circuit did, so the
  report counts these and lists them only on request. Circuits built from
  gnark's native gadgets gave no finding on v0.16.5; non-native arithmetic
  does. The line shown in [report.md](report.md) is from ECDSA verification:
  `emulated.mulHint` returns remainder limbs that gnark ignores on purpose
  when it uses the hint for an equality check. The measurements are in
  [gnark-constraint-api.md](gnark-constraint-api.md#hints).

  One case is not told apart: a circuit that itself calls a hint function gnark
  exports (`solver.InvZeroHint`, for one) and drops what it returns. A compiled
  system does not record where a hint was called from, so that call is counted
  with gnark's own.

Because of the second case, `Report.Err()` is about inputs alone, and the test
in [test-file.md](test-file.md) fails only on those. To fail on the outputs of your own hints as well,
fail on any finding in `report.Findings` whose `InGnark()` is false.

What this check does not cover:

- An output that is read is not thereby constrained enough. Deciding that is
  the harder problem `Analyze` leaves alone. The library has a prototype that
  goes after it one case at a time, `MutateHints`: it solves the system with a
  witness, replaces what one hint call returned, and reports a replacement
  that every constraint accepts. The command runs it with `-mutate`, on the
  circuits a module gives a witness for. [hint-mutation.md](hint-mutation.md)
  has how to run it, and what it was measured to find and not to find.
- Only hints made with `NewHint` are checked. gnark has other instructions the
  solver computes without a constraint of their own (lookup tables, and batch
  inversion from v0.15.0). Their outputs are not checked, and a hint
  output that only they read would be reported as unread.

## What no finding says

A circuit with no finding is not thereby sound. A check that ran and found
nothing has shown one thing, and a check that did not run has shown nothing.

| Check | What it has shown when it ran and found nothing | What it has not shown |
|---|---|---|
| `unconstrained-input` | Every input the circuit declares is mentioned by a constraint, by the rules of [What counts as constrained](#what-counts-as-constrained). | That the constraints which mention an input pin it to one value. |
| `unused-hint-output` | Every output of a hint made with `NewHint` is read by a constraint, a commitment or another hint. | That what reads an output constrains it enough. Nothing about lookup tables or batch inversion. |
| `free-hint-output` | With the witnesses given, none of the replacements that were tried for what a hint call returned satisfied every constraint. The replacements are [a fixed list](hint-mutation.md#changing-one-output-is-not-enough) and [the ones made from the constraints](hint-mutation.md#replacements-made-from-the-constraints). | Anything about another value, a relation neither of the two has a replacement for, a branch no witness takes, a hint of gnark's own without `-gnark-hints`, or a replacement the run did not get to. |
| `free-public-output` | The same, for the replacements that move a public input named with `-output` together with what a hint call returned. | The same, and anything about a result that was not named. |

Which of the four ran on a circuit, and why one did not, is in the `checks`
of the [`-json` document](command.md#which-checks-ran). A run without
`-mutate` runs the first two alone. For the circuits that have a summary
line, the text report says
[what was not checked for](report.md#checks-that-did-not-run): after the
packages when the reason is the run's, and under a circuit when it is the
circuit's. A report with such a circuit also has, after the packages, a line
that leads here.

For the two checks of `-mutate`, part of the last column is said of each
circuit in the document as well. For each witness, its
[`hints`](hint-mutation.md#how-far-it-went-in-each-hint) say, hint by hint,
how many calls and outputs the replacements reached, which calls were left
as they are as gnark's own or were not seen, which replacements the run did
not get to or could not decide, for which calls the fixed list has no
replacement of two outputs together, how many replacements were made from the
constraints, or why not all of them, and how many a constraint is certain to
refuse, which are left out.

What the two checks of `-mutate` were measured to find and to miss is in
[hint-mutation.md](hint-mutation.md#what-it-cannot-see).
