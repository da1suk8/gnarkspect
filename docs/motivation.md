# Why gnarkspect exists

Research notes, current as of 2026-09-10. Everything here was verified against
the gnark v0.16.3 source or the live issue tracker, not recalled.

## 1. The hook exists upstream; the implementation does not

`frontend.Compile` calls `CheckUnconstrainedWires()` on the constraint system
(`frontend/cs/r1cs/builder.go:284`, `frontend/cs/scs/builder.go:297`), and
`frontend.IgnoreUnconstrainedInputs()` exists specifically to bypass it. The
wiring is complete. The body is:

```go
// constraint/core.go:428
func (system *System) CheckUnconstrainedWires() error {
	// TODO @gbotrel
	return nil
}
```

Earlier implementations survive as commented-out code in `constraint/r1cs.go:49`
and `constraint/r1cs_sparse.go:44`, written against a struct layout that no
longer exists (they reference `system.MHints` and a `SparseR1C` whose
coefficients and wires were paired in a single `Term`).

### Upstream history

- **[gnark#649](https://github.com/Consensys-Incorporated/gnark/issues/649)** — "Detect
  under-constrained circuits / wires", opened by gbotrel on 2023-04-18, still
  open. The maintainer asks for exactly this tool, and suggests that while
  waiting on SMT-solver integration, a separate tool taking a constraint system
  as input would be interesting. Cites [ePrint 2023/512](https://eprint.iacr.org/2023/512).
- **[gnark#1667](https://github.com/Consensys-Incorporated/gnark/pull/1667)** — "fix: implement
  CheckUnconstrainedWires validation", berZKerk, 2026-03-31. **Closed
  unmerged.** Maintainer ivokub's stated reason: commented-out code covering
  concrete cases already exists for both `r1cs` and `sparse_r1cs`, and the PR
  only handled R1CS.

The close reason is the most useful fact here: **covering both R1CS and
SparseR1CS is the acceptance condition.** We know what to satisfy.

## 2. The bug class is real in the current release

Groth16 verification computes `vk_x = IC[0] + Σ pub[i]·IC[i+1]`, where `IC[i+1]`
derives from the QAP polynomials `A_i, B_i, C_i` of variable `i`. A variable
appearing in no constraint has all three identically zero, so `IC[i+1]` is the
point at infinity. Changing `pub[i]` leaves `vk_x` unchanged, and the proof
verifies against *every* value of that input.

Confirmed on gnark v0.16.3 by `internal/evidence`, and since then on every
release from v0.9.0 to v0.16.5 (`scripts/test-gnark-versions.sh`).
`UnconstrainedPublicInput`
declares three public inputs and references two; it compiles to 4 constraints
with no warning and no error. A proof made with `Nonce=111` then verifies
against `Nonce=0`, `222` and `999999`. Adding one `api.AssertIsDifferent(Nonce, 0)`
takes it to 5 constraints and all three forgeries are rejected.

The test also tampers with a *constrained* public input and requires that to
fail. Without that control the other assertions would pass just as happily
against a harness that never detected tampering at all.

PLONK is different. Its verifier computes `PI(ζ) = Σ pub[i]·L_i(ζ)` from the
public inputs and uses it in the equation it checks, and it hashes them into
its first challenge (`backend/plonk/bn254/verify.go`). So every public input
reaches the check, whether or not a constraint mentions it. Confirmed on every
release from v0.9.0 to v0.16.5 by `internal/evidence/testdata/plonk`, which
`scripts/test-gnark-versions.sh` runs: for the same circuit, a PLONK proof made
with `Nonce=111` is rejected against `Nonce=0`, `222` and `999999`. What is
left under PLONK is that no constraint relates the input to anything else in
the circuit, and the same test makes a proof with each of those nonces. The
check reports the input on both systems, and the report of a sparse system
says in a `note:` line what the finding means there.

Note: an earlier circom + snarkjs version of the same circuit *did* reject
tampering of a supposedly unconstrained public input, so circom appears to add
a constraint of its own. gnark does not.

## 3. Where the two target checks came from

Both are bugs we shipped in a gnark circuit of our own (Groth16 over BN254) and
caught by luck. Both passed the full test suite.

### Public inputs bound to nothing

Three public inputs, a nonce among them, existed to bind a proof to one session,
and initially appeared in no constraint — so a verifier would accept any nonce,
and replay protection was silently absent. Fixed by
`api.AssertIsDifferent(c.Nonce, 0)` plus tamper tests that break each public
input in turn. `internal/circuits` holds the minimal shape of this bug.

### Comparison without range checks

`a >= b` over a prime field wraps: for `a < b` the difference is `p - (b-a)`, a
huge value. Range-checking only the difference is not enough — `a = 2^32 + 5`,
`b = 12` gives `a - b = 2^32 - 7`, which fits in 32 bits and passes. The fix
range-checks both operands *and* the difference; dropping any one of the three
breaks it:

```go
func assertGreaterEqual32(api frontend.API, a, b frontend.Variable) {
	api.ToBinary(a, 32)
	api.ToBinary(b, 32)
	api.ToBinary(api.Sub(a, b), 32)
}
```

## 4. Scope

| # | Check | Note |
|---|-------|------|
| 1 | Input wires (public and secret) present in no constraint | statically decidable; fills gnark's empty stub; must cover R1CS **and** SparseR1CS. **Implemented** as `unconstrained-input`, on both |
| 2 | Hint outputs present in no constraint | same walk, different wire source. **Implemented** (2026-12-07) as `unused-hint-output`; an output that another hint reads counts as used |
| 3 | Comparison by subtraction whose operands are not range-checked | **Not implemented.** Heuristic: correlate `ToBinary` / `AssertIsLessOrEqual` with wires feeding a subtraction |
| 4 | `Select` conditions with no booleanity constraint | **Not implemented.** Look for `b*(1-b) == 0` on the condition wire. Low value, found 2026-12-07: `api.Select` calls `AssertIsBoolean` on its condition itself (read in v0.16.5 for both builders and in v0.9.0 for R1CS), so only hand-written selection can have this defect |
| 5 | Witness wires not uniquely determined by the inputs | **out of scope** as a decision. `MutateHints` (prototype, 2026-12-09) looks for one counterexample at a time among the values hints return; see [hint-mutation.md](hint-mutation.md) |

Check 5 is what [gnark#649](https://github.com/Consensys-Incorporated/gnark/issues/649) ultimately wants — deciding whether one input
assignment admits more than one satisfying witness. That is SMT territory
(Picus / Ecne). Attempting it here would sink the project; check 1 alone is a
usable tool and a mergeable patch.

`MutateHints` does not attempt it either. It tries a fixed list of replacements
for what a hint returned, and some that it makes from the constraints around
the call, and reports the ones every constraint accepts: a second witness when
one is found, and no proof of anything when none is.

## 5. Prior art

The circom ecosystem has tooling for this; gnark has an empty function.

- [circomspect](https://github.com/trailofbits/circomspect) — Trail of Bits, lint-style checks
- [Ecne](https://github.com/franklynwang/EcneProject) — 0xPARC, R1CS determinism checking
- [Picus](https://github.com/Veridise/Picus) — Veridise, uniqueness via SMT
- [ePrint 2023/512](https://eprint.iacr.org/2023/512) — the paper [gnark#649](https://github.com/Consensys-Incorporated/gnark/issues/649) cites
