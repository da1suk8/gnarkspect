# gnark v0.16.3 constraint API notes

Everything gnarkspect relies on, verified against
`github.com/consensys/gnark v0.16.3` (module cache, not docs). Written down so
we do not have to re-derive it.

## What `frontend.Compile` returns

```go
func Compile(field *big.Int, newBuilder NewBuilder, circuit Circuit, opts ...CompileOption) (constraint.ConstraintSystem, error)
```

- `constraint.ConstraintSystem` is an alias for `ConstraintSystemGeneric[U64]`.
- `frontend.CompileU32` returns `ConstraintSystemGeneric[U32]`, used for the
  small fields (babybear, koalabear). Analysis code should be generic over
  `E constraint.Element` so it covers both.

## Wire numbering

One flat index space, in this order (`constraint/core.go:226-247`):

```
[0, nbPublic)                      public inputs
[nbPublic, nbPublic+nbSecret)      secret inputs
[nbPublic+nbSecret, ...)           internal wires
```

**Wire 0 is the constant `1`**, added by the builder as a public variable named
`"1"` (`frontend/cs/r1cs/builder.go:127`). It is not a user input and must never
be reported. `GetNbPublicVariables()` counts it, so the number of user-declared
public inputs is `GetNbPublicVariables() - 1`.

`VariableToString(vID)` maps a wire back to its declared name and is part of the
`Resolver` interface, which `ConstraintSystemGeneric` embeds — so an external
tool can produce named findings without touching unexported fields.

## Iterating constraints

Two shapes, two iterators, both methods on `*constraint.System`:

```go
it := cs.GetR1CIterator()
for c := it.Next(); c != nil; c = it.Next() { /* c.L, c.R, c.O */ }

it := cs.GetSparseR1CIterator()
for c := it.Next(); c != nil; c = it.Next() { /* c.XA … c.QC */ }
```

`Next()` reuses one struct, so do not retain the pointer.

### Gotcha: type assertion does not tell you the system's shape

The concrete backend type (e.g. `constraint/bn254.system`) implements **both**
`constraint.R1CS[E]` and `constraint.SparseR1CS[E]`
(`constraint/bn254/system.go:115` and `:145`). Asserting to `R1CS[E]` succeeds
even for a PLONK system.

What actually discriminates is the blueprint attached to each instruction:
`GetR1Cs()` keeps only `BlueprintR1C` instructions, `GetSparseR1Cs()` only
`BlueprintSparseR1C` ones. So the safe move is to run **both** iterators and let
the wrong one yield nothing. That is what gnarkspect does, and it is also why
the R1CS/SparseR1CS coverage requirement costs almost nothing.

`System.Type` (`SystemUnknown | SystemR1CS | SystemSparseR1CS`) is an exported
struct field but is not reachable through `ConstraintSystemGeneric`.

## Constraint shapes

### R1C — `constraint/r1cs.go`

```go
type R1C struct{ L, R, O LinearExpression }   // L ⋅ R == O
type LinearExpression []Term
type Term struct{ CID, VID uint32 }           // CID = coefficient id, VID = wire id
```

- `t.WireID()` → `int(t.VID)`, `t.CoeffID()` → `int(t.CID)`.
- `t.IsConstant()` is `t.VID == math.MaxUint32`. Such terms carry no wire and
  must be skipped before using `WireID()`.
- `CoeffIdZero == 0`. A term with a zero coefficient does not constrain its
  wire and must be skipped (`constraint/term.go`).

### SparseR1C — `constraint/r1cs_sparse.go`

```go
type SparseR1C struct {
    XA, XB, XC         uint32   // wire ids
    QL, QR, QO, QM, QC uint32   // coefficient ids
    Commitment         CommitmentConstraint
}
```

Meaning: `qL⋅xa + qR⋅xb + qO⋅xc + qM⋅(xa·xb) + qC == 0`.

The wire/coefficient split matters. A wire id in `XA` constrains nothing unless
`QL != 0` **or** `QM != 0` (the multiplicative term also touches `xa`).
Likewise `XB` needs `QR != 0 || QM != 0`, and `XC` needs `QO != 0`. The old
commented-out check in `constraint/r1cs_sparse.go:44` was written for a
struct that paired coefficients and wires in a single `Term`; it does not port
across literally.

## Hints

`System.MHints` — which the commented-out checks in gnark use — no longer
exists. Hints are now instructions whose blueprint implements
`constraint.BlueprintHint`; the output wires come from `DecompressHint`.
`System.Blueprints` is not exposed through `ConstraintSystemGeneric`, so hint
analysis needs a different entry point than input analysis. Deferred until
check 2.

## Version pinning

gnark v0.16.3 requires Go >= 1.25.7. `go get` will bump the toolchain line in
`go.mod` on its own.
