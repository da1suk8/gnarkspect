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

### Wire 0 differs between the two builders

**In R1CS, wire 0 is the constant `1`**, added by the builder as a public
variable named `"1"` (`frontend/cs/r1cs/builder.go:127`). It is not a user
input, must never be reported, and inflates `GetNbPublicVariables()` by one.

**In SCS (PLONK), there is no such wire.** The SCS builder never reserves one,
so wire 0 is the first declared public input.

Measured on the same three-public-input circuit:

| | `GetNbPublicVariables()` | `VariableToString(0)` |
|---|---|---|
| `r1cs.NewBuilder` | 4 | `"1"` |
| `scs.NewBuilder`  | 3 | `"Square"` |

Getting this wrong is not cosmetic. Skipping wire 0 unconditionally marks the
first public input of every PLONK circuit as constrained, which silently hides
exactly the defect this tool looks for.

The constant is encoded as an ordinary term — `VID=0`, `CID=CoeffIdOne`,
`IsConstant() == false` — so it gets marked like any other wire. The rule is
about what may be *reported* and *counted*, not about what gets marked.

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
`BlueprintSparseR1C` ones, and the iterators do the same. Running **both**
iterators and letting the wrong one yield nothing looks like the easy way out,
and gnarkspect did that at first. It does not scale: `Next` skips an
instruction of the other kind by calling itself, so the wrong iterator recurses
once per instruction, and a 12-million-constraint system overflows the stack.

`System.Type` (`SystemUnknown | SystemR1CS | SystemSparseR1CS`) is an exported
struct field but is not reachable through `ConstraintSystemGeneric`. What is
reachable is `GetCommitments()`: `NewSystem` allocates the commitment container
from the system type (`NewCommitments(t)`), so its dynamic type is
`Groth16Commitments` for R1CS and `PlonkCommitments` for SparseR1CS, even when
the circuit commits to nothing and has no constraints. gnarkspect reads the
shape from that and uses only the matching iterator.

## Constraint shapes

### R1C — `constraint/r1cs.go`

```go
type R1C struct{ L, R, O LinearExpression }   // L ⋅ R == O
type LinearExpression []Term
type Term struct{ CID, VID uint32 }           // CID = coefficient id, VID = wire id
```

- `t.WireID()` → `int(t.VID)`, `t.CoeffID()` → `int(t.CID)`.
- `t.IsConstant()` is `t.VID == math.MaxUint32`. Such terms carry no wire and
  must be skipped before using `WireID()`. Note this is *not* how the constant
  `1` appears in a compiled R1CS — that is wire 0 with a normal coefficient.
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
Likewise `XB` needs `QR != 0 || QM != 0`, and `XC` needs `QO != 0`.

Both halves of that rule are load-bearing, and a compile of the fixture circuit
shows why:

```
SCS[0] XA=3 XB=3 XC=4 QL=0 QR=0 QO=3 QM=1 QC=0
SCS[1] XA=4 XB=0 XC=0 QL=1 QR=3 QO=0 QM=0 QC=0
```

- `SCS[0]` has `QL == QR == 0` but `QM != 0`. Checking only `QL`/`QR` would
  report wire 3 as unconstrained when it is squared by this very constraint.
- `SCS[1]` has `XC=0` with `QO == 0`: an unused slot left at zero. Without the
  `QO != 0` guard this marks wire 0 — which in SCS is a real public input. The old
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

## Commitments

`GetCommitments()` returns `Groth16Commitments` or `PlonkCommitments`.

In Groth16 a committed wire need not appear in any R1C. `Commit(x)` on the
builder (`frontend.Committer`) records `x` in
`Groth16Commitment.PrivateCommitted` (or `PublicAndCommitmentCommitted` for
public wires and earlier commitments) and the proof carries a Pedersen
commitment to it. Such a wire counts as constrained. The lists also hold
internal wires, which are not inputs.

In PLONK the builder emits one constraint per committed wire, with a non-zero
`QL`, so the ordinary walk already marks it.

## Version pinning

These notes were taken on v0.16.3. Everything gnarkspect relies on is the same
from v0.9.0 to v0.16.5, and `go.mod` pins v0.9.0; see
[gnark-versions.md](gnark-versions.md) for what differs between releases.
