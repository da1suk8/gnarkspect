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
`constraint.BlueprintHint`. `DecompressHint` fills a `HintMapping` with the id
of the hint function, the hint's inputs as linear expressions, and the range of
wires its outputs were written to. `System.MHintsDependencies` maps the id to
the function's name.

### Reaching them from outside the package

Telling which instruction is a hint needs `System.Instructions` and
`System.Blueprints`. Both are exported fields, but no method of the compiled
system returns the blueprints, so the iterators used for constraints have no
counterpart here.

What `frontend.Compile` returns is a pointer to an unexported struct that
embeds `constraint.System` by value (`constraint/bn254/system.go`, and the same
template for every other curve). gnarkspect looks that embedded field up by
name, once, through `reflect`, and gets a typed `*constraint.System`. Everything
after that is ordinary field access, compiled against each gnark release:
`Instructions`, `Blueprints`, `PackedInstruction.BlueprintID` and `.Unpack`,
`BlueprintHint`, `HintMapping`, `MHintsDependencies`. All of them have the same
shape from v0.9.0 to v0.16.5.

A system wrapped in some other type fails that lookup. The input check does not
depend on it; the report then says `hints not checked` instead of counting
hints.

The hint instructions and the function names survive `WriteTo` and `ReadFrom`
by the same gnark.

### What counts as a hint

Only `BlueprintHint` instructions, which is what `NewHint` produces. gnark has
other instructions that create wires without adding a constraint and are not a
`BlueprintHint`: `BlueprintLookupHint` (already in v0.9.0) and
`BlueprintBatchInverse` (from v0.15.0). gnarkspect does not check their outputs
and does not see what they read.

### What gnark's own gadgets leave unused

Measured on v0.16.5 with nine circuits, each compiled with both builders. A
wire is unused when no constraint, no Groth16 commitment and no other hint
reads it.

| Circuit uses | Hint outputs (R1CS / SCS) | Unused |
|---|---|---|
| `api.ToBinary`, `IsZero`, `Cmp`, `AssertIsLessOrEqual`, `Div`, `Select` | 1810 / 1810 | 0 |
| `std/math/bits`: `ToBinary`, `ToTernary` | 225 / 225 | 0 |
| `std/math/cmp`: `IsLess`, `BoundedComparator.AssertIsLess` | 794 / 794 | 0 |
| `std/rangecheck` | 24 / 31 | 0 |
| `std/lookup/logderivlookup` | 18 / 17 | 0 |
| `std/selector`: `Mux` | 2 / 2 | 0 |
| `std/hash/sha2`: SHA-256 of 32 bytes | 153375 / 284702 | 0 |
| `std/math/emulated`: one `Mul`, `Add`, `AssertIsEqual` on secp256k1 | 408 / 471 | 4 |
| `std/signature/ecdsa`: verify on secp256k1 | 124768 / 135871 | 40 |

The unused ones are all in non-native arithmetic:

- `emulated.mulHint`, outputs 1 to 4, in one call of the small circuit and in 8
  calls of ECDSA. These are the remainder limbs. gnark asks the hint for them
  every time and ignores them when the multiplication is an equality check,
  where the remainder is taken to be zero (`std/math/emulated/field_mul.go`,
  the `isMulMod` branch).
- `sw_emulated.rationalReconstructExt`, outputs 6, 7, 10, 11, 14, 15, 18 and
  19, in one call of ECDSA. Why these are dropped was not looked into.

Older releases were not measured.

## Commitments

`GetCommitments()` returns `Groth16Commitments` or `PlonkCommitments`.

In Groth16 a committed wire need not appear in any R1C. `Commit(x)` on the
builder (`frontend.Committer`) records `x` in
`Groth16Commitment.PrivateCommitted` (or `PublicAndCommitmentCommitted` for
public wires and earlier commitments). The lists also hold internal wires,
which are not inputs. `CommitmentIndex` is the wire that receives the
commitment's value, and the hint that computes it takes every committed wire
as input.

What the commitment binds is narrower than what it lists:

- The proof carries a Pedersen commitment to the wires of `PrivateCommitted`.
  The basis point of a wire is built from the coefficients the wire has in the
  constraints, the same way its point in the proving key is. For a wire that
  is in no constraint it is the point at infinity, and the commitment does not
  change with the wire. gnark's builder relies on this itself: from v0.11.0 on
  `Commit` adds a random mask to what a circuit commits to, and writes a
  constraint on the mask so that the mask has a weight
  (`frontend/cs/r1cs/api.go`).
- The verifier computes the value of the commitment wire: a hash of that
  Pedersen commitment and of the values of `PublicAndCommitmentCommitted`. So
  the public inputs and earlier commitments in that list reach whatever
  constraint reads the commitment wire. When none does, the wire's point in
  the verifying key is the point at infinity and its value is not checked.

gnarkspect's rule follows from the two: a commitment constrains the public
inputs it includes when a constraint reads it, directly or through a later
commitment, and never a secret input. `internal/evidence/commitment_test.go`
has a proof for each case and runs on every supported release.

One thing the rule leaves out. With two or more commitments, the verifier
checks their proofs of knowledge together, folded with a challenge that is a
hash of the commitments' values. A proof then fails against another value of
a committed public input even when no constraint reads its commitment. This
was seen on v0.9.0 and v0.16.5 and is not pinned by a test. No constraint
depends on the input there, and it is reported.

In PLONK the builder emits one constraint per committed wire, with a non-zero
`QL`, so the ordinary walk already marks it.

## Version pinning

These notes were taken on v0.16.3. Everything gnarkspect relies on is the same
from v0.9.0 to v0.16.5, and `go.mod` pins v0.9.0; see
[gnark-versions.md](gnark-versions.md) for what differs between releases.
