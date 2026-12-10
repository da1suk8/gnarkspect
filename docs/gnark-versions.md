# gnark versions

What gnarkspect needs from gnark, which releases provide it, and how one source
tree stays usable from modules that pin different releases. Verified on
2026-12-04 by building and running against each tag named below, not by
reading changelogs.

## Summary

| gnark | Status | Why |
|---|---|---|
| v0.8.0, v0.8.1 | not supported | No constraint iterators and no commitment types. gnark's own check is still implemented there and catches an input that appears in no constraint, by rules that differ from gnarkspect's in places (see v0.8.x below) |
| v0.9.0 – v0.16.5 | supported | Same source, no build tags, full test suite passes on every release tag |
| after v0.16.5 | not released yet | `master` is tested once a week; see [After v0.16.5](#after-v0165) |

Tags tested, which is every release tag in the range: v0.9.0, v0.9.1, v0.10.0,
v0.11.0, v0.12.0, v0.13.0, v0.14.0, v0.15.0, v0.16.0, v0.16.1, v0.16.2,
v0.16.3, v0.16.4, v0.16.5. Untagged commits between them (the pseudo-versions
some projects pin) were not tested. To check one, pass it to the script:
`scripts/test-gnark-versions.sh v0.14.1-0.20250101000000-abcdef123456`. A
branch or a commit can be passed as well (`master`, `4807887a14cd`); the script
turns it into its pseudo-version first.

## What the analysis reads

Everything gnarkspect uses, and whether v0.8.x already has it in this form:

| | In v0.8.x |
|---|---|
| `GetNbPublicVariables`, `GetNbSecretVariables`, `GetNbInternalVariables`, `GetNbConstraints` | yes |
| `R1C{L, R, O}`, `Term{CID, VID}`, `CoeffIdZero`, `Term.IsConstant` | yes |
| `VariableToString(wire)` on the system itself | no |
| `GetR1CIterator() R1CIterator`, `GetSparseR1CIterator() SparseR1CIterator` | no |
| `SparseR1C{XA, XB, XC, QL, QR, QO, QM, QC}` | no |
| `GetCommitments() Commitments`, `Groth16Commitments`, `PlonkCommitments` | no |
| `Groth16Commitment.PublicAndCommitmentCommitted`, `.PrivateCommitted` | no |
| `System.Instructions`, `System.Blueprints`, `PackedInstruction.Unpack` | no |
| `BlueprintHint.DecompressHint`, `HintMapping` | no |
| `System.MHintsDependencies` | yes, keyed by another type |

All of it is present, unchanged, from v0.9.0 to v0.16.5. The last three rows
are what the hint check reads. They are fields of `constraint.System` rather
than methods of the compiled system, and
[gnark-constraint-api.md](gnark-constraint-api.md#hints) says how gnarkspect
gets to them.

v0.9.0 is the release that replaced the stored constraint slices with
instructions and blueprints (`System.Instructions`, `System.Blueprints`,
`PackedInstruction.Unpack`, `BlueprintR1C`, `BlueprintSparseR1C`,
`BlueprintHint`). The iterators above are the exported way to read those, and
they are what upstream's `CheckUnconstrainedWires` does by hand from inside the
package.

### What changed after v0.9.0, and why it does not matter

v0.13.0 made the constraint system generic over the field element:
`constraint.ConstraintSystem` became an alias for
`ConstraintSystemGeneric[constraint.U64]`, and `constraint.R1CS` became
`R1CS[E]`. Code that names those types compiles on one side of v0.13 only.

None of the methods in the table mention the element type, and the iterators,
`R1C`, `SparseR1C`, `Term` and the commitment types stayed non-generic. So
`gnarkspect.System` is an interface declared in gnarkspect that lists just those
methods. Every release's constraint system satisfies it, and no build tag or
per-version package is needed.

Also from v0.13.0, `r1cs.NewBuilder` and `scs.NewBuilder` are generic functions.
Passing one to `frontend.Compile` without a type argument needs Go 1.21. That
only concerns gnarkspect's own tests; `internal/circuits/compile.go` isolates it.
A module that pins gnark v0.13 or later already declares a newer Go than that.

v0.10.0 changed how a PLONK setup is written: the SRS comes from
`test/unsafekzg` instead of `test.NewKZGSRS`, and `plonk.Setup` takes a second
SRS, in Lagrange form. gnarkspect sets nothing up, so this concerns one test
only, the one that shows what a PLONK verifier does with a forged public input.
No source file compiles on both sides, since a file can only import packages
that exist. So that test is kept out of the module, under
`internal/evidence/testdata/plonk`, with a setup file for each side, and the
script runs it from a throwaway module of its own with the file that fits.

### v0.8.x

Constraints are stored as slices and returned by `GetConstraints()`, whose
element type differs between R1CS and SparseR1CS; `SparseR1C` is
`{L, R, O Term; M [2]Term; K int}`; there is one `Commitment` struct instead of
the two commitment types. Supporting it would need a second implementation
behind a build tag.

It is not worth one: in v0.8.x `CheckUnconstrainedWires` is still implemented,
and `frontend.Compile` fails with `N unconstrained input(s):` followed by the
names unless `frontend.IgnoreUnconstrainedInputs()` is passed. The
implementation was commented out in v0.9.0, when the storage it read went away.
To check a v0.8.x circuit, compile it without that option.

That check is not gnarkspect's check under another name. An input that appears
in no constraint is reported by both; this was run on v0.8.0 and v0.8.1 with
both builders. The differences below were read from the v0.8.1 source
(`constraint/r1cs.go`, `constraint/r1cs_sparse.go`), not run:

- It has no rule for committed wires. It never looks at the system's
  `CommitmentInfo`.
- It also counts hint outputs. On SparseR1CS a hint output that no constraint
  uses makes the compile fail; on R1CS it is only logged as a warning.
- A circuit that declares no input fails with `no input defined`.
- In R1CS it marks `L`, `R` and `O` independently, without gnarkspect's rule
  for a factor that is identically zero.

## How it is applied to another module

Two ways were considered.

1. **Add one test file to the target module** that compiles the circuit with
   that module's gnark and passes the constraint system to `gnarkspect.Analyze`.
   This is what gnarkspect does. See the README.
2. **Serialize the constraint system in the target module** and have a
   gnarkspect binary read the file.

The second was rejected. It does not remove the need for Go code in the target
module, because something there still has to construct the circuit and compile
it. What it adds is a file format to bridge, and the format does not carry
across releases. Writing a small R1CS with `WriteTo` on one release and reading
it with `ReadFrom` on another gave:

| reader ↓ / writer → | v0.9.0 | v0.10.0 | v0.11.0 | v0.12.0 | v0.14.0 | v0.16.3 |
|---|---|---|---|---|---|---|
| v0.9.0  | ok | ok | – | – | – | – |
| v0.10.0 | ok | ok | – | – | – | – |
| v0.11.0 | – | – | ok | ok | – | – |
| v0.12.0 | – | – | ok | ok | – | – |
| v0.14.0 | – | – | – | – | ok | – |
| v0.16.3 | – | – | – | – | ok | ok |

A dash is a decoding error, for example `unsupported gnark version` when v0.16.3
reads a v0.10.0 file. A gnarkspect binary built against v0.16.3 could not read
anything written by v0.12.0 or older, so this way would need one reader per
group of releases, each a separate module pinning its own gnark. The first way
needs none of that: the system never leaves the process that compiled it.

A system the target project has already written to disk is still usable: read
it back with the target's own gnark, in the test file, and pass it to
`Analyze`. The shape, the committed wires and the input names all survive.

## Why go.mod pins the oldest gnark

When gnarkspect is added to another module, Go builds with the highest version
of each dependency that any module in the build asks for. If gnarkspect's
`go.mod` asked for gnark v0.16.3, adding it to a module that pins v0.10.0 would
silently move that module to v0.16.3, and the circuit would no longer be
compiled by the gnark it is deployed with.

So `go.mod` asks for v0.9.0, the oldest supported release, and Go 1.19, which
is what gnark v0.9.0 itself declares. A module on any supported gnark already
asks for at least that much.

Consequences:

- `go test ./...` in this repository runs against gnark v0.9.0. Newer releases
  are covered by `scripts/test-gnark-versions.sh`, which builds a throwaway
  module per release that depends on this checkout.
- Do not run `go get -u` here. Raising the gnark requirement narrows the range
  of modules gnarkspect can be added to.
- Code in this module is compiled as Go 1.19, apart from files that say
  otherwise with a `//go:build` line.

`gnarkspect.GnarkVersion`, printed in every report, says which gnark the binary
was really built against. `debug.ReadBuildInfo` cannot answer that in a test
binary (it lists no dependencies there), and `gnark.Version` is wrong on
several tags (v0.13.0 reports 0.12.0, v0.10.0 reports 0.10.0-alpha), so the
version is read from the path the compiler found gnark's source at.

## Limits

- The constraint iterators skip an instruction that is not a constraint by
  calling themselves, so a long unbroken run of such instructions is a deep
  recursion. Walking a 12-million-constraint SparseR1CS with the R1CS iterator
  overflowed the stack on v0.16.3; with 2 million it did not. `Analyze` reads
  the system's shape from its commitment container first and only ever uses
  the matching iterator, which leaves only the instructions that are not
  constraints at all, such as hints, to be skipped. A circuit with millions of
  those in a row and no constraint between them would still overflow; none is
  known.
- The hint check finds the `constraint.System` inside a compiled system by
  the name of the embedded field. A system that is not laid out that way gets
  its inputs checked and its report says `hints not checked`.
- A gnark fork that changes the constraint types is outside what was tested.
  The report names the fork (`example.com/fork/gnark@v…`) when one is in use.
- Releases after v0.16.5 do not exist yet, so none is tested. What is done
  about them is under [After v0.16.5](#after-v0165).

## After v0.16.5

Two things are in place for releases that do not exist yet.

**gnark's `master` is tested once a week**, by
`.github/workflows/gnark-master.yml`, with the same script the release tags go
through: `scripts/test-gnark-versions.sh master`. A change to the constraint
API shows there before it is in a release.

**A gnark that makes the input check itself still gets a report.** Upstream's
implementation of `CheckUnconstrainedWires`
([Consensys-Incorporated/gnark#1827](https://github.com/Consensys-Incorporated/gnark/pull/1827))
makes `frontend.Compile` return an error for a circuit with an unconstrained
input, and no constraint system. gnarkspect reports from the system, so without
one it has nothing to say: tried on 2026-12-08 against that branch, the command
printed `error: compile: 1 unconstrained input(s):` and exited with 2, and
gnarkspect's own tests could not compile their circuits.

So every compile in this repository passes
`frontend.IgnoreUnconstrainedInputs()`: the test the command generates,
`internal/circuits`, the PLONK test under `internal/evidence/testdata`, and the
test file in [test-file.md](test-file.md) and in `example/`. The option has
been there since v0.9.0, and from v0.9.0 to v0.16.5 it turns off a check that
is empty, so nothing changes on those releases. With it, against the same branch, the
command prints its usual report and exits with 1, for R1CS and SparseR1CS.

`internal/evidence` is the one place that also compiles without the option. It
shows that under Groth16 a forged value for an unconstrained public input
verifies, and it says first whether the gnark in use lets such a circuit
through the compiler.
