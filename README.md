# gnarkspect

A static analyzer for [gnark](https://github.com/Consensys-Incorporated/gnark) constraint
systems. It walks a compiled constraint system and reports **under-constrained**
wires — places where the circuit accepts values it was meant to reject.

gnark calls `CheckUnconstrainedWires()` after every compile and ships an option
to bypass it, but from v0.9.0 on the implementation is empty:

```go
// constraint/core.go
func (system *System) CheckUnconstrainedWires() error {
	// TODO @gbotrel
	return nil
}
```

**Status: early.** `analysis.Analyze` reports declared inputs, public or secret,
that appear in no constraint, for both R1CS (Groth16) and SparseR1CS (PLONK).
It works on circuits in any Go module that pins gnark v0.9.0 to v0.16.5; the
circuit is compiled by that module's own gnark. The same check is implemented
upstream in
[Consensys-Incorporated/gnark#1827](https://github.com/Consensys-Incorporated/gnark/pull/1827).
gnarkspect follows its rules and is stricter in one place, described under
[What counts as constrained](#what-counts-as-constrained). Apart from findings
that come from that one rule, a finding here is a circuit that patch would
refuse to compile.

## Checking a circuit in another module

gnarkspect is a library you call from one test file added to the module that
defines the circuit. There is no separate binary. The test file goes inside
that module for two reasons:

- The circuit is then compiled with exactly the gnark and the other dependency
  versions that module pins, including its `replace` directives, which Go
  ignores when the module is imported from another one.
- The test can reach circuits in `internal` packages, which code outside the
  module cannot import.

The steps below were run against a scratch module pinning gnark v0.14.0.
[`example/`](example) is a module pinning v0.10.0 where they are already done.

**1. Add gnarkspect to the module.** This repository is private, so point the
module at a local checkout:

```bash
GNARKSPECT=$HOME/dev/projects/gnarkspect   # where this repository is checked out
cd /path/to/their/module                   # the directory that holds their go.mod

go list -m github.com/consensys/gnark      # note the version
go mod edit -replace github.com/da1suk8/gnarkspect=$GNARKSPECT
go get github.com/da1suk8/gnarkspect/analysis
go list -m github.com/consensys/gnark      # must print the same version
```

This adds a `require` and a `replace` line to their `go.mod`. gnarkspect asks
for gnark v0.9.0 and Go 1.19, which any module using a supported gnark already
meets or exceeds, so their gnark stays where it was. The second `go list`
confirms it, and so does every report (see below).

**2. Add one test file** next to the circuit, in the circuit's package, as
`gnarkspect_test.go`:

```go
package circuit // the package the circuit is in

import (
	"fmt"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/da1suk8/gnarkspect/analysis"
)

func TestGnarkspect(t *testing.T) {
	// Compile the way the project does: same field, same builder, same options.
	ccs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &Transfer{})
	if err != nil {
		t.Fatal(err)
	}
	report, err := analysis.Analyze(ccs)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Print(report)
	if len(report.Findings) > 0 {
		t.Fail()
	}
}
```

If the project has its own function that returns the compiled constraint
system, call that instead of `frontend.Compile`. A system the project wrote to
disk and reads back with `ReadFrom` works as well.

Pass the builder straight to `frontend.Compile`, as above. From gnark v0.13 on
`r1cs.NewBuilder` and `scs.NewBuilder` are generic, and storing one in a
variable or a struct field first does not compile.

**3. Run it.**

```bash
go test -run TestGnarkspect -v ./path/to/package
```

**4. Put the module back** when you are done:

```bash
git restore go.mod go.sum
rm path/to/package/gnarkspect_test.go
```

### What it prints

One summary line, then one line for each unconstrained input:

```
gnarkspect: gnark v0.14.0, R1CS, 3 constraints, 2 public and 4 secret inputs: 2 unconstrained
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
- A circuit with nothing to report prints the summary line alone, ending in
  `0 unconstrained`.

An unconstrained public input means the verifier accepts any value for it. An
unconstrained secret input cannot be forged by a verifier, but the circuit does
not say what its declaration says.

### What counts as constrained

The rules of upstream's `CheckUnconstrainedWires`:

- A term with a zero coefficient does not constrain its wire.
- A wire that is only read as the input of a hint is not constrained. A hint is
  computed by the solver; nothing enforces it.
- A wire included in a Groth16 commitment is constrained, even if no constraint
  mentions it.
- In R1CS, wire 0 holds the constant 1. It is not an input and is never
  reported. In SparseR1CS there is no such wire, and wire 0 is checked like any
  other input.

And one rule upstream does not have, the only place where gnarkspect is
stricter:

- In an R1CS constraint `L ⋅ R == O`, a factor that is identically zero (it has
  no term with a non-zero coefficient) does not constrain the other factor.
  `L ⋅ 0 == O` only says that `O` is zero, so the wires of `L` are not counted.
  Upstream counts them. gnark's frontend is not known to emit such a
  constraint; the rule is there so that one would not hide an input. It can
  add a finding that upstream would not report, and never removes one.

This is a structural check. It does not ask whether the constraints that
mention a wire pin it to one value.

## Supported gnark versions

| gnark | |
|---|---|
| v0.9.0 – v0.16.5 | Supported. Every release tag in the range is tested. |
| v0.8.x | Not supported. gnark's own check is still implemented there: compile without `frontend.IgnoreUnconstrainedInputs()` and `frontend.Compile` fails on an input that appears in no constraint. Its rules are not the same as gnarkspect's in every case. |

Details, and why `go.mod` pins the oldest of these rather than the newest, are
in [docs/gnark-versions.md](docs/gnark-versions.md).

## Development

```bash
go test ./...                      # against the gnark in go.mod, the oldest supported
scripts/test-gnark-versions.sh     # the same tests against every supported gnark, plus example/
```

- [docs/motivation.md](docs/motivation.md) — why this project exists.
- [docs/gnark-constraint-api.md](docs/gnark-constraint-api.md) — notes on the
  gnark API the implementation is built on.
- [docs/gnark-versions.md](docs/gnark-versions.md) — what differs between gnark
  releases and how gnarkspect stays compatible with all of them.
