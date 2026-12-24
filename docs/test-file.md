# Checking a circuit with a test file

gnarkspect is a library, and the
[command](../README.md#with-one-command) only writes and runs a test that
calls it. The same test, added to the module by hand, can compile the circuit
exactly the way the project does and can stay there. It goes inside the module
for two reasons:

- The circuit is then compiled with exactly the gnark and the other dependency
  versions that module pins, including its `replace` directives, which Go
  ignores when the module is imported from another one.
- The test can reach circuits in `internal` packages, which code outside the
  module cannot import.

The steps below were run against a scratch module pinning gnark v0.14.0.
[`example/`](../example) is a module pinning v0.10.0 where they are already done.

**1. Add gnarkspect to the module.**

```bash
cd /path/to/their/module                   # the directory that holds their go.mod

go list -m github.com/consensys/gnark      # note the version
go get github.com/da1suk8/gnarkspect
go list -m github.com/consensys/gnark      # must print the same version
```

This adds a `require` line to their `go.mod`. gnarkspect asks for gnark v0.9.0
and Go 1.19, which any module using a supported gnark already meets or exceeds,
so their gnark stays where it was. The second `go list` confirms it, and so
does every report (see [What it prints](report.md)).

To use a local checkout of gnarkspect instead of a published version, point the
module at it before the `go get`:

```bash
go mod edit -replace github.com/da1suk8/gnarkspect=/path/to/gnarkspect
```

**2. Add one test file** next to the circuit, in the circuit's package, as
`gnarkspect_test.go`. For a circuit that is declared in an external test
package, that package is the one its file names, `package circuit_test`:

```go
package circuit // the package the circuit is in

import (
	"fmt"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/da1suk8/gnarkspect"
)

func TestGnarkspect(t *testing.T) {
	// Compile the way the project does: same field, same builder, same options,
	// plus IgnoreUnconstrainedInputs. A gnark that checks for unconstrained
	// inputs itself fails the compile without it and leaves nothing to report
	// on; on a gnark without that check the option changes nothing.
	ccs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &Transfer{},
		frontend.IgnoreUnconstrainedInputs())
	if err != nil {
		t.Fatal(err)
	}
	report, err := gnarkspect.Analyze(ccs)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Print(report)
	// Err is non-nil when an input is unconstrained. Unused hint outputs are
	// printed with the rest of the report but do not fail the test.
	if report.Err() != nil {
		t.Fail()
	}
}
```

To accept a finding in the test, name it by its key before looking at `Err`.
`Allow` returns the keys that matched nothing:

```go
	// Nonce is bound by the contract that calls the verifier.
	if stale := report.Allow("unconstrained-input:Nonce"); len(stale) > 0 {
		t.Errorf("allowed, but not reported: %v", stale)
	}
```

The key of an input is `unconstrained-input:<name>`, the key of a hint output
`unused-hint-output:<hint>#<output>`; `Finding.Key` returns it. A `*` in place
of an index stands for any index, as it does in a line of the report:
`unconstrained-input:Proof_Path_*` accepts every element of the path.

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
