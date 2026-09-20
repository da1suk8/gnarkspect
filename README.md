# gnarkspect

A static analyzer for [gnark](https://github.com/Consensys-Incorporated/gnark) constraint
systems. It compiles a circuit, walks the resulting constraint system, and
reports **under-constrained** wires — places where the circuit accepts values it
was meant to reject.

gnark calls `CheckUnconstrainedWires()` after every compile and ships an option
to bypass it, but the implementation is empty:

```go
// constraint/core.go:428
func (system *System) CheckUnconstrainedWires() error {
	// TODO @gbotrel
	return nil
}
```

**Status: early.** `analysis.Analyze` reports declared inputs that appear in no
constraint, for both R1CS and SparseR1CS. There is no command-line entry point
yet. See [docs/motivation.md](docs/motivation.md) for why this project exists
and [docs/gnark-constraint-api.md](docs/gnark-constraint-api.md) for the API
notes the implementation is built on. The stub itself is implemented upstream in
[Consensys-Incorporated/gnark#1827](https://github.com/Consensys-Incorporated/gnark/pull/1827).
