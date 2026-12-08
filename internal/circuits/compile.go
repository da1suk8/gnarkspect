//go:build go1.21

// The build constraint above is here for its other effect: it sets the language
// version of this file to Go 1.21, whatever go.mod says. From gnark v0.13 on
// the builders are generic functions, and passing one to frontend.Compile
// without naming its type argument needs Go 1.21. Writing the type argument out
// is not an option, since before v0.13 the builders take none.
//
// go.mod itself stays at the Go version of the oldest supported gnark, so that
// adding gnarkspect to a module never raises that module's go line. Keeping
// every mention of a builder in this one file is what makes that possible.

package circuits

import (
	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/consensys/gnark/frontend/cs/scs"
)

// CompileR1CS compiles c over BN254 to R1CS, the shape Groth16 proves.
//
// It passes frontend.IgnoreUnconstrainedInputs, as CompileSparseR1CS does. Most
// circuits in this package leave an input unconstrained on purpose, and a gnark
// that checks for that itself would return an error and no system to analyse.
// On the releases where that check is empty the option changes nothing.
func CompileR1CS(c frontend.Circuit) (constraint.ConstraintSystem, error) {
	return frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, c, frontend.IgnoreUnconstrainedInputs())
}

// CompileSparseR1CS compiles c over BN254 to sparse R1CS, the shape PLONK
// proves.
func CompileSparseR1CS(c frontend.Circuit) (constraint.ConstraintSystem, error) {
	return frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, c, frontend.IgnoreUnconstrainedInputs())
}

// CompileR1CSAsIs compiles c the way a project does when it passes no option,
// so with whatever checks the gnark in use makes by default.
func CompileR1CSAsIs(c frontend.Circuit) (constraint.ConstraintSystem, error) {
	return frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, c)
}
