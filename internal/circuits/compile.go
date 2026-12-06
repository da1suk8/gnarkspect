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
func CompileR1CS(c frontend.Circuit) (constraint.ConstraintSystem, error) {
	return frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, c)
}

// CompileSparseR1CS compiles c over BN254 to sparse R1CS, the shape PLONK
// proves.
func CompileSparseR1CS(c frontend.Circuit) (constraint.ConstraintSystem, error) {
	return frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, c)
}
