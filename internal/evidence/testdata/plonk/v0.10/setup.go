// The PLONK setup as gnark has it from v0.10.0 on. ../plonk_test.go says why
// there are two.
package plonkevidence

import (
	"github.com/consensys/gnark/backend/plonk"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/test/unsafekzg"
)

// setup makes the keys for ccs from an SRS gnark makes for tests.
func setup(ccs constraint.ConstraintSystem) (plonk.ProvingKey, plonk.VerifyingKey, error) {
	srs, lagrange, err := unsafekzg.NewSRS(ccs)
	if err != nil {
		return nil, nil, err
	}
	return plonk.Setup(ccs, srs, lagrange)
}
