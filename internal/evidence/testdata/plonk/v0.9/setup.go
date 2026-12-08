// The PLONK setup as gnark v0.9.0 and v0.9.1 have it. ../plonk_test.go says
// why there are two.
package plonkevidence

import (
	"github.com/consensys/gnark/backend/plonk"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/test"
)

// setup makes the keys for ccs from an SRS gnark makes for tests.
func setup(ccs constraint.ConstraintSystem) (plonk.ProvingKey, plonk.VerifyingKey, error) {
	srs, err := test.NewKZGSRS(ccs)
	if err != nil {
		return nil, nil, err
	}
	return plonk.Setup(ccs, srs)
}
