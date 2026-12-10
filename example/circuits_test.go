package example

import (
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
)

// GnarkspectCircuits is for cmd/gnarkspect, which finds it by its name and
// calls it. It returns the circuits that cannot be compiled from their zero
// value, each under the name it is reported with. The other circuit types of
// the package are found without it.
//
// Nothing here needs gnarkspect: the function can stay in a module that does
// not require it.
func GnarkspectCircuits() map[string]frontend.Circuit {
	return map[string]frontend.Circuit{
		"SliceOfInputs": &SliceOfInputs{Terms: make([]frontend.Variable, 3)},
	}
}

// GnarkspectWitnesses is for cmd/gnarkspect -mutate, which finds it by its
// name as well. A key is the name a circuit is reported under, and the values
// are that circuit with its inputs set to values that satisfy it: one for
// each witness to solve the circuit with. A circuit that is not named here is
// checked as it is without -mutate.
//
// A finding is about the witness it was found with, so a circuit with
// branches wants a witness for each.
func GnarkspectWitnesses() map[string][]frontend.Circuit {
	return map[string][]frontend.Circuit{
		// 15 = 3⋅5 + 0. The remainder is the output the circuit drops.
		"OneHintOutputUnused": {&OneHintOutputUnused{Total: 15, Parts: 5}},
		// 17 = 3⋅5 + 2, and 2⋅5 + 7 as well.
		"RemainderNotBounded": {&RemainderNotBounded{Total: 17, Parts: 5, Quotient: 3}},
	}
}

// The solver has to be given the function of every hint a circuit calls. A
// module that hands its hints to the prover, with solver.WithHints, registers
// them here for the run of cmd/gnarkspect -mutate.
func init() {
	solver.RegisterHint(divMod)
}
