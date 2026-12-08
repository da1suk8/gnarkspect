package example

import "github.com/consensys/gnark/frontend"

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
