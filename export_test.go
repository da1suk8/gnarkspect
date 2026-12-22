package gnarkspect

import (
	"fmt"

	"github.com/consensys/gnark/backend/witness"
)

// TryRefused gives the solver each step MutateHints leaves out because a
// constraint is certain to refuse it, and returns the ones that were left out
// and, of those, the ones the solver accepts: there should be none. It makes
// the steps the way MutateHints does.
func TryRefused(cs Solvable, w witness.Witness, opts MutateOptions) (leftOut, accepted []string, err error) {
	hints := wrappable(opts.Hints)
	baseline := &solveRun{}
	solution, err := solveOnce(cs, w, baseline.options(hints))
	if err != nil {
		return nil, nil, err
	}
	var (
		values  *witnessValues
		publics []publicInput
	)
	if len(opts.Outputs) > 0 {
		if values, publics, err = namedPublicInputs(cs, w, opts.Outputs); err != nil {
			return nil, nil, err
		}
	}
	var mutable []*hintGroup
	for _, g := range baseline.groups() {
		if !g.inGnark() || opts.GnarkHints {
			mutable = append(mutable, g)
		}
	}
	// With no catalogue, a step that is left out and that the catalogue has as
	// well is given to the solver too.
	_, refused := derivedMutations(solvedSystemOf(cs, w, solution, baseline.groups()), mutable, publics, nil, maxReadTerms, minReadShare)
	for i := range refused {
		m, solved := &refused[i], w
		name := fmt.Sprintf("%s%v %v -> %v", shortHintName(m.group.hint.name), m.outputs, m.group.outputs, m.to)
		if m.public != nil {
			name += fmt.Sprintf(" with %s %s", m.public.name, m.publicTo)
			if solved, err = values.with(m.public.index, m.publicTo); err != nil {
				return nil, nil, err
			}
		}
		leftOut = append(leftOut, name)
		run := &solveRun{target: m}
		if cs.IsSolved(solved, run.options(hints)...) == nil {
			accepted = append(accepted, name)
		}
	}
	return leftOut, accepted, nil
}

func shortHintName(name string) string {
	for i := len(name) - 1; i >= 0; i-- {
		if name[i] == '.' {
			return name[i+1:]
		}
	}
	return name
}
