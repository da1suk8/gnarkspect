package gnarkspect

import (
	"fmt"
	"math/big"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
	"github.com/da1suk8/gnarkspect/internal/circuits"
)

// lookedUp splits X into limbs and holds the low one to what a second hint
// makes of Y, which has nothing to do with the limbs as far as a hint goes.
type lookedUp struct {
	X, Y frontend.Variable
}

func (c *lookedUp) Define(api frontend.API) error {
	out, err := api.Compiler().NewHint(circuits.LimbsHint, 2, c.X)
	if err != nil {
		return err
	}
	api.AssertIsEqual(api.Add(api.Mul(out[0], uint64(1)<<32), out[1]), c.X)
	other, err := api.Compiler().NewHint(circuits.IdentityHint, 1, c.Y)
	if err != nil {
		return err
	}
	api.AssertIsEqual(out[1], other[0])
	return nil
}

// notAHint is a blueprint of an instruction that is neither a constraint nor
// a hint, as gnark's lookup tables have. It has the methods every blueprint
// has and none that says what it reads.
type notAHint struct {
	constraint.Blueprint
	nbOutputs int
}

func (b *notAHint) NbOutputs(constraint.Instruction) int { return b.nbOutputs }

// makeLookup turns the nth hint call of the system, which returns one value,
// into an instruction that is not a hint.
func makeLookup(sys *constraint.System, nth int) {
	at := 0
	for i := range sys.Instructions {
		b := sys.Blueprints[sys.Instructions[i].BlueprintID]
		if _, ok := b.(constraint.BlueprintHint); !ok {
			continue
		}
		if at++; at == nth {
			sys.Blueprints = append(sys.Blueprints, &notAHint{b, 1})
			sys.Instructions[i].BlueprintID = constraint.BlueprintID(len(sys.Blueprints) - 1)
			sys.Instructions[i].WireOffset-- // a hint has its outputs before it, a lookup after
		}
	}
}

// derive compiles and solves a circuit and returns the mutations the
// constraints give for the calls of the hint named, next to no others.
func derive(t *testing.T, compile func(frontend.Circuit) (constraint.ConstraintSystem, error), circuit, assignment frontend.Circuit, fn solver.Hint, maxTerms int, change func(*constraint.System), publics ...publicInput) ([]*hintGroup, []mutation) {
	t.Helper()
	ccs, err := compile(circuit)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	w, err := frontend.NewWitness(assignment, ecc.BN254.ScalarField())
	if err != nil {
		t.Fatalf("witness: %v", err)
	}
	run := &solveRun{}
	hints := wrappable([]solver.Hint{circuits.LimbsHint, circuits.IdentityHint, squares})
	solution, err := solveOnce(ccs, w, run.options(hints))
	if err != nil {
		t.Fatalf("solving: %v", err)
	}
	if change != nil {
		change(coreSystem(ccs))
	}
	var mutable []*hintGroup
	for _, g := range run.groups() {
		if g.hint.id == solver.GetHintID(fn) {
			mutable = append(mutable, g)
		}
	}
	return mutable, derivedMutations(solvedSystemOf(ccs, w, solution, run.groups()), mutable, publics, nil, maxTerms)
}

var shapes = map[string]func(frontend.Circuit) (constraint.ConstraintSystem, error){
	"R1CS":       circuits.CompileR1CS,
	"SparseR1CS": circuits.CompileSparseR1CS,
}

// What a hint makes of other inputs stays as it is when the limbs move, so
// the low limb cannot. A lookup after the call may have read a limb, and
// nothing is taken from the constraint that has what it gave.
func TestWhatALookupGivesIsNotRead(t *testing.T) {
	limbs := &lookedUp{X: uint64(3<<32 + 5), Y: 5}
	for name, compile := range shapes {
		if _, got := derive(t, compile, &lookedUp{}, limbs, circuits.LimbsHint, maxReadTerms, nil); len(got) != 0 {
			t.Errorf("%s: %d mutations of limbs that a hint pins, want none", name, len(got))
		}
		_, got := derive(t, compile, &lookedUp{}, limbs, circuits.LimbsHint, maxReadTerms, func(sys *constraint.System) { makeLookup(sys, 2) })
		if len(got) != 4 {
			t.Errorf("%s: %d mutations of limbs held to what a lookup gave, want 4", name, len(got))
		}
	}
}

// fedByLookup splits what a first hint returns of X into limbs. Nothing but
// the second hint takes that value. twice adds a call of that hint with X.
type fedByLookup struct {
	X     frontend.Variable
	twice bool
}

func (c *fedByLookup) Define(api frontend.API) error {
	x, err := api.Compiler().NewHint(circuits.IdentityHint, 1, c.X)
	if err != nil {
		return err
	}
	inputs := []frontend.Variable{x[0]}
	if c.twice {
		inputs = append(inputs, c.X)
	}
	for _, in := range inputs {
		out, err := api.Compiler().NewHint(circuits.LimbsHint, 2, in)
		if err != nil {
			return err
		}
		api.AssertIsEqual(api.Add(api.Mul(out[0], uint64(1)<<32), out[1]), c.X)
	}
	return nil
}

// The solution of a SparseR1CS has the values of the wires that are in its
// rows. What a lookup returned and only a hint takes is in none, and without
// it the call of that hint cannot be told from others. An equal call that can
// be told is then left alone too: the two are replaced together.
func TestACallThatIsGivenAValueInNoConstraint(t *testing.T) {
	lookup := func(sys *constraint.System) { makeLookup(sys, 1) }
	for name, compile := range shapes {
		for _, twice := range []bool{false, true} {
			for _, change := range []func(*constraint.System){nil, lookup} {
				unread, want := change != nil && name == "SparseR1CS", 4
				if unread {
					want = 0
				}
				groups, got := derive(t, compile, &fedByLookup{twice: twice}, &fedByLookup{X: uint64(3<<32 + 5)}, circuits.LimbsHint, maxReadTerms, change)
				if len(groups) != 1 || groups[0].tally.unread != unread || len(got) != want {
					t.Errorf("%s, first call a lookup %v, twice %v: %d groups, unread %v and %d mutations, want 1, %v and %d",
						name, change != nil, twice, len(groups), groups[0].tally.unread, len(got), unread, want)
				}
			}
		}
	}
}

// besideLookup splits X into limbs. P and what a hint returned of Q before the
// call are added to the relation of the limbs.
type besideLookup struct {
	P    frontend.Variable `gnark:",public"`
	X, Q frontend.Variable
}

func (c *besideLookup) Define(api frontend.API) error {
	q, err := api.Compiler().NewHint(circuits.IdentityHint, 1, c.Q)
	if err != nil {
		return err
	}
	out, err := api.Compiler().NewHint(circuits.LimbsHint, 2, c.X)
	if err != nil {
		return err
	}
	api.AssertIsEqual(api.Add(api.Mul(out[0], uint64(1)<<32), out[1], c.P), api.Add(c.X, q[0]))
	return nil
}

// A lookup before the call has not read what the call returns, and may have
// read a public input, so the relation is read for the outputs alone.
func TestWhatALookupGivesIsNotReadWithANamedInput(t *testing.T) {
	p := publicInput{name: "P", index: 0, value: big.NewInt(7)}
	for name, compile := range shapes {
		for _, c := range []struct {
			change     func(*constraint.System)
			kept, with int
		}{
			{nil, 4, 6}, // 2^32 less of P for the high limb, 1 less for the low one
			{func(sys *constraint.System) { makeLookup(sys, 1) }, 4, 0},
		} {
			_, got := derive(t, compile, &besideLookup{}, &besideLookup{P: 7, X: uint64(3<<32 + 5), Q: 7}, circuits.LimbsHint, maxReadTerms, c.change, p)
			kept, with := 0, 0
			for _, m := range got {
				if m.public == nil {
					kept++
				} else {
					with++
				}
			}
			if kept != c.kept || with != c.with {
				t.Errorf("%s, first call a lookup %v: %d mutations without P and %d with it, want %d and %d", name, c.change != nil, kept, with, c.kept, c.with)
			}
		}
	}
}

// manyLimbs splits each of X into limbs that nothing holds. The first limbs of
// the first X go through a chain of constraints on top.
type manyLimbs struct {
	X      [4]frontend.Variable
	K      frontend.Variable
	length int
}

func (c *manyLimbs) Define(api frontend.API) error {
	for i, x := range c.X {
		out, err := api.Compiler().NewHint(circuits.LimbsHint, 2, x)
		if err != nil {
			return err
		}
		api.AssertIsEqual(api.Add(api.Mul(out[0], uint64(1)<<32), out[1]), x)
		for k := 0; i == 0 && k < c.length; k++ {
			out[0] = api.Mul(out[0], c.K)
		}
	}
	return nil
}

// The calls share the terms out: one that has more around it than its share
// is cut, and those after it have what it left. With 100 terms for four calls
// the first has 25, which a chain of 100 constraints goes past; the other
// three then have about 25 each, and need fewer than 10.
func TestTheCallsShareTheTermsOut(t *testing.T) {
	xs := [4]frontend.Variable{uint64(1<<32 + 1), uint64(2<<32 + 2), uint64(3<<32 + 3), uint64(4<<32 + 4)}
	for name, compile := range shapes {
		for _, c := range []struct {
			terms int
			cut   [4]bool
		}{
			{10000, [4]bool{}},
			{100, [4]bool{true, false, false, false}},
			{0, [4]bool{true, true, true, true}},
		} {
			groups, got := derive(t, compile, &manyLimbs{length: 100}, &manyLimbs{X: xs, K: 1}, circuits.LimbsHint, c.terms, nil)
			var cut [4]bool
			for i, g := range groups {
				cut[i] = g.tally.cut
			}
			if cut != c.cut {
				t.Errorf("%s, %d terms: cut = %v, want %v", name, c.terms, cut, c.cut)
			}
			for _, m := range got {
				// With no constraint read each output moves alone, which
				// MutateHints has without the constraints. A call that
				// was read moves both.
				if together := !c.cut[m.group.order]; (len(m.outputs) == 2) != together && m.group.order > 0 {
					t.Errorf("%s, %d terms: call %d has outputs %v moved", name, c.terms, m.group.order, m.outputs)
				}
			}
		}
	}
}

func squares(_ *big.Int, in, out []*big.Int) error {
	for i := range out {
		out[i].Mul(in[0], big.NewInt(int64(i*i)))
	}
	return nil
}

// twiceSummed holds 8 outputs to their sum and to the sum of each times its
// position.
type twiceSummed struct{ X frontend.Variable }

func (c *twiceSummed) Define(api frontend.API) error {
	out, err := api.Compiler().NewHint(squares, 8, c.X)
	if err != nil {
		return err
	}
	var sum, weighted frontend.Variable = 0, 0
	for i, o := range out {
		sum = api.Add(sum, o)
		weighted = api.Add(weighted, api.Mul(o, i))
	}
	api.AssertIsEqual(sum, api.Mul(c.X, 140))
	api.AssertIsEqual(weighted, api.Mul(c.X, 784))
	return nil
}

// Of more than 6 outputs that are tied, each that can move does so with the
// nearest before it: here the two next to it, by 1, -2 and 1. The others can
// move together in any three.
func TestTheNearestOutputsMoveTogether(t *testing.T) {
	for name, compile := range shapes {
		groups, got := derive(t, compile, &twiceSummed{}, &twiceSummed{X: 5}, squares, maxReadTerms, nil)
		var moved []string
		for _, m := range got {
			at := fmt.Sprint(m.outputs)
			if len(moved) == 0 || moved[len(moved)-1] != at {
				moved = append(moved, at)
			}
		}
		if want := "[[0 1 2] [1 2 3] [2 3 4] [3 4 5] [4 5 6] [5 6 7]]"; fmt.Sprint(moved) != want || len(got) != 24 {
			t.Errorf("%s: %d mutations of the outputs %v, want 24 of %s", name, len(got), moved, want)
		}
		if !groups[0].tally.more {
			t.Errorf("%s: not said that there are other ways to move", name)
		}
	}
}

// Solving what was read counts as well: 60 values in 30 equations that each
// have a number for all of them.
func TestSolvingStopsAtTheLimit(t *testing.T) {
	field := modulus{big.NewInt(1000003)}
	full := func(limit int) *tableau {
		tab := &tableau{modulus: field, limit: limit}
		for r := int64(0); r < 30; r++ {
			row := vector{}
			for v := int64(0); v < 60; v++ {
				row[int(v)] = new(big.Int).Exp(big.NewInt(v+2), big.NewInt(r+1), field.p)
			}
			tab.add(row)
		}
		return tab
	}
	values := make([]int, 60)
	for i := range values {
		values[i] = i
	}
	tab := full(1 << 40)
	directions, _ := tab.directions(values)
	if len(directions) != 30 {
		t.Fatalf("%d directions of 60 values in 30 equations, want 30", len(directions))
	}
	tab = full(1 << 40)
	tab.limit = tab.work
	if directions, more := tab.directions(values); len(directions) >= 30 || !more {
		t.Errorf("%d directions and more %v with nothing left to spend, want fewer than 30 and true", len(directions), more)
	}
}
