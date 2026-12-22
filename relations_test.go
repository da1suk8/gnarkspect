package gnarkspect

import (
	"fmt"
	"math/big"
	"reflect"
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
	return deriveWithShare(t, compile, circuit, assignment, fn, maxTerms, 0, change, publics...)
}

// deriveWithShare is derive where a call has minShare terms while any are left.
func deriveWithShare(t *testing.T, compile func(frontend.Circuit) (constraint.ConstraintSystem, error), circuit, assignment frontend.Circuit, fn solver.Hint, maxTerms, minShare int, change func(*constraint.System), publics ...publicInput) ([]*hintGroup, []mutation) {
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
	made, _ := derivedMutations(solvedSystemOf(ccs, w, solution, run.groups()), mutable, publics, nil, maxTerms, minShare)
	return mutable, made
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

// A share that is too small for a call to be read is of no use to it. A
// quarter of 1200 terms is less than the first call takes with its chain. With
// at least 1000 for each call while there are any left, it is read, and so are
// the others with what it leaves. Of 150 terms it leaves none.
func TestACallHasALeastShareOfTheTerms(t *testing.T) {
	xs := [4]frontend.Variable{uint64(1<<32 + 1), uint64(2<<32 + 2), uint64(3<<32 + 3), uint64(4<<32 + 4)}
	for name, compile := range shapes {
		for _, c := range []struct{ terms, minShare, cut int }{{1200, 0, 1}, {1200, 1000, 0}, {150, 1000, 4}} {
			groups, _ := deriveWithShare(t, compile, &manyLimbs{length: 100}, &manyLimbs{X: xs, K: 1}, circuits.LimbsHint, c.terms, c.minShare, nil)
			cut := 0
			for _, g := range groups {
				if g.tally.cut {
					cut++
				}
			}
			if cut != c.cut {
				t.Errorf("%s, %d terms, at least %d each: %d calls cut, want %d", name, c.terms, c.minShare, cut, c.cut)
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

// An interval of a field of 7 elements against the numbers it stands for: all
// intervals there are, and all that a multiple of one makes when added to
// another. What plus returns has every sum, wherever 0 lies in either, and
// nothing else when the multiple is by 1 or -1. It says that a sum may be
// anything exactly when the interval would have all the elements.
func TestIntervalsHaveEverySum(t *testing.T) {
	const p = 7
	field := modulus{big.NewInt(p)}
	all := []*interval{nil}
	for low := int64(0); low < p; low++ {
		for span := int64(0); span < p-1; span++ {
			all = append(all, &interval{big.NewInt(low), big.NewInt(span)})
		}
	}
	numbers := func(i *interval) (in [p]bool) {
		if i == nil {
			in[0] = true
			return in
		}
		for n := int64(0); n <= i.span.Int64(); n++ {
			in[(i.low.Int64()+n)%p] = true
		}
		return in
	}
	for _, i := range all {
		in := numbers(i)
		for x := int64(0); i != nil && x < p; x++ {
			if got := field.has(i, big.NewInt(x)); got != in[x] {
				t.Fatalf("%v from %v on has %d: %v, want %v", i.span, i.low, x, got, in[x])
			}
		}
		for _, j := range all {
			for k := int64(0); k < p; k++ {
				var sums [p]bool
				for a, ina := range in {
					for b, inb := range numbers(j) {
						if ina && inb {
							sums[(int64(a)+k*int64(b))%p] = true
						}
					}
				}
				sum, any := field.plus(i, j, big.NewInt(k))
				got := numbers(sum)
				if any {
					got = [p]bool{true, true, true, true, true, true, true}
				}
				for x := range sums {
					if sums[x] && !got[x] {
						t.Fatalf("%+v and %d times %+v: %+v does not have %d", i, k, j, sum, x)
					}
				}
				if (k == 1 || k == p-1) && got != sums {
					t.Fatalf("%+v and %d times %+v: %+v, want the numbers %v", i, k, j, sum, sums)
				}
				if all := got == [p]bool{true, true, true, true, true, true, true}; all != any {
					t.Fatalf("%+v and %d times %+v: %+v, any %v", i, k, j, sum, any)
				}
			}
		}
	}
}

// The same in the field of BN254, where an interval that starts below 0 starts
// at a number near p. 5 bits that are 1, 0, 0, 0 and 1, the lowest first, add
// up to 17, so their sum moves by -17 to 14. A step is out of the range when
// the sum would have to move by something else to make up for it.
func TestWhatFiveBitsMakeUpFor(t *testing.T) {
	field := modulus{ecc.BN254.ScalarField()}
	number := func(n int64) *big.Int { return field.add(big.NewInt(n), new(big.Int)) }
	third := field.inverse(big.NewInt(3))
	for _, sign := range []int64{1, -1} {
		var within *interval
		for i, bit := range []int64{1, 0, 0, 0, 1} {
			var any bool
			if within, any = field.plus(within, &interval{number(-bit), big.NewInt(1)}, number(sign<<uint(i))); any {
				t.Fatalf("5 bits can add up to anything")
			}
		}
		// The sum is subtracted when sign is 1: the step has to be what the
		// bits move by. When sign is -1 it is the step that is negated.
		c := wireMove{by: unitVector(0), within: within}
		for _, x := range []struct {
			step *big.Int
			out  bool
		}{
			{number(0), false}, {number(-14 * sign), false}, {number(17 * sign), false}, {number(-sign), false},
			{number(-15 * sign), true}, {number(18 * sign), true}, {number(-17*sign - 1), true},
			{third, true}, {field.neg(third), true}, {new(big.Int).Rsh(field.p, 1), true},
		} {
			if got := field.outOfRange(c, vector{0: x.step}); x.step.Sign() != 0 && got != x.out {
				t.Errorf("sign %d: a step of %v is out of the range: %v, want %v", sign, x.step, got, x.out)
			}
		}
	}
	// 253 bits are not enough to be any element, and 254 are.
	within, bits := (*interval)(nil), 0
	for any := false; !any && bits < 300; bits++ {
		within, any = field.plus(within, &interval{new(big.Int), big.NewInt(1)}, new(big.Int).Lsh(big.NewInt(1), uint(bits)))
	}
	if bits != 254 {
		t.Errorf("%d bits can add up to anything, want 254", bits)
	}
}

// Every constraint of one wire in a field of 5 elements: the wire is held to 0
// and 1 exactly when those two are the ones the constraint holds for.
func TestAWireIsHeldTo0And1WhenItsConstraintSaysSo(t *testing.T) {
	const p = 5
	noted := 0
	for n := 0; n < p*p*p*p*p*p; n++ {
		var k [6]int64 // (k0⋅w + k1) ⋅ (k2⋅w + k3) == k4⋅w + k5
		for i, rest := 0, n; i < 6; i, rest = i+1, rest/p {
			k[i] = int64(rest % p)
		}
		want := true
		for w := int64(0); w < p; w++ {
			holds := ((k[0]*w+k[1])*(k[2]*w+k[3])-k[4]*w-k[5])%p == 0
			want = want && holds == (w < 2)
		}
		side := func(of, constant int64) []scaledWire {
			return []scaledWire{{1, big.NewInt(of)}, {0, big.NewInt(constant)}}
		}
		s := &solvedSystem{modulus: modulus{big.NewInt(p)}, boolean: make([]bool, 2)}
		s.noteBoolean(productConstraint{side(k[0], k[1]), side(k[2], k[3]), side(k[4], k[5])})
		if s.boolean[1] != want {
			t.Fatalf("(%d⋅w + %d) ⋅ (%d⋅w + %d) == %d⋅w + %d holds w to 0 and 1: %v, want %v", k[0], k[1], k[2], k[3], k[4], k[5], s.boolean[1], want)
		}
		if want {
			noted++
		}
	}
	if noted == 0 {
		t.Error("no constraint holds a wire to 0 and 1")
	}
}

// The forms a constraint comes in, and the ones that look like them. w is wire
// 2 and v is wire 3, which nothing holds.
func TestTheFormsThatHoldAWireTo0And1(t *testing.T) {
	const w, v, one = 2, 3, 0
	field := modulus{ecc.BN254.ScalarField()}
	terms := func(of ...int64) (l []scaledWire) { // wire and coefficient by turns
		for i := 0; i < len(of); i += 2 {
			l = append(l, scaledWire{uint32(of[i]), field.add(big.NewInt(of[i+1]), new(big.Int))})
		}
		return l
	}
	for _, c := range []struct {
		name    string
		c       productConstraint
		boolean bool
	}{
		{"w⋅w == w", productConstraint{terms(w, 1), terms(w, 1), terms(w, 1)}, true},
		{"w⋅(1-w) == 0", productConstraint{terms(w, 1), terms(one, 1, w, -1), nil}, true},
		{"(1-w)⋅w == 0", productConstraint{terms(one, 1, w, -1), terms(w, 1), nil}, true},
		{"3w⋅(2w-2) == 0", productConstraint{terms(w, 3), terms(w, 2, one, -2), nil}, true},
		{"w⋅(w+1) == 2w", productConstraint{terms(w, 1), terms(w, 1, one, 1), terms(w, 2)}, true},
		{"w⋅(2-w) == 0", productConstraint{terms(w, 1), terms(one, 2, w, -1), nil}, false},
		{"w⋅w == 1", productConstraint{terms(w, 1), terms(w, 1), terms(one, 1)}, false},
		{"w⋅w == 0", productConstraint{terms(w, 1), terms(w, 1), nil}, false},
		{"w⋅1 == w", productConstraint{terms(w, 1), terms(one, 1), terms(w, 1)}, false},
		{"w⋅0 == 0", productConstraint{terms(w, 1), nil, nil}, false},
		{"w⋅(1-v) == 0", productConstraint{terms(w, 1), terms(one, 1, v, -1), nil}, false},
		{"w⋅(1-w) == v", productConstraint{terms(w, 1), terms(one, 1, w, -1), terms(v, 1)}, false},
		{"w⋅w == v", productConstraint{terms(w, 1), terms(w, 1), terms(v, 1)}, false},
	} {
		s := &solvedSystem{modulus: field, boolean: make([]bool, 4)}
		s.noteBoolean(c.c)
		if want := []bool{false, false, c.boolean, false}; !reflect.DeepEqual(s.boolean, want) {
			t.Errorf("%s: held to 0 and 1: %v, want %v", c.name, s.boolean, want)
		}
	}
	// A sparse constraint is qL⋅a + qR⋅b + qM⋅a⋅b + qO⋅c + qC == 0, with
	// coefficients by number: gnark's own numbers stand for 0, 1, 2 and -1.
	// Wire 0 is an input there and not the constant.
	const zero, plus, two, minus = constraint.CoeffIdZero, constraint.CoeffIdOne, constraint.CoeffIdTwo, constraint.CoeffIdMinusOne
	for _, c := range []struct {
		name    string
		c       constraint.SparseR1C
		boolean bool
	}{
		{"w⋅w - w == 0", constraint.SparseR1C{XA: 0, XB: 0, QL: minus, QM: plus}, true},
		{"w - w⋅w == 0", constraint.SparseR1C{XA: 0, XB: 0, QR: plus, QM: minus}, true},
		{"2w - w - w⋅w == 0", constraint.SparseR1C{XA: 0, XB: 0, XC: 0, QL: two, QO: minus, QM: minus}, true},
		{"w⋅w - 2w == 0", constraint.SparseR1C{XA: 0, XB: 0, QL: minus, QR: minus, QM: plus}, false},
		{"w⋅w - w - 1 == 0", constraint.SparseR1C{XA: 0, XB: 0, QL: minus, QM: plus, QC: minus}, false},
		{"w⋅w - v == 0", constraint.SparseR1C{XA: 0, XB: 0, XC: 3, QO: minus, QM: plus}, false},
		{"w⋅v - w == 0", constraint.SparseR1C{XA: 0, XB: 3, QL: minus, QM: plus}, false},
		{"w - w == 0", constraint.SparseR1C{XA: 0, XB: 0, QL: plus, QR: minus}, false},
	} {
		s := &solvedSystem{modulus: field, sparse: true, boolean: make([]bool, 4), known: map[uint32]*big.Int{
			zero: new(big.Int), plus: big.NewInt(1), two: big.NewInt(2), minus: field.neg(big.NewInt(1)),
		}}
		s.noteBoolean(s.sparseProduct(c.c))
		if want := []bool{c.boolean, false, false, false}; !reflect.DeepEqual(s.boolean, want) {
			t.Errorf("%s: held to 0 and 1: %v, want %v", c.name, s.boolean, want)
		}
	}
}

func TestFractionsAndWholeSteps(t *testing.T) {
	field := modulus{ecc.BN254.ScalarField()}
	number := func(a, b int64) *big.Int {
		return field.mul(field.add(big.NewInt(a), new(big.Int)), field.inverse(big.NewInt(b)))
	}
	limit := big.NewInt(1000)
	for _, c := range [][2]int64{{0, 1}, {1, 1}, {-1, 1}, {2, 3}, {-2, 3}, {5, 9}, {-1000, 999}, {1, 1000}} {
		a, b, ok := field.fraction(number(c[0], c[1]), limit)
		if !ok || a.Int64() != c[0] || b.Int64() != c[1] {
			t.Errorf("%d/%d is read as %v/%v, %v", c[0], c[1], a, b, ok)
		}
	}
	for _, c := range [][2]int64{{1001, 1}, {1, 1001}, {1001, 2}} {
		if a, b, ok := field.fraction(number(c[0], c[1]), limit); ok {
			t.Errorf("%d/%d is read as %v/%v, want nothing up to 1000", c[0], c[1], a, b)
		}
	}
	wide := new(big.Int).Lsh(big.NewInt(1), 84) // a third of the 254 bits
	wider := new(big.Int).Add(wide, big.NewInt(1))
	for _, c := range []struct {
		name            string
		direction, want vector
	}{
		{"3 and -2, given as 1 and -2/3", vector{0: number(1, 1), 4: number(-2, 3)}, vector{0: number(3, 1), 4: number(-2, 1)}},
		{"5, -9 and 4, given as 5/4, -9/4 and 1", vector{0: number(5, 4), 1: number(-9, 4), 2: number(1, 1)}, vector{0: number(5, 1), 1: number(-9, 1), 2: number(4, 1)}},
		{"6, 4 and 3, given as 1, 2/3 and 1/2", vector{0: number(1, 1), 1: number(2, 3), 2: number(1, 2)}, vector{0: number(6, 1), 1: number(4, 1), 2: number(3, 1)}},
		{"one value", vector{3: number(7, 5)}, vector{3: number(1, 1)}},
		{"2^84", vector{0: number(1, 1), 1: wide}, vector{0: number(1, 1), 1: wide}},
		{"-2^84", vector{0: number(1, 1), 1: field.neg(wide)}, vector{0: number(1, 1), 1: field.neg(wide)}},
		{"more than 2^84", vector{0: number(1, 1), 1: wider}, nil},
		{"denominators that multiply to more", vector{0: number(1, 1), 1: field.inverse(wide), 2: field.inverse(new(big.Int).Sub(wide, big.NewInt(1)))}, nil},
	} {
		if got := field.whole(c.direction); fmt.Sprint(got) != fmt.Sprint(c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

// spread comes to every number once, and the first few of them are far apart.
func TestSpreadComesToEachOnce(t *testing.T) {
	for n := 0; n < 300; n++ {
		seen := make([]bool, n)
		for _, i := range spread(n) {
			if seen[i] {
				t.Fatalf("%d: comes to %d twice", n, i)
			}
			seen[i] = true
		}
		if got := len(spread(n)); got != n {
			t.Fatalf("%d numbers of %d", got, n)
		}
	}
	// Of 1000, each tenth has one of the first 20.
	var tenths [10]bool
	for _, i := range spread(1000)[:20] {
		tenths[i/100] = true
	}
	if tenths != [10]bool{true, true, true, true, true, true, true, true, true, true} {
		t.Errorf("the first 20 of 1000 are in the tenths %v", tenths)
	}
}

// Two hints, one called 100 times with 4 mutations a call and one called twice
// with 2: of 20, the second has its 4 and the first 16, each of another call
// and of each of the 4 kinds as many. The order is the one they are in.
func TestShareIsFairToHintsAndCalls(t *testing.T) {
	var derived []mutation
	at := map[*hintGroup]int{}
	for i := 0; i < 100; i++ {
		g := &hintGroup{hint: &wrappedHint{name: "many"}}
		at[g] = i
		for k := 0; k < 4; k++ {
			derived = append(derived, mutation{group: g, outputs: []int{k}})
		}
	}
	for i := 0; i < 2; i++ {
		g := &hintGroup{hint: &wrappedHint{name: "few"}}
		at[g] = 100 + i
		derived = append(derived, mutation{group: g, outputs: []int{0}}, mutation{group: g, outputs: []int{1}})
	}
	few, calls, kinds, last := 0, map[int]bool{}, [4]int{}, -1
	for _, m := range share(derived, 20) {
		place := 4*at[m.group] + m.outputs[0]
		if place <= last {
			t.Errorf("call %d, mutation %d comes after a later one", at[m.group], m.outputs[0])
		}
		last = place
		if m.group.hint.name == "few" {
			few++
			continue
		}
		calls[at[m.group]] = true
		kinds[m.outputs[0]]++
	}
	if few != 4 || len(calls) != 16 || kinds != [4]int{4, 4, 4, 4} {
		t.Errorf("%d of the hint with 4, %d calls of the other and %v of each kind; want 4, 16 and 4 each", few, len(calls), kinds)
	}
	for _, n := range []int{0, 1, 403, 404, 500} {
		want := n
		if want > 404 {
			want = 404
		}
		if got := len(share(derived, n)); got != want {
			t.Errorf("%d of 404: %d", n, got)
		}
	}
}
