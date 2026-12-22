package gnarkspect

import (
	"container/heap"
	"math"
	"math/big"
	"reflect"
	"sort"
	"strings"

	"github.com/consensys/gnark/backend/witness"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/constraint/solver"
)

// This file reads, for one hint call, the constraints around it: the ones
// that mention an output of the call or a wire the solver computes from one.
// Every wire that does not depend on the outputs keeps the value it has in
// the solve MutateHints starts with, so most of these constraints are linear
// in how far the outputs move. directions.go solves them for the ways the
// outputs can move together. What comes out is only ever a replacement for
// MutateHints to try: the solver decides.

// maxReadTerms is how many terms, wires with their coefficients, are read
// around the hint calls of one witness at most. The calls share them out: each
// group of calls, and each public input moved along with it, has what is left
// divided by how many of those are left. A term counts once for each of the
// values its wire moves with, and at least once: that is the work it makes.
// Solving what was read counts too, a term for each number it goes over.
//
// Reading as many terms takes up to about three seconds.
const maxReadTerms = 5000000

// constantWire stands for the constant 1 where gnark has a term without a
// wire. gnark marks such a term with the same number.
const constantWire = math.MaxUint32

// A modulus does arithmetic modulo a prime on numbers that are reduced.
type modulus struct{ p *big.Int }

func (m modulus) mul(a, b *big.Int) *big.Int {
	c := new(big.Int).Mul(a, b)
	return c.Mod(c, m.p)
}

func (m modulus) add(a, b *big.Int) *big.Int {
	c := new(big.Int).Add(a, b)
	return c.Mod(c, m.p)
}

func (m modulus) neg(a *big.Int) *big.Int {
	c := new(big.Int).Neg(a)
	return c.Mod(c, m.p)
}

func (m modulus) inverse(a *big.Int) *big.Int { return new(big.Int).ModInverse(a, m.p) }

// A vector has a number for some of the values that can move: the outputs of
// a hint call by their positions and, when one is moved along, a public input
// at the position after them. A position it does not have stands for 0, and it
// never has a 0. A vector is a step, how far each of the values moves, or how
// far a wire moves for a step: the sum of the products.
type vector map[int]*big.Int

// addScaled adds k⋅w to v, which it returns: v itself, or a new one for nil.
func (m modulus) addScaled(v, w vector, k *big.Int) vector {
	if k.Sign() == 0 {
		return v
	}
	if v == nil {
		v = make(vector, len(w))
	}
	for i, x := range w {
		sum := m.mul(x, k)
		if v[i] != nil {
			sum = m.add(sum, v[i])
		}
		if sum.Sign() == 0 {
			delete(v, i)
		} else {
			v[i] = sum
		}
	}
	return v
}

// scaled returns k⋅v.
func (m modulus) scaled(v vector, k *big.Int) vector { return m.addScaled(nil, v, k) }

// dot returns the sum of the products of v and w.
func (m modulus) dot(v, w vector) *big.Int {
	if len(v) > len(w) {
		v, w = w, v
	}
	sum := new(big.Int)
	for i, x := range v {
		if w[i] != nil {
			sum.Add(sum, new(big.Int).Mul(x, w[i]))
		}
	}
	return sum.Mod(sum, m.p)
}

// positions lists what v has a number for, in order.
func (v vector) positions() []int {
	out := make([]int, 0, len(v))
	for i := range v {
		out = append(out, i)
	}
	sort.Ints(out)
	return out
}

// solvingSystem is the method the value frontend.Compile returns solves a
// system with. IsSolved calls it and drops the first result, which is where
// the values of the wires are. It has the same signature on every supported
// release.
type solvingSystem interface {
	Solve(w witness.Witness, opts ...solver.Option) (interface{}, error)
}

// solveOnce solves cs with w and returns what the solver has to show for it,
// or nil for a system that only says whether it is solved.
func solveOnce(cs Solvable, w witness.Witness, opts []solver.Option) (solution interface{}, err error) {
	if s, ok := cs.(solvingSystem); ok {
		return s.Solve(w, opts...)
	}
	return nil, cs.IsSolved(w, opts...)
}

// solutionValues returns the field elements the solution has under a name, or
// an invalid value. A solution is a pointer to a struct of one type for each
// curve, whose fields are slices of that curve's elements, so they are read
// the way the elements of a witness are.
func solutionValues(solution interface{}, name string) reflect.Value {
	v := reflect.ValueOf(solution)
	if v.Kind() != reflect.Ptr || v.IsNil() || v.Elem().Kind() != reflect.Struct {
		return reflect.Value{}
	}
	f := v.Elem().FieldByName(name)
	if !f.IsValid() || f.Kind() != reflect.Slice || !f.CanInterface() {
		return reflect.Value{}
	}
	if _, ok := reflect.New(f.Type().Elem()).Interface().(bigInter); !ok {
		return reflect.Value{}
	}
	return f
}

// bigInter is what the element types of all fields have in common.
type bigInter interface{ BigInt(*big.Int) *big.Int }

// A solvedSystem is a compiled system with the values its wires have in one
// solve, laid out so that what reads a wire can be looked up.
type solvedSystem struct {
	modulus
	sys         *constraint.System
	coefficient func(id int) string
	known       map[uint32]*big.Int // the coefficients looked up so far

	// The values: of every wire for R1CS; for SparseR1CS of the three wires
	// of every row, the public inputs having a row each before the first
	// constraint, and then inputs has the values of the inputs.
	wires  reflect.Value
	rows   [3]reflect.Value
	inputs []*big.Int
	sparse bool

	nbPublic, nbInputs int

	// By wire. setBy is the instruction that computes the wire, or -1 for an
	// input. afterTable is the last instruction before it that the wire
	// depends on and that is neither a constraint nor a hint, or -1: what a
	// lookup or a batch inversion reads cannot be asked of every release.
	// row is where rows has its value: three times the constraint, plus 0, 1
	// or 2; or -1.
	setBy, afterTable []int32
	// By instruction, the wire a constraint computes, or -1.
	computes []int32
	row      []int64
	// The instructions that read a wire, as lists linked through readers.
	lastReader []int32
	readers    []reader

	hints  []hintAt
	byKey  map[string]*hintGroup
	groups map[int]*hintGroup // by instruction, as far as looked up
}

type reader struct{ instruction, next int32 }

// hintAt is a hint call and the instruction that makes it.
type hintAt struct {
	instruction int
	hintCall
}

// solvedSystemOf puts together what solution, as Solve returned it, says of
// cs. groups are the hint calls that were seen in that solve. It returns nil
// when the values cannot be had: the system is not laid out the way gnark
// lays one out, or the solution is not.
func solvedSystemOf(cs interface{}, w witness.Witness, solution interface{}, groups []*hintGroup) *solvedSystem {
	sys := coreSystem(cs)
	resolver, ok := cs.(interface{ CoeffToString(id int) string })
	if sys == nil || !ok {
		return nil
	}
	s := &solvedSystem{
		modulus:     modulus{sys.Field()},
		sys:         sys,
		coefficient: resolver.CoeffToString,
		known:       map[uint32]*big.Int{},
		nbPublic:    sys.GetNbPublicVariables(),
		byKey:       map[string]*hintGroup{},
		groups:      map[int]*hintGroup{},
	}
	s.nbInputs = s.nbPublic + sys.GetNbSecretVariables()
	nbWires := s.nbInputs + sys.GetNbInternalVariables()
	switch shapeOf(sys.CommitmentInfo) {
	case ShapeR1CS:
		s.wires = solutionValues(solution, "W")
		if !s.wires.IsValid() || s.wires.Len() != nbWires {
			return nil
		}
	case ShapeSparseR1CS:
		s.sparse = true
		for i, name := range []string{"L", "R", "O"} {
			s.rows[i] = solutionValues(solution, name)
			if !s.rows[i].IsValid() || s.rows[i].Len() < s.nbPublic+sys.GetNbConstraints() {
				return nil
			}
		}
		var err error
		if s.inputs, err = elements(w.Vector()); err != nil || len(s.inputs) != s.nbInputs {
			return nil
		}
	default:
		return nil
	}
	for _, g := range groups {
		s.byKey[g.key] = g
	}
	s.index(nbWires)
	return s
}

// index goes through the instructions once, in the order the circuit made
// them. A wire is mentioned by the instruction that computes it before any
// other, so the first constraint that mentions a wire nothing has set is the
// one the solver computes it with.
func (s *solvedSystem) index(nbWires int) {
	s.computes = unset(len(s.sys.Instructions))
	s.setBy = unset(nbWires)
	s.afterTable = unset(nbWires)
	s.lastReader = unset(nbWires)
	if s.sparse {
		s.row = make([]int64, nbWires)
		for i := range s.row {
			s.row[i] = -1
		}
	}
	var (
		h    constraint.HintMapping
		r1c  constraint.R1C
		sr1c constraint.SparseR1C
	)
	for i := range s.sys.Instructions {
		inst := s.sys.Instructions[i].Unpack(s.sys)
		last := int32(-1)
		read := func(wire uint32) {
			if s.afterTable[wire] > last {
				last = s.afterTable[wire]
			}
			s.readers = append(s.readers, reader{int32(i), s.lastReader[wire]})
			s.lastReader[wire] = int32(len(s.readers) - 1)
		}
		readTerms := func(l constraint.LinearExpression) {
			for _, t := range l {
				if t.CID != constraint.CoeffIdZero && t.VID != constantWire {
					read(t.VID)
				}
			}
		}
		set := func(wire uint32) {
			s.setBy[wire], s.afterTable[wire] = int32(i), last
		}
		setFirst := func(wire uint32) {
			if int(wire) >= s.nbInputs && s.setBy[wire] < 0 {
				set(wire)
				s.computes[i] = int32(wire)
			}
		}
		switch b := s.sys.Blueprints[s.sys.Instructions[i].BlueprintID].(type) {
		case constraint.BlueprintHint:
			b.DecompressHint(&h, inst)
			for _, in := range h.Inputs {
				readTerms(in)
			}
			for wire := h.OutputRange.Start; wire < h.OutputRange.End; wire++ {
				set(wire)
			}
			s.hints = append(s.hints, hintAt{i, hintCall{id: h.HintID, start: h.OutputRange.Start, end: h.OutputRange.End}})
		case constraint.BlueprintR1C:
			b.DecompressR1C(&r1c, inst)
			sides := [3]constraint.LinearExpression{r1c.L, r1c.R, r1c.O}
			for _, l := range sides {
				readTerms(l)
			}
			for _, l := range sides {
				for _, t := range l {
					if t.VID != constantWire {
						setFirst(t.VID)
					}
				}
			}
		case constraint.BlueprintSparseR1C:
			b.DecompressSparseR1C(&sr1c, inst)
			if sr1c.Commitment != constraint.NOT {
				continue // it ties a commitment to a wire, and the solver does not check it
			}
			wires := [3]uint32{sr1c.XA, sr1c.XB, sr1c.XC}
			used := sparseWires(sr1c)
			for at, wire := range wires {
				if used[at] {
					read(wire)
				}
			}
			for at, wire := range wires {
				if used[at] {
					setFirst(wire)
					if s.row[wire] < 0 {
						s.row[wire] = 3*int64(inst.ConstraintOffset) + int64(at)
					}
				}
			}
		default:
			last = int32(i)
			for k := 0; k < b.NbOutputs(inst); k++ {
				set(inst.WireOffset + uint32(k))
			}
		}
	}
}

func unset(n int) []int32 {
	out := make([]int32, n)
	for i := range out {
		out[i] = -1
	}
	return out
}

// sparseWires says which of the wires of c its coefficients leave in it; see
// marker.sparseR1C.
func sparseWires(c constraint.SparseR1C) [3]bool {
	return [3]bool{
		c.QL != constraint.CoeffIdZero || c.QM != constraint.CoeffIdZero,
		c.QR != constraint.CoeffIdZero || c.QM != constraint.CoeffIdZero,
		c.QO != constraint.CoeffIdZero,
	}
}

// coeff returns the coefficient the system has under id. Its text is what
// every release gives it as: a decimal number, with a sign for some.
func (s *solvedSystem) coeff(id uint32) *big.Int {
	c := s.known[id]
	if c == nil {
		var ok bool
		if c, ok = new(big.Int).SetString(s.coefficient(int(id)), 10); !ok {
			c = new(big.Int)
		}
		c.Mod(c, s.p)
		s.known[id] = c
	}
	return c
}

// value returns the value the wire has in the solve. ok is false for a wire
// whose value the solution does not have, which takes a SparseR1CS wire that
// is in no constraint and that a call MutateHints did not see returned, or a
// lookup or a batch inversion.
func (s *solvedSystem) value(wire uint32) (v *big.Int, ok bool) {
	at := func(values reflect.Value, i int) (*big.Int, bool) {
		return values.Index(i).Addr().Interface().(bigInter).BigInt(new(big.Int)), true
	}
	switch {
	case wire == constantWire:
		return big.NewInt(1), true
	case !s.sparse:
		return at(s.wires, int(wire))
	case int(wire) < s.nbInputs:
		return s.inputs[wire], true
	case s.row[wire] >= 0:
		return at(s.rows[s.row[wire]%3], s.nbPublic+int(s.row[wire]/3))
	}
	if g, start := s.groupAt(int(s.setBy[wire])); g != nil {
		return g.outputs[wire-start], true
	}
	return nil, false
}

// groupAt returns the group of the hint call the instruction makes, with the
// first wire it sets. It is nil when the instruction is not a hint, or not a
// call that was seen. A call is told by the hint and the values of its
// inputs, as the group is.
func (s *solvedSystem) groupAt(i int) (g *hintGroup, start uint32) {
	if i < 0 {
		return nil, 0
	}
	b, ok := s.sys.Blueprints[s.sys.Instructions[i].BlueprintID].(constraint.BlueprintHint)
	if !ok {
		return nil, 0
	}
	var h constraint.HintMapping
	b.DecompressHint(&h, s.sys.Instructions[i].Unpack(s.sys))
	start = h.OutputRange.Start
	if g, ok := s.groups[i]; ok {
		return g, start
	}
	inputs := make([]*big.Int, len(h.Inputs))
	for k, in := range h.Inputs {
		if inputs[k], ok = s.sum(s.terms(in)); !ok {
			s.groups[i] = nil
			return nil, start
		}
	}
	g = s.byKey[callKey(h.HintID, s.p, inputs, int(h.OutputRange.End-start))]
	s.groups[i] = g
	return g, start
}

// locate finds the instructions that make the calls of each group. A group
// that is missing some of its calls has none: what is around the others
// would not be all there is.
func (s *solvedSystem) locate(groups []*hintGroup) map[*hintGroup][]int {
	ids := map[solver.HintID]bool{}
	for _, g := range groups {
		ids[g.hint.id] = true
	}
	found := map[*hintGroup][]int{}
	for _, h := range s.hints {
		if ids[h.id] {
			if g, _ := s.groupAt(h.instruction); g != nil {
				found[g] = append(found[g], h.instruction)
			}
		}
	}
	for g, calls := range found {
		if len(calls) != g.calls {
			delete(found, g)
		}
	}
	return found
}

// A scaledWire is a term: a wire and its coefficient.
type scaledWire struct {
	wire  uint32
	coeff *big.Int
}

func (s *solvedSystem) terms(l constraint.LinearExpression) []scaledWire {
	out := make([]scaledWire, 0, len(l))
	for _, t := range l {
		if t.CID != constraint.CoeffIdZero {
			out = append(out, scaledWire{t.VID, s.coeff(t.CID)})
		}
	}
	return out
}

// sum returns the value of the terms added up.
func (s *solvedSystem) sum(l []scaledWire) (*big.Int, bool) {
	sum := new(big.Int)
	for _, t := range l {
		v, ok := s.value(t.wire)
		if !ok {
			return nil, false
		}
		sum.Add(sum, new(big.Int).Mul(v, t.coeff))
	}
	return sum.Mod(sum, s.p), true
}

// A productConstraint is l ⋅ r == o, which a constraint of either shape can be
// written as. A sparse one is qM⋅a ⋅ b == -(qL⋅a + qR⋅b + qO⋅c + qC).
type productConstraint struct{ l, r, o []scaledWire }

// constraintAt returns the constraint the instruction is. ok is false for an
// instruction that is none.
func (s *solvedSystem) constraintAt(i int) (c productConstraint, ok bool) {
	inst := s.sys.Instructions[i].Unpack(s.sys)
	switch b := s.sys.Blueprints[s.sys.Instructions[i].BlueprintID].(type) {
	case constraint.BlueprintR1C:
		var r1c constraint.R1C
		b.DecompressR1C(&r1c, inst)
		return productConstraint{s.terms(r1c.L), s.terms(r1c.R), s.terms(r1c.O)}, true
	case constraint.BlueprintSparseR1C:
		var q constraint.SparseR1C
		b.DecompressSparseR1C(&q, inst)
		if q.QM != constraint.CoeffIdZero {
			c.l = []scaledWire{{q.XA, s.coeff(q.QM)}}
			c.r = []scaledWire{{q.XB, s.coeff(constraint.CoeffIdOne)}}
		}
		for _, t := range [4]struct{ wire, coeff uint32 }{{q.XA, q.QL}, {q.XB, q.QR}, {q.XC, q.QO}, {constantWire, q.QC}} {
			if t.coeff != constraint.CoeffIdZero {
				c.o = append(c.o, scaledWire{t.wire, s.neg(s.coeff(t.coeff))})
			}
		}
		return c, true
	}
	return c, false
}

// A wireMove is how a wire moves when the outputs of a call do: by the
// product of by and the step, or, when it is unknown, in some way that is not
// linear in the step or that a hint decides.
type wireMove struct {
	by      vector
	unknown bool
}

// surroundings are the constraints around the calls of one group, as far as
// they say how the outputs can move.
type surroundings struct {
	// linear has a vector for each constraint that is linear in the step. The
	// constraint holds for a step when their product is 0, and only then.
	linear []vector
	// products are the constraints that multiply two sides that both move.
	products []movedProduct
	// cut says that there was more to read than the limit, and read how many
	// terms were.
	cut  bool
	read int
}

// A movedProduct is the constraint l ⋅ r == o where both factors move: lv and
// rv are their values, and l, r and o say how far each side moves.
type movedProduct struct {
	l, r, o vector
	lv, rv  *big.Int
}

// refuses reports whether the constraint fails for the step.
func (m modulus) refuses(c movedProduct, step vector) bool {
	l, r := m.dot(c.l, step), m.dot(c.r, step)
	moved := m.add(m.mul(l, c.rv), m.mul(r, c.lv))
	moved = m.add(moved, m.mul(l, r))
	return moved.Cmp(m.dot(c.o, step)) != 0
}

// around reads the constraints around calls, instructions that make the calls
// of one group, each of which returns nbOutputs values. public is the wire of
// a public input that is moved along, or -1. limit is how many terms are read
// at most.
//
// The instructions that read a wire that moves are gone through in the order
// of the circuit. By then every wire in them is set, but the one a constraint
// computes, and it is known how each moves. Nothing linear comes from wires
// that move in an unknown way alone, so it is over when no other wire is left
// that moves and has not been gone through.
func (s *solvedSystem) around(calls []int, nbOutputs, public, limit int) surroundings {
	a := &walk{
		solvedSystem: s,
		moves:        map[uint32]wireMove{},
		calls:        map[int]bool{},
		queued:       map[int]bool{},
		from:         int32(calls[0]),
		limit:        limit,
	}
	for _, i := range calls {
		a.calls[i] = true
		a.queue(i, true)
	}
	if public >= 0 {
		// Whatever comes out of a table may depend on the public input.
		a.from = -1
		a.move(uint32(public), wireMove{by: unitVector(nbOutputs)})
	}
	for a.open > 0 && a.next.Len() > 0 && !a.found.cut {
		i := heap.Pop(&a.next).(int)
		if a.queued[i] {
			a.open--
		}
		if b, ok := s.sys.Blueprints[s.sys.Instructions[i].BlueprintID].(constraint.BlueprintHint); ok {
			a.hint(i, b)
		} else if c, ok := s.constraintAt(i); ok {
			a.constraint(i, c)
		}
	}
	return a.found
}

// A walk is one run of around.
type walk struct {
	*solvedSystem
	moves map[uint32]wireMove
	calls map[int]bool // the instructions that make the calls
	from  int32        // the first instruction a table may depend on the step after
	next  instructionHeap
	// queued has the instructions that are or were in next: true for one that
	// reads a wire whose move is known. open counts those still in next.
	queued map[int]bool
	open   int
	limit  int // of found.read
	found  surroundings
}

// unitVector is how a wire moves that is the value at position k.
func unitVector(k int) vector { return vector{k: big.NewInt(1)} }

func (a *walk) queue(i int, known bool) {
	before, in := a.queued[i]
	if !in {
		heap.Push(&a.next, i)
	}
	if known && !before {
		a.open++
	}
	a.queued[i] = before || known
}

// move records how a wire moves, and queues what reads it.
func (a *walk) move(wire uint32, m wireMove) {
	if !m.unknown && len(m.by) == 0 {
		return
	}
	a.moves[wire] = m
	for at := a.lastReader[wire]; at >= 0; at = a.readers[at].next {
		a.queue(int(a.readers[at].instruction), !m.unknown)
	}
}

// count adds n terms to what was read, and reports whether that is still
// within what is read around one call.
func (a *walk) count(n int) bool {
	a.found.read += n
	a.found.cut = a.found.read > a.limit
	return !a.found.cut
}

// countTerms is count for the terms of a sum.
func (a *walk) countTerms(l []scaledWire) bool {
	n := 0
	for _, t := range l {
		if by := a.moves[t.wire].by; len(by) > 1 {
			n += len(by)
		} else {
			n++
		}
	}
	return a.count(n)
}

// A movedSum is how a sum of terms moves: by the product of by and the step,
// plus set times how far the wire moves that the constraint itself computes.
type movedSum struct {
	wireMove
	set *big.Int // nil when that wire is not in the sum
}

func (m movedSum) fixed() bool { return !m.unknown && m.set == nil && len(m.by) == 0 }

// sumOf says how the terms, which instruction i has, move when added up.
func (a *walk) sumOf(l []scaledWire, i int) movedSum {
	var out movedSum
	for _, t := range l {
		if t.wire == constantWire {
			continue
		}
		if int(a.setBy[t.wire]) == i {
			if out.set == nil {
				out.set = new(big.Int)
			}
			out.set = a.add(out.set, t.coeff)
			continue
		}
		m, ok := a.moves[t.wire]
		switch {
		case ok && m.unknown, a.afterTable[t.wire] > a.from:
			out.unknown = true
		case ok:
			out.by = a.addScaled(out.by, m.by, t.coeff)
		}
	}
	return out
}

// hint goes through a hint call. What it returns when its inputs move is the
// hint's to say. A call of the group whose inputs stay as they are returns
// what it is made to return; one whose inputs move, as with a public input it
// is given, is made with other inputs, and is then not a call of the group.
func (a *walk) hint(i int, b constraint.BlueprintHint) {
	var h constraint.HintMapping
	b.DecompressHint(&h, a.sys.Instructions[i].Unpack(a.sys))
	same := true
	for _, in := range h.Inputs {
		terms := a.terms(in)
		if !a.countTerms(terms) {
			return
		}
		same = same && a.sumOf(terms, i).fixed()
	}
	for wire := h.OutputRange.Start; wire < h.OutputRange.End; wire++ {
		if !same {
			a.move(wire, wireMove{unknown: true})
		} else if a.calls[i] {
			a.move(wire, wireMove{by: unitVector(int(wire - h.OutputRange.Start))})
		}
	}
}

// constraint goes through a constraint. It either computes a wire, which then
// moves as the others make it, or it asks something of the step.
func (a *walk) constraint(i int, c productConstraint) {
	for _, side := range [3][]scaledWire{c.l, c.r, c.o} {
		if !a.countTerms(side) {
			return
		}
	}
	l, r, o := a.sumOf(c.l, i), a.sumOf(c.r, i), a.sumOf(c.o, i)
	computes := a.computes[i]
	if !l.fixed() && !r.fixed() {
		switch {
		case computes >= 0:
			a.move(uint32(computes), wireMove{unknown: true})
		case l.unknown || r.unknown || o.unknown:
		default:
			lv, lok := a.sum(c.l)
			rv, rok := a.sum(c.r)
			if lok && rok {
				a.found.products = append(a.found.products, movedProduct{l: l.by, r: r.by, o: o.by, lv: lv, rv: rv})
			}
		}
		return
	}

	// At most one factor moves: by how much l⋅r - o moves is linear in the
	// step and in the wire the constraint computes.
	minusOne := a.neg(big.NewInt(1))
	total := movedSum{wireMove: wireMove{by: a.scaled(o.by, minusOne), unknown: o.unknown}, set: new(big.Int)}
	if o.set != nil {
		total.set = a.neg(o.set)
	}
	for _, f := range [2]struct {
		moves movedSum
		other []scaledWire
	}{{l, c.r}, {r, c.l}} {
		if f.moves.fixed() {
			continue
		}
		// A factor that is multiplied by 0 can move as it likes.
		other, ok := a.sum(f.other)
		if ok && other.Sign() == 0 {
			continue
		}
		if !ok || f.moves.unknown {
			total.unknown = true
			continue
		}
		total.by = a.addScaled(total.by, f.moves.by, other)
		if f.moves.set != nil {
			total.set = a.add(total.set, a.mul(f.moves.set, other))
		}
	}
	switch {
	case total.unknown:
		if computes >= 0 {
			a.move(uint32(computes), wireMove{unknown: true})
		}
	case computes >= 0 && total.set.Sign() != 0:
		a.move(uint32(computes), wireMove{by: a.scaled(total.by, a.neg(a.inverse(total.set)))})
	case len(total.by) > 0:
		// It computes no wire, or one that is multiplied by 0, which the
		// solver leaves at 0.
		a.found.linear = append(a.found.linear, total.by)
	}
}

// held says for each output of the calls whether one of gnark's own hints
// takes it, the output alone, and returns 2 values or more for it but no more
// than half as many as the field has bits. That is how a value is held to a
// number of bits: api.ToBinary and gnark's range checks take it apart with such
// a hint. A hint that returns one value, as the inverse api.IsZero asks for,
// holds nothing, and a decomposition into more bits than that has room for some
// fractions of 1.
func (s *solvedSystem) held(calls []int, nbOutputs int) []bool {
	out := make([]bool, nbOutputs)
	var h constraint.HintMapping
	for _, i := range calls {
		_, start := s.groupAt(i)
		for k := range out {
			wire := start + uint32(k)
			for at := s.lastReader[wire]; at >= 0 && !out[k]; at = s.readers[at].next {
				inst := s.sys.Instructions[s.readers[at].instruction]
				b, ok := s.sys.Blueprints[inst.BlueprintID].(constraint.BlueprintHint)
				if !ok {
					continue
				}
				b.DecompressHint(&h, inst.Unpack(s.sys))
				if n := int(h.OutputRange.End - h.OutputRange.Start); n < 2 || n > s.p.BitLen()/2 {
					continue
				}
				if !strings.HasPrefix(s.sys.MHintsDependencies[h.HintID], gnarkPackages) {
					continue
				}
				for _, in := range h.Inputs {
					out[k] = out[k] || len(in) == 1 && in[0].VID == wire
				}
			}
		}
	}
	return out
}

// An instructionHeap gives instructions back in the order of the circuit.
type instructionHeap []int

func (h instructionHeap) Len() int            { return len(h) }
func (h instructionHeap) Less(i, j int) bool  { return h[i] < h[j] }
func (h instructionHeap) Swap(i, j int)       { h[i], h[j] = h[j], h[i] }
func (h *instructionHeap) Push(x interface{}) { *h = append(*h, x.(int)) }
func (h *instructionHeap) Pop() interface{} {
	old := *h
	last := old[len(old)-1]
	*h = old[:len(old)-1]
	return last
}
