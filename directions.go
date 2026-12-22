package gnarkspect

import (
	"math/big"
	"math/bits"
	"sort"
	"strconv"
	"strings"
)

// This file solves what relations.go read around a hint call for the
// directions the outputs of the call can move in, and turns them into
// mutations.
//
// A direction is a step for some of the outputs, and maybe for a public input,
// that every linear constraint read holds for, with any multiple of it, and
// that is as small as such a step gets: no direction moves only some of the
// values another one moves. Every step the constraints hold for is a sum of
// directions.

const (
	// Values that the constraints tie together have a direction for each
	// smallest set of them that can move. All of them are found among at most
	// this many values. Among more there can be too many to try, and one is
	// found for each value that can move with values before it.
	maxTiedValues = 6

	// A direction is tried at the multiples that move one of its values by 1,
	// for at most this many of its values.
	maxUnitSteps = 16
)

// A tableau is a set of linear equations in the step, each solved for one of
// the values: a row has a 1 for the value it is solved for, and no other row
// has a number for that value.
type tableau struct {
	modulus
	rows   []vector
	solved []int // by row, the value it is solved for
	work   int   // the numbers gone over so far
	limit  int   // work goes on while it is at most this
}

// minus returns v less k⋅row, and counts the work.
func (t *tableau) minus(v, row vector, k *big.Int) vector {
	t.work += len(row)
	return t.addScaled(v, row, t.neg(k))
}

// add adds the equation row ⋅ step == 0. One that follows from the others
// changes nothing.
func (t *tableau) add(row vector) {
	row = t.scaled(row, big.NewInt(1))
	for r, value := range t.solved {
		if k := row[value]; k != nil {
			row = t.minus(row, t.rows[r], k)
		}
	}
	if len(row) == 0 {
		return
	}
	t.rows = append(t.rows, row)
	t.solved = append(t.solved, 0)
	t.solve(len(t.rows)-1, row.positions()[0])
}

// solve solves row r for the value, which it has a number for.
func (t *tableau) solve(r, value int) {
	t.rows[r] = t.scaled(t.rows[r], t.inverse(t.rows[r][value]))
	t.solved[r] = value
	for i, row := range t.rows {
		if k := row[value]; i != r && k != nil {
			t.rows[i] = t.minus(row, t.rows[r], k)
		}
	}
}

// step returns the step that moves value by 1 and the others as the rows say,
// all of them values the rows are solved for. No row is solved for value.
func (t *tableau) step(value int) vector {
	step := unitVector(value)
	for r, row := range t.rows {
		if k := row[value]; k != nil {
			step[t.solved[r]] = t.neg(k)
		}
	}
	return step
}

// tied divides the values from 0 to size-1 into sets, each in order: two
// values are in one set when some direction moves both.
func (t *tableau) tied(size int) [][]int {
	set := make([]int, size) // by value, an earlier value of its set or itself
	for i := range set {
		set[i] = i
	}
	var first func(i int) int
	first = func(i int) int {
		if set[i] != i {
			set[i] = first(set[i])
		}
		return set[i]
	}
	for _, row := range t.rows {
		values := row.positions()
		for _, v := range values[1:] {
			a, b := first(values[0]), first(v)
			if a > b {
				a, b = b, a
			}
			set[b] = a
		}
	}
	var (
		out [][]int
		at  = map[int]int{}
	)
	for v := range set {
		f := first(v)
		if _, ok := at[f]; !ok {
			at[f] = len(out)
			out = append(out, nil)
		}
		out[at[f]] = append(out[at[f]], v)
	}
	return out
}

// directions returns the directions among values, one of the sets tied
// returns, the ones that move fewer values first. more says that there are
// others. Each is given at one of its multiples.
func (t *tableau) directions(values []int) (out []vector, more bool) {
	in := map[int]bool{}
	for _, v := range values {
		in[v] = true
	}
	own := &tableau{modulus: t.modulus, limit: t.limit - t.work}
	for r, row := range t.rows {
		if in[t.solved[r]] {
			own.rows = append(own.rows, row)
			own.solved = append(own.solved, t.solved[r])
		}
	}
	switch free := len(values) - len(own.rows); {
	case free == 0:
		return nil, false
	case len(values) <= maxTiedValues:
		return own.all(values), false
	default:
		out, all := own.nearest(values)
		t.work += own.work
		return out, free > 1 || !all
	}
}

// all returns every direction among values. A set of values has one when the
// equations leave it a step with the other values where they are, and no
// smaller set inside it has.
func (t *tableau) all(values []int) []vector {
	var (
		out   []vector
		found []uint
		sets  []uint // bit i stands for values[i]
	)
	for s := uint(1); s < 1<<uint(len(values)); s++ {
		sets = append(sets, s)
	}
	sort.SliceStable(sets, func(a, b int) bool { return bits.OnesCount(sets[a]) < bits.OnesCount(sets[b]) })
next:
	for _, s := range sets {
		for _, f := range found {
			if s&f == f {
				continue next
			}
		}
		within := &tableau{modulus: t.modulus}
		for _, row := range t.rows {
			part := vector{}
			for i, v := range values {
				if s&(1<<uint(i)) != 0 && row[v] != nil {
					part[v] = row[v]
				}
			}
			within.add(part)
		}
		solved := map[int]bool{}
		for _, v := range within.solved {
			solved[v] = true
		}
		for i, v := range values {
			if s&(1<<uint(i)) != 0 && !solved[v] {
				found = append(found, s)
				out = append(out, within.step(v))
				break
			}
		}
	}
	return out
}

// nearest returns, for each of values that can move with values before it, the
// direction that moves it with the nearest of them: the first value it moves
// comes as late as in any. It goes through the values in order and keeps the
// rows solved for the latest values that can take one. all is false when it
// stopped at the limit. It changes t.
func (t *tableau) nearest(values []int) (out []vector, all bool) {
	settled := make([]bool, len(t.rows)) // solved for a value gone through
next:
	for _, v := range values {
		if t.work > t.limit {
			return out, false
		}
		for r, row := range t.rows {
			if !settled[r] && row[v] != nil {
				t.solve(r, v)
				settled[r] = true
				continue next
			}
		}
		out = append(out, t.step(v))
		earliest := -1
		for r, row := range t.rows {
			if row[v] != nil && (earliest < 0 || t.solved[r] < t.solved[earliest]) {
				earliest = r
			}
		}
		if earliest >= 0 {
			t.solve(earliest, v)
		}
	}
	return out, true
}

// mutationKey names what a mutation changes, whatever order its outputs are
// in.
func mutationKey(m mutation) string {
	at := make([]int, len(m.outputs))
	for i := range at {
		at[i] = i
	}
	sort.Slice(at, func(a, b int) bool { return m.outputs[at[a]] < m.outputs[at[b]] })
	var b strings.Builder
	if m.public != nil {
		b.WriteString(strconv.Itoa(m.public.index) + "=" + m.publicTo.Text(16))
	}
	for _, i := range at {
		b.WriteString("/" + strconv.Itoa(m.outputs[i]) + "=" + m.to[i].Text(16))
	}
	return b.String()
}

// A derivation makes the mutations of a group that come from the constraints
// around its calls.
type derivation struct {
	system *solvedSystem
	group  *hintGroup
	calls  []int // the instructions that make the calls
	// catalogue has the keys of the mutations the group has without the
	// constraints. held says which outputs are held to a number of bits.
	catalogue map[string]bool
	held      []bool
}

// mutations returns the mutations that move outputs of the group, and public
// with them when it is not nil, in the directions the constraints leave. It
// notes in the group's tally what it did not get to. read is how many terms
// it took, which is not much above limit.
func (d *derivation) mutations(public *publicInput, limit int) (out []mutation, read int) {
	var (
		s    = d.system
		n    = len(d.group.outputs)
		size = n
		wire = -1
	)
	if public != nil {
		size, wire = n+1, public.index
		if !s.sparse {
			wire++ // the constant 1 comes first
		}
	}
	around := s.around(d.calls, n, wire, limit)
	if around.cut {
		d.group.tally.cut = true
	}
	// Once every value has an equation nothing moves, whatever the rest say.
	t := &tableau{modulus: s.modulus, work: around.read, limit: limit}
	if around.cut {
		t.limit = 2 * limit // for what was read before the limit
	}
	for _, row := range around.linear {
		if len(t.rows) == size {
			break
		}
		if t.work > t.limit {
			d.group.tally.cut = true
			break
		}
		t.add(row)
	}
	for _, values := range t.tied(size) {
		if public != nil && values[len(values)-1] != n {
			continue // the witness is kept: there without public as well
		}
		directions, more := t.directions(values)
		if more {
			d.group.tally.more = true
		}
		for _, direction := range directions {
			if public != nil && (direction[n] == nil || len(direction) == 1) {
				continue
			}
			out = append(out, d.along(direction, public, around.products)...)
		}
	}
	return out, t.work
}

// along returns the mutations that move the values along a direction: at each
// multiple of it that moves one of them by 1, up and then down. One that a
// constraint in products refuses is left out.
//
// When the catalogue has one of those multiples, the direction is one it
// tries, and one of the others is added only when every output it moves by
// anything but 1 or -1 is not held to a number of bits. Such an output moves by
// a fraction of 1, a value about as wide as the field.
func (d *derivation) along(direction vector, public *publicInput, products []movedProduct) []mutation {
	var (
		s        = d.system
		moved    = direction.positions()
		minusOne = s.neg(big.NewInt(1))
		all      []mutation // every mutation, and in free those that move no held output by a fraction
		free     []mutation
		seen     = map[string]bool{}
		listed   = false
	)
	if len(moved) > maxUnitSteps {
		moved = moved[:maxUnitSteps]
		d.group.tally.more = true
	}
	for _, unit := range moved {
		up := s.scaled(direction, s.inverse(direction[unit]))
		for _, step := range []vector{up, s.scaled(up, minusOne)} {
			m := d.mutation(step, public)
			key := mutationKey(m)
			if d.catalogue[key] {
				listed = true
			}
			if d.catalogue[key] || seen[key] || refusedByAny(s.modulus, products, step) {
				continue
			}
			seen[key] = true
			all = append(all, m)
			fits := true
			for _, o := range m.outputs {
				whole := step[o].Cmp(big.NewInt(1)) == 0 || step[o].Cmp(minusOne) == 0
				fits = fits && (whole || !d.held[o])
			}
			if fits {
				free = append(free, m)
			}
		}
	}
	if listed {
		return free
	}
	return all
}

func refusedByAny(m modulus, products []movedProduct, step vector) bool {
	for _, c := range products {
		if m.refuses(c, step) {
			return true
		}
	}
	return false
}

// mutation is the step as a mutation, its outputs in order.
func (d *derivation) mutation(step vector, public *publicInput) mutation {
	m := mutation{group: d.group, public: public, derived: true}
	for _, v := range step.positions() {
		if v == len(d.group.outputs) {
			m.publicTo = d.group.add(public.value, step[v])
			continue
		}
		m.outputs = append(m.outputs, v)
		m.to = append(m.to, d.group.add(d.group.outputs[v], step[v]))
	}
	return m
}

// derivedMutations returns the mutations the constraints around the calls of
// each group give and catalogue, the mutations there are without them, does
// not have: for every group the ones that keep the witness as it is, then for
// every group the ones that move a public input. s is nil when the system
// cannot be read. maxTerms is what the groups share out; see maxReadTerms.
func derivedMutations(s *solvedSystem, groups []*hintGroup, publics []publicInput, catalogue []mutation, maxTerms int) []mutation {
	var calls map[*hintGroup][]int
	if s != nil {
		calls = s.locate(groups)
	}
	have := map[*hintGroup]map[string]bool{}
	for _, m := range catalogue {
		if have[m.group] == nil {
			have[m.group] = map[string]bool{}
		}
		have[m.group][mutationKey(m)] = true
	}
	var (
		kept, moving []mutation
		left         = maxTerms
		shares       = 0 // how many the terms left are shared out among
	)
	for _, g := range groups {
		if calls[g] != nil && len(g.outputs) > 0 {
			shares += 1 + len(publics)
		}
	}
	for _, g := range groups {
		if len(g.outputs) == 0 {
			continue
		}
		if calls[g] == nil {
			g.tally.unread = true
			continue
		}
		d := &derivation{system: s, group: g, calls: calls[g], catalogue: have[g], held: s.held(calls[g], len(g.outputs))}
		derive := func(public *publicInput) []mutation {
			out, read := d.mutations(public, left/shares)
			shares--
			if left -= read; left < 0 {
				left = 0
			}
			return out
		}
		kept = append(kept, derive(nil)...)
		for i := range publics {
			moving = append(moving, derive(&publics[i])...)
		}
	}
	return append(kept, moving...)
}
