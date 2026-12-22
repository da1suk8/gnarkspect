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
	// for at most this many of its values, and at one more; see along.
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

// fraction returns the numbers a and b, b above 0, with x == a/b modulo p and
// neither more than limit away from 0. ok is false when there are none. There
// is one such fraction at most when 2⋅limit² is less than p.
func (m modulus) fraction(x, limit *big.Int) (a, b *big.Int, ok bool) {
	// The remainders of Euclid's algorithm on p and x, each with the number
	// that x has to be multiplied by to give it.
	r0, r1 := m.p, x
	t0, t1 := new(big.Int), big.NewInt(1)
	for r1.Cmp(limit) > 0 {
		q, r := new(big.Int).QuoRem(r0, r1, new(big.Int))
		r0, r1 = r1, r
		t0, t1 = t1, new(big.Int).Sub(t0, q.Mul(q, t1))
	}
	if t1.CmpAbs(limit) > 0 {
		return nil, nil, false
	}
	if t1.Sign() < 0 {
		return new(big.Int).Neg(r1), new(big.Int).Neg(t1), true
	}
	return r1, t1, true
}

// whole returns the smallest multiple of the direction that moves each value
// by a whole number, one with at most a third as many bits as the field has.
// It is nil when there is none. Every element of the field is a whole number;
// of numbers that small, a few that fit together by chance are not to be
// expected.
func (m modulus) whole(direction vector) vector {
	var (
		limit = new(big.Int).Lsh(big.NewInt(1), uint(m.p.BitLen()/3))
		at    = direction.positions()
		first = m.scaled(direction, m.inverse(direction[at[0]]))
		by    = big.NewInt(1)
	)
	for _, v := range at[1:] {
		_, b, ok := m.fraction(first[v], limit)
		if !ok {
			return nil
		}
		// The least common multiple of the denominators.
		by.Mul(by, b.Div(b, new(big.Int).GCD(nil, nil, by, b)))
		if by.Cmp(limit) > 0 {
			return nil
		}
	}
	out := m.scaled(first, by)
	for _, x := range out {
		if x.Cmp(limit) > 0 && m.neg(x).Cmp(limit) > 0 {
			return nil
		}
	}
	return out
}

// A derivation makes the mutations of a group that come from the constraints
// around its calls.
type derivation struct {
	system *solvedSystem
	group  *hintGroup
	calls  []int // the instructions that make the calls
	// catalogue has the keys of the mutations the group has without the
	// constraints.
	catalogue map[string]bool
	refused   []mutation // left out because a constraint cannot hold with them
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
			out = append(out, d.along(direction, public, around)...)
		}
	}
	return out, t.work
}

// along returns the mutations that move the values along a direction: at its
// smallest multiple made of whole numbers, and at each multiple that moves one
// of the values by 1, always up and then down. One that a constraint around
// the calls is certain to refuse goes to d.refused.
func (d *derivation) along(direction vector, public *publicInput, around surroundings) (out []mutation) {
	var (
		s     = d.system
		moved = direction.positions()
		steps []vector
		seen  = map[string]bool{}
	)
	if len(moved) > maxUnitSteps {
		moved = moved[:maxUnitSteps]
		d.group.tally.more = true
	}
	if whole := s.whole(direction); whole != nil {
		steps = append(steps, whole)
	}
	for _, unit := range moved {
		steps = append(steps, s.scaled(direction, s.inverse(direction[unit])))
	}
	for _, up := range steps {
		for _, step := range []vector{up, s.scaled(up, s.neg(big.NewInt(1)))} {
			m := d.mutation(step, public)
			key := mutationKey(m)
			if d.catalogue[key] || seen[key] {
				continue
			}
			seen[key] = true
			if around.refuse(s.modulus, step) {
				d.refused = append(d.refused, m)
			} else {
				out = append(out, m)
			}
		}
	}
	return out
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
// every group the ones that move a public input. refused are the ones left out
// because a constraint that was read cannot hold with them. s is nil when the
// system cannot be read. maxTerms is what the groups share out, and minShare
// the least one has while any is left; see maxReadTerms.
func derivedMutations(s *solvedSystem, groups []*hintGroup, publics []publicInput, catalogue []mutation, maxTerms, minShare int) (made, refused []mutation) {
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
		// By group, what there is of it for the witness as it is and then for
		// each public input.
		found  = make([][][]mutation, len(groups))
		left   = maxTerms
		shares = 0 // how many the terms left are shared out among
	)
	for _, g := range groups {
		if calls[g] != nil && len(g.outputs) > 0 {
			shares += 1 + len(publics)
		}
	}
	for _, at := range spreadOverHints(groups) {
		g := groups[at]
		if len(g.outputs) == 0 {
			continue
		}
		if calls[g] == nil {
			g.tally.unread = true
			continue
		}
		d := &derivation{system: s, group: g, calls: calls[g], catalogue: have[g]}
		derive := func(public *publicInput) {
			share := left / shares
			if share < minShare {
				share = minShare
			}
			if share > left {
				share = left
			}
			shares--
			if share == 0 {
				g.tally.cut = true
				found[at] = append(found[at], nil)
				return
			}
			out, read := d.mutations(public, share)
			if left -= read; left < 0 {
				left = 0
			}
			found[at] = append(found[at], out)
		}
		derive(nil)
		for i := range publics {
			derive(&publics[i])
		}
		refused = append(refused, d.refused...)
	}
	for _, f := range found {
		if len(f) > 0 {
			made = append(made, f[0]...)
		}
	}
	for _, f := range found {
		for k := 1; k < len(f); k++ {
			made = append(made, f[k]...)
		}
	}
	return made, refused
}

// spread returns the numbers from 0 to n-1 in an order in which the first few,
// however many are taken, lie all over the range and not at its start.
func spread(n int) []int {
	// Going round in steps of about 0.618⋅n, a number that has no factor in
	// common with n, comes to each once and never next to where it was.
	step := int(0.618 * float64(n))
	common := func(a, b int) int {
		for b != 0 {
			a, b = b, a%b
		}
		return a
	}
	for step < 1 || common(step, n) != 1 {
		step++
	}
	out := make([]int, n)
	for i := range out {
		if i > 0 {
			out[i] = (out[i-1] + step) % n
		}
	}
	return out
}

// spreadOverHints returns the positions of the groups in an order that has one
// of each hint in turn, and those of one hint spread over the circuit.
func spreadOverHints(groups []*hintGroup) []int {
	byHint, order := map[string][]int{}, []string{}
	for i, g := range groups {
		if byHint[g.hint.name] == nil {
			order = append(order, g.hint.name)
		}
		byHint[g.hint.name] = append(byHint[g.hint.name], i)
	}
	queues := make([][]int, len(order))
	for h, name := range order {
		of := byHint[name]
		for _, i := range spread(len(of)) {
			queues[h] = append(queues[h], of[i])
		}
	}
	return inTurn(queues, len(groups))
}

// inTurn takes one number of each queue in turn, up to n.
func inTurn(queues [][]int, n int) (out []int) {
	for at := 0; ; at++ {
		some := false
		for _, q := range queues {
			if at < len(q) {
				if len(out) == n {
					return out
				}
				out, some = append(out, q[at]), true
			}
		}
		if !some {
			return out
		}
	}
}

// share picks n of the mutations made from the constraints, in the order they
// are in, or all of them when there are no more. The hints have as many each,
// and so do the calls of one hint, those with other inputs and those moved
// with another public input apart: what one leaves is for the others. Where a
// call has fewer than there are of it, the calls of the hint have different
// ones, so that between them every kind of step is tried.
func share(derived []mutation, n int) []mutation {
	if len(derived) <= n {
		return derived
	}
	type call struct {
		group  *hintGroup
		public *publicInput
	}
	var (
		order []string
		calls = map[string][]call{}
		of    = map[call][]int{}
	)
	for i, m := range derived {
		c, name := call{m.group, m.public}, m.group.hint.name
		if calls[name] == nil {
			order = append(order, name)
		}
		if of[c] == nil {
			calls[name] = append(calls[name], c)
		}
		of[c] = append(of[c], i)
	}
	queues := make([][]int, len(order))
	for h, name := range order {
		in := spread(len(calls[name]))
		for round, some := 0, true; some && len(queues[h]) < n; round++ {
			some = false
			for k, at := range in {
				if own := of[calls[name][at]]; round < len(own) {
					queues[h], some = append(queues[h], own[(k+round)%len(own)]), true
				}
			}
		}
	}
	picked := inTurn(queues, n)
	sort.Ints(picked)
	out := make([]mutation, len(picked))
	for i, at := range picked {
		out[i] = derived[at]
	}
	return out
}
