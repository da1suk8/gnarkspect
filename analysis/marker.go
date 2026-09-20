package analysis

import "github.com/consensys/gnark/constraint"

// marker records which input wires a constraint system actually references.
//
// It is deliberately separate from Analyze and takes plain constraint values
// rather than a compiled system, so the per-shape rules below can be tested
// against hand-built constraints instead of only against whatever shapes the
// gnark frontend happens to emit.
type marker struct {
	// constrained is indexed by wire id and covers the input wires only:
	// [0, nbPublic+nbSecret). Internal wires are out of range and ignored.
	constrained []bool
}

func newMarker(nbInputs int) *marker {
	return &marker{constrained: make([]bool, nbInputs)}
}

// wire marks vid as constrained if it is an input wire.
func (m *marker) wire(vid uint32) {
	if int(vid) < len(m.constrained) {
		m.constrained[vid] = true
	}
}

// term marks the wire a term references, unless the term cannot constrain one.
func (m *marker) term(t constraint.Term) {
	// A constant term carries no wire; WireID would return math.MaxUint32.
	if t.IsConstant() {
		return
	}
	// A zero coefficient drops the wire out of the constraint entirely.
	if t.CoeffID() == constraint.CoeffIdZero {
		return
	}
	m.wire(t.VID)
}

func (m *marker) linearExpression(l constraint.LinearExpression) {
	for _, t := range l {
		m.term(t)
	}
}

// isZero reports whether a linear expression is identically zero, i.e. every
// term has a zero coefficient. An empty expression is zero.
func isZero(l constraint.LinearExpression) bool {
	for _, t := range l {
		if t.CoeffID() != constraint.CoeffIdZero {
			return false
		}
	}
	return true
}

// r1c marks the wires that L ⋅ R == O constrains.
//
// O is always constrained: it is pinned to the product. The operands are not
// symmetric with it. If R is identically zero the constraint degenerates to
// 0 == O, which says nothing about L, so L's wires stay unmarked; likewise for
// R when L is zero. gnark's frontend is not known to emit such a constraint,
// but marking through one would be a false negative in the direction that
// matters, so the check is cheap insurance.
func (m *marker) r1c(c constraint.R1C) {
	if !isZero(c.R) {
		m.linearExpression(c.L)
	}
	if !isZero(c.L) {
		m.linearExpression(c.R)
	}
	m.linearExpression(c.O)
}

// sparseR1C marks the wires that qL⋅xa + qR⋅xb + qO⋅xc + qM⋅(xa·xb) + qC == 0
// constrains.
//
// Wires and coefficients live in separate fields here, so a wire id alone
// means nothing: an unused slot is left at zero and would otherwise mark wire
// 0, which in SCS is a real public input. Note also that qM touches xa and xb,
// so a multiplication constrains both even though qL and qR are zero.
func (m *marker) sparseR1C(c constraint.SparseR1C) {
	if c.QL != constraint.CoeffIdZero || c.QM != constraint.CoeffIdZero {
		m.wire(c.XA)
	}
	if c.QR != constraint.CoeffIdZero || c.QM != constraint.CoeffIdZero {
		m.wire(c.XB)
	}
	if c.QO != constraint.CoeffIdZero {
		m.wire(c.XC)
	}
}
