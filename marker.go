package gnarkspect

import "github.com/consensys/gnark/constraint"

// marker records which wires a constraint system actually references.
//
// It is deliberately separate from Analyze and takes plain constraint values
// rather than a compiled system, so the per-shape rules below can be tested
// against hand-built constraints instead of only against whatever shapes the
// gnark frontend happens to emit.
type marker struct {
	// constrained is indexed by wire id. Analyze sizes it to every wire of the
	// system: the inputs first, then the internal wires, which is where the
	// outputs of hints live. A wire id past the end is ignored.
	constrained []bool
	// readByHint is indexed the same way and records the wires some hint takes
	// as input, and the wires a Groth16 commitment includes. Neither is a
	// constraint; see hintInput and groth16Commitments.
	readByHint []bool
}

func newMarker(nbWires int) *marker {
	return &marker{
		constrained: make([]bool, nbWires),
		readByHint:  make([]bool, nbWires),
	}
}

// wire marks id as constrained if it is in range.
func (m *marker) wire(id int) {
	if id >= 0 && id < len(m.constrained) {
		m.constrained[id] = true
	}
}

// isConstrained reports whether the wire has been marked. A wire id out of
// range has not.
func (m *marker) isConstrained(id int) bool {
	return id >= 0 && id < len(m.constrained) && m.constrained[id]
}

// used reports whether anything reads the wire: a constraint, a Groth16
// commitment, or a hint.
func (m *marker) used(id int) bool {
	return id >= 0 && id < len(m.constrained) && (m.constrained[id] || m.readByHint[id])
}

// read records that something other than a constraint takes the wire as
// input: a hint, or a Groth16 commitment, whose value a hint computes.
func (m *marker) read(id int) {
	if id >= 0 && id < len(m.readByHint) {
		m.readByHint[id] = true
	}
}

// hintInput records the wires a hint reads through one of its inputs.
//
// It does not mark them constrained. A hint is computed by the solver and
// nothing in the proof enforces it, so an input that only feeds a hint is as
// free as one that is never mentioned. The record is kept for the outputs of
// other hints: one that feeds a further hint is in use, even when no
// constraint mentions it.
func (m *marker) hintInput(l constraint.LinearExpression) {
	for _, t := range l {
		if t.IsConstant() || t.CoeffID() == constraint.CoeffIdZero {
			continue
		}
		m.read(t.WireID())
	}
}

// term marks the wire a term references, unless the term cannot constrain one.
func (m *marker) term(t constraint.Term) {
	// A constant term carries no wire; its VID is math.MaxUint32.
	if t.IsConstant() {
		return
	}
	// A zero coefficient drops the wire out of the constraint entirely.
	if t.CoeffID() == constraint.CoeffIdZero {
		return
	}
	m.wire(t.WireID())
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
//
// This is one of the two rules where gnarkspect is stricter than upstream's
// CheckUnconstrainedWires, which marks L, R and O independently of each other.
// It marks a subset of what upstream marks, so it can add a finding but never
// hide one.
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
		m.wire(int(c.XA))
	}
	if c.QR != constraint.CoeffIdZero || c.QM != constraint.CoeffIdZero {
		m.wire(int(c.XB))
	}
	if c.QO != constraint.CoeffIdZero {
		m.wire(int(c.XC))
	}
}

// groth16Commitments applies the rule for the wires Groth16 commitments
// include. It has to run after every R1C has been marked, because the rule
// asks whether a constraint reads the commitment.
//
// A commitment constrains a public input, and only when a constraint reads the
// commitment. The verifier computes the value of the commitment wire itself,
// by hashing the commitment in the proof together with the public values the
// commitment includes, so a constraint that reads that wire depends on them.
// When no constraint reads it, the wire has a zero coefficient in the
// verifying key and its value changes nothing: a proof verifies against any
// value of a public input that is only committed.
//
// A commitment does not constrain a secret input. The place the wire has in
// the Pedersen commitment carries the coefficients the wire has in the
// constraints. For a wire that is in none that is the point at infinity, so
// neither the commitment nor anything derived from it depends on the wire.
//
// A commitment can include an earlier one, and then a constraint that reads
// the later one depends on what the earlier one includes. gnark only lets a
// commitment include those made before it, so going through them last to first
// sees every such chain. An earlier commitment's wire is marked for that, as a
// constraint would mark it.
//
// Every wire a commitment includes counts as read, whichever list it is in.
// That is the rule for hint outputs and says nothing about inputs.
//
// This is the other rule where gnarkspect is stricter than upstream's
// CheckUnconstrainedWires, which marks every wire a commitment includes. It
// marks a subset of those, so it can add a finding but never hide one.
// internal/evidence has a proof for each case.
//
// With two or more commitments in a circuit, gnark's verifier folds their
// proofs of knowledge with a challenge derived from the commitments' values,
// and a proof then fails against another value of a public input that is
// only committed. No constraint depends on the input there either, and the
// rule does not count on it.
func (m *marker) groth16Commitments(cs constraint.Groth16Commitments) {
	for i := len(cs) - 1; i >= 0; i-- {
		for _, w := range cs[i].PrivateCommitted {
			m.read(w)
		}
		for _, w := range cs[i].PublicAndCommitmentCommitted {
			m.read(w)
		}
		if !m.isConstrained(cs[i].CommitmentIndex) {
			continue
		}
		for _, w := range cs[i].PublicAndCommitmentCommitted {
			m.wire(w)
		}
	}
}
