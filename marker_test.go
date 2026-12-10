package gnarkspect

import (
	"testing"

	"github.com/consensys/gnark/constraint"
)

// These tests build constraints by hand rather than compiling a circuit. The
// rules being checked are about encodings the gnark frontend does not
// necessarily produce — a zero coefficient, an unused sparse slot, a
// degenerate product — and a compiled circuit cannot exercise them.

func term(coeff, wire uint32) constraint.Term {
	return constraint.Term{CID: coeff, VID: wire}
}

// marked runs the constraints through a marker over nbInputs wires and returns
// the wires left unmarked.
func unmarked(nbInputs int, mark func(m *marker)) []int {
	m := newMarker(nbInputs)
	mark(m)
	var out []int
	for i, ok := range m.constrained {
		if !ok {
			out = append(out, i)
		}
	}
	return out
}

func assertUnmarked(t *testing.T, got []int, want ...int) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("unmarked wires = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("unmarked wires = %v, want %v", got, want)
		}
	}
}

func TestTermWithZeroCoefficientDoesNotConstrain(t *testing.T) {
	got := unmarked(3, func(m *marker) {
		m.linearExpression(constraint.LinearExpression{
			term(constraint.CoeffIdOne, 0),
			term(constraint.CoeffIdZero, 1), // dropped out of the constraint
			term(constraint.CoeffIdMinusOne, 2),
		})
	})
	assertUnmarked(t, got, 1)
}

func TestConstantTermCarriesNoWire(t *testing.T) {
	// A constant term's VID is math.MaxUint32. Reading it as a wire id would
	// index far out of range, so it has to be recognised before use.
	c := term(constraint.CoeffIdOne, 0)
	c.MarkConstant()
	got := unmarked(2, func(m *marker) {
		m.linearExpression(constraint.LinearExpression{c, term(constraint.CoeffIdOne, 1)})
	})
	assertUnmarked(t, got, 0)
}

func TestInternalWiresAreOutOfRange(t *testing.T) {
	// Wire 5 is past the end of a marker over 2 wires; marking it must not
	// panic or touch the wires that are in range.
	got := unmarked(2, func(m *marker) {
		m.linearExpression(constraint.LinearExpression{term(constraint.CoeffIdOne, 5)})
	})
	assertUnmarked(t, got, 0, 1)
}

func TestR1CConstrainsBothOperandsAndOutput(t *testing.T) {
	got := unmarked(3, func(m *marker) {
		m.r1c(constraint.R1C{
			L: constraint.LinearExpression{term(constraint.CoeffIdOne, 0)},
			R: constraint.LinearExpression{term(constraint.CoeffIdOne, 1)},
			O: constraint.LinearExpression{term(constraint.CoeffIdOne, 2)},
		})
	})
	assertUnmarked(t, got)
}

// The two tests below pin one of the two rules where gnarkspect is stricter
// than upstream's CheckUnconstrainedWires, which would mark the non-zero
// factor. The other is the rule for Groth16 commitments, further down.

func TestR1CWithZeroFactorDoesNotConstrainTheOther(t *testing.T) {
	// L ⋅ 0 == O degenerates to 0 == O and says nothing about L.
	got := unmarked(3, func(m *marker) {
		m.r1c(constraint.R1C{
			L: constraint.LinearExpression{term(constraint.CoeffIdOne, 0)},
			R: constraint.LinearExpression{term(constraint.CoeffIdZero, 1)},
			O: constraint.LinearExpression{term(constraint.CoeffIdOne, 2)},
		})
	})
	assertUnmarked(t, got, 0, 1)
}

func TestR1CWithZeroLeftFactorDoesNotConstrainTheRight(t *testing.T) {
	// The mirror image, with the zero factor written as an empty expression:
	// 0 ⋅ R == O says nothing about R.
	got := unmarked(3, func(m *marker) {
		m.r1c(constraint.R1C{
			L: constraint.LinearExpression{},
			R: constraint.LinearExpression{term(constraint.CoeffIdOne, 1)},
			O: constraint.LinearExpression{term(constraint.CoeffIdOne, 2)},
		})
	})
	assertUnmarked(t, got, 0, 1)
}

func TestSparseR1CMultiplicationConstrainsBothFactors(t *testing.T) {
	// Taken from a real compile: XA=XB=3 squared into XC=4, with QL and QR
	// both zero. Checking only QL/QR would call wire 3 unconstrained.
	got := unmarked(5, func(m *marker) {
		m.sparseR1C(constraint.SparseR1C{
			XA: 3, XB: 3, XC: 4,
			QL: constraint.CoeffIdZero, QR: constraint.CoeffIdZero,
			QO: constraint.CoeffIdMinusOne, QM: constraint.CoeffIdOne,
		})
	})
	assertUnmarked(t, got, 0, 1, 2)
}

func TestSparseR1CMultiplicationConstrainsDistinctFactors(t *testing.T) {
	// The same shape with two different wires. In the test above XA and XB are
	// one wire, so either factor's QM check marks it and a missing check on the
	// other goes unnoticed. Here each wire depends on its own.
	got := unmarked(4, func(m *marker) {
		m.sparseR1C(constraint.SparseR1C{
			XA: 1, XB: 2, XC: 3,
			QL: constraint.CoeffIdZero, QR: constraint.CoeffIdZero,
			QO: constraint.CoeffIdMinusOne, QM: constraint.CoeffIdOne,
		})
	})
	assertUnmarked(t, got, 0)
}

func TestSparseR1CUnusedSlotDoesNotConstrainWireZero(t *testing.T) {
	// Also from a real compile: XC is left at 0 with QO == 0. In SCS wire 0 is
	// a declared public input, so marking it here would hide a real defect.
	got := unmarked(3, func(m *marker) {
		m.sparseR1C(constraint.SparseR1C{
			XA: 1, XB: 2, XC: 0,
			QL: constraint.CoeffIdOne, QR: constraint.CoeffIdMinusOne,
			QO: constraint.CoeffIdZero, QM: constraint.CoeffIdZero,
		})
	})
	assertUnmarked(t, got, 0)
}

func TestSparseR1CLinearTermsConstrainTheirWires(t *testing.T) {
	got := unmarked(4, func(m *marker) {
		m.sparseR1C(constraint.SparseR1C{
			XA: 1, XB: 2, XC: 3,
			QL: constraint.CoeffIdOne, QR: constraint.CoeffIdOne,
			QO: constraint.CoeffIdMinusOne, QM: constraint.CoeffIdZero,
		})
	})
	assertUnmarked(t, got, 0)
}

// The tests below share one layout. Wire 0 is the constant, 1 and 2 are public
// inputs, 3 and 4 secret ones. The internal wires follow: 5 is the output of a
// hint, 6 and 7 are the wires of two commitments. Analyze marks the constraints
// first and applies the commitment rule after, and so do these.

func TestGroth16CommitmentAConstraintReadsConstrainsItsPublicInputs(t *testing.T) {
	// The commitment includes a public and a secret input, and a constraint
	// reads it. Only the public one is constrained by that. Wires 11 and 12
	// are past the end of this marker and must be ignored.
	got := unmarked(8, func(m *marker) {
		m.linearExpression(constraint.LinearExpression{term(constraint.CoeffIdOne, 6)})
		m.groth16Commitments(constraint.Groth16Commitments{{
			PublicAndCommitmentCommitted: []int{2, 11},
			PrivateCommitted:             []int{4, 12},
			CommitmentIndex:              6,
			NbPublicCommitted:            1,
		}})
	})
	assertUnmarked(t, got, 0, 1, 3, 4, 5, 7)
}

func TestGroth16CommitmentNobodyReadsConstrainsNothing(t *testing.T) {
	got := unmarked(8, func(m *marker) {
		m.groth16Commitments(constraint.Groth16Commitments{{
			PublicAndCommitmentCommitted: []int{2},
			PrivateCommitted:             []int{4},
			CommitmentIndex:              6,
			NbPublicCommitted:            1,
		}})
	})
	assertUnmarked(t, got, 0, 1, 2, 3, 4, 5, 6, 7)

	// A commitment whose wire is out of range has not been read either.
	got = unmarked(5, func(m *marker) {
		m.groth16Commitments(constraint.Groth16Commitments{{
			PublicAndCommitmentCommitted: []int{2},
			CommitmentIndex:              10,
			NbPublicCommitted:            1,
		}})
	})
	assertUnmarked(t, got, 0, 1, 2, 3, 4)
}

func TestGroth16CommitmentIsReadThroughALaterOne(t *testing.T) {
	// The second commitment includes the first, and public input 1 of its
	// own. A constraint reads the second alone.
	chain := constraint.Groth16Commitments{
		{PublicAndCommitmentCommitted: []int{2}, CommitmentIndex: 6, NbPublicCommitted: 1},
		{PublicAndCommitmentCommitted: []int{1, 6}, CommitmentIndex: 7, NbPublicCommitted: 1},
	}
	got := unmarked(8, func(m *marker) {
		m.linearExpression(constraint.LinearExpression{term(constraint.CoeffIdOne, 7)})
		m.groth16Commitments(chain)
	})
	assertUnmarked(t, got, 0, 3, 4, 5)

	// With the second one discarded nothing is constrained. The first is
	// read, by the second, and that is not a constraint.
	m := newMarker(8)
	m.groth16Commitments(chain)
	for wire, constrained := range m.constrained {
		if constrained {
			t.Errorf("wire %d is constrained by a chain of commitments no constraint reads", wire)
		}
	}
	if !m.used(6) {
		t.Error("a commitment a later one includes does not count as used")
	}
	if m.used(7) {
		t.Error("a commitment nothing reads counts as used")
	}

	// A constraint that reads the first one says nothing about what only the
	// second one includes.
	got = unmarked(8, func(m *marker) {
		m.linearExpression(constraint.LinearExpression{term(constraint.CoeffIdOne, 6)})
		m.groth16Commitments(chain)
	})
	assertUnmarked(t, got, 0, 1, 3, 4, 5, 7)
}

func TestGroth16CommitmentReadsEveryWireItIncludes(t *testing.T) {
	// A committed wire counts as read, which is what the check of hint outputs
	// asks, whether or not a constraint reads the commitment. It is not
	// constrained by that.
	m := newMarker(8)
	m.groth16Commitments(constraint.Groth16Commitments{{
		PublicAndCommitmentCommitted: []int{2},
		PrivateCommitted:             []int{4, 5},
		CommitmentIndex:              6,
		NbPublicCommitted:            1,
	}})
	for _, wire := range []int{2, 4, 5} {
		if !m.used(wire) {
			t.Errorf("committed wire %d does not count as used", wire)
		}
		if m.isConstrained(wire) {
			t.Errorf("committed wire %d is constrained", wire)
		}
	}
	for _, wire := range []int{1, 3, 6, 7} {
		if m.used(wire) {
			t.Errorf("wire %d counts as used", wire)
		}
	}
}

func TestNoGroth16CommitmentMarksNothing(t *testing.T) {
	got := unmarked(2, func(m *marker) {
		m.groth16Commitments(nil)
		m.groth16Commitments(constraint.Groth16Commitments{})
	})
	assertUnmarked(t, got, 0, 1)
}
