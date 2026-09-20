package analysis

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
	// Wire 5 is internal for a system with 2 inputs; marking it must not panic
	// or corrupt the input slice.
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
