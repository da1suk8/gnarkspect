package gnarkspect

import (
	"testing"

	"github.com/consensys/gnark/constraint"
)

// compiled has the layout of the systems gnark compiles: constraint.System
// embedded by value, next to other fields.
type compiled struct {
	constraint.System
	other int
}

// renamed holds the same struct under another name, which is not that layout.
type renamed struct {
	Core constraint.System
}

func TestCoreSystemFindsTheEmbeddedSystem(t *testing.T) {
	c := &compiled{}
	if got := coreSystem(c); got != &c.System {
		t.Errorf("coreSystem(*compiled) = %p, want the embedded struct at %p", got, &c.System)
	}
	// The same pointer behind an interface, which is how Analyze receives it.
	var boxed interface{} = c
	if got := coreSystem(&boxed); got != &c.System {
		t.Errorf("coreSystem through an interface = %p, want %p", got, &c.System)
	}
}

func TestCoreSystemGivesUpOnOtherLayouts(t *testing.T) {
	var nilCompiled *compiled
	cases := map[string]interface{}{
		"nil":                      nil,
		"nil pointer":              nilCompiled,
		"not a struct":             42,
		"no field named System":    &renamed{},
		"a struct passed by value": compiled{},
	}
	for name, v := range cases {
		if got := coreSystem(v); got != nil {
			t.Errorf("%s: coreSystem = %p, want nil", name, got)
		}
	}
}

func TestHintInputIsReadButNotConstrained(t *testing.T) {
	m := newMarker(4)
	c := term(constraint.CoeffIdOne, 0)
	c.MarkConstant()
	m.hintInput(constraint.LinearExpression{
		term(constraint.CoeffIdOne, 1),
		term(constraint.CoeffIdZero, 2), // multiplied by zero: the hint never sees it
		c,                               // a constant carries no wire
		term(constraint.CoeffIdOne, 9),  // out of range
	})

	for wire, want := range []bool{false, true, false, false} {
		if m.used(wire) != want {
			t.Errorf("used(%d) = %v, want %v", wire, m.used(wire), want)
		}
		if m.constrained[wire] {
			t.Errorf("wire %d is marked constrained by a hint input", wire)
		}
	}
	if m.used(9) || m.used(-1) {
		t.Error("a wire out of range counts as used")
	}
}

func TestUsedCoversConstraintsToo(t *testing.T) {
	m := newMarker(2)
	m.wire(1)
	if m.used(0) || !m.used(1) {
		t.Errorf("used = %v, %v; want false, true", m.used(0), m.used(1))
	}
}
