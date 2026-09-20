// Package analysis inspects a compiled gnark constraint system for
// under-constrained wires.
//
// It works through the exported constraint-system interface only, so it can be
// pointed at any circuit without patching gnark — and so the same logic can be
// moved into constraint.System.CheckUnconstrainedWires, which gnark calls after
// every compile but has never implemented (constraint/core.go:428).
//
// Scope: this is a structural check. It reports wires that appear in no
// constraint at all. It does not decide whether the constraints that do mention
// a wire pin it to a unique value; that is a different and much harder problem,
// and is out of scope. See docs/motivation.md.
package analysis

import (
	"errors"
	"fmt"
	"strings"

	"github.com/consensys/gnark/constraint"
)

// CheckUnconstrainedInput is the identifier reported for a declared circuit
// input that appears in no constraint.
const CheckUnconstrainedInput = "unconstrained-input"

// Shape is the constraint shape a system was compiled to.
type Shape uint8

const (
	ShapeUnknown Shape = iota
	ShapeR1CS
	ShapeSparseR1CS
)

func (s Shape) String() string {
	switch s {
	case ShapeR1CS:
		return "R1CS"
	case ShapeSparseR1CS:
		return "SparseR1CS"
	default:
		return "unknown"
	}
}

// Kind is the role a wire plays in the circuit.
type Kind uint8

const (
	KindPublic Kind = iota
	KindSecret
)

func (k Kind) String() string {
	if k == KindSecret {
		return "secret"
	}
	return "public"
}

// A Finding is one under-constrained wire.
type Finding struct {
	Check string // which check produced this, e.g. CheckUnconstrainedInput
	Kind  Kind
	Wire  int    // wire id in the constraint system
	Name  string // declared name, from the circuit's struct field or gnark tag
}

func (f Finding) String() string {
	return fmt.Sprintf("%s: %s input %q (wire %d) appears in no constraint", f.Check, f.Kind, f.Name, f.Wire)
}

// A Report is the result of analysing one constraint system.
type Report struct {
	Shape         Shape
	NbConstraints int
	// NbPublic counts inputs the circuit declared. For R1CS this excludes
	// gnark's reserved constant wire, so it may be one less than
	// GetNbPublicVariables reports.
	NbPublic   int
	NbSecret   int
	NbInternal int
	Findings   []Finding
}

// Err returns an error listing the findings, or nil if there are none. It
// mirrors the signature gnark's CheckUnconstrainedWires is expected to have,
// so the same result can be surfaced either as a report or as a compile error.
func (r *Report) Err() error {
	if len(r.Findings) == 0 {
		return nil
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%d unconstrained input(s):", len(r.Findings))
	for _, f := range r.Findings {
		fmt.Fprintf(&b, "\n\t%s (%s, wire %d)", f.Name, f.Kind, f.Wire)
	}
	return errors.New(b.String())
}

// Analyze walks every constraint in cs and reports declared inputs that none of
// them reference.
//
// Both constraint shapes are walked. That is not defensive coding: the concrete
// backend type satisfies constraint.R1CS and constraint.SparseR1CS alike, so a
// type assertion cannot tell the shapes apart. What separates them is the
// blueprint on each instruction, which the iterators already filter on — so the
// iterator that does not match the system simply yields nothing.
func Analyze[E constraint.Element](cs constraint.ConstraintSystemGeneric[E]) *Report {
	nbPublic := cs.GetNbPublicVariables()
	nbSecret := cs.GetNbSecretVariables()
	m := newMarker(nbPublic + nbSecret)

	var nbR1C, nbSparse int
	if sys, ok := cs.(constraint.R1CS[E]); ok {
		for it := sys.GetR1CIterator(); ; {
			c := it.Next()
			if c == nil {
				break
			}
			m.r1c(*c)
			nbR1C++
		}
	}
	if sys, ok := cs.(constraint.SparseR1CS[E]); ok {
		for it := sys.GetSparseR1CIterator(); ; {
			c := it.Next()
			if c == nil {
				break
			}
			m.sparseR1C(*c)
			nbSparse++
		}
	}

	shape := ShapeUnknown
	switch {
	case nbR1C > 0 && nbSparse == 0:
		shape = ShapeR1CS
	case nbSparse > 0 && nbR1C == 0:
		shape = ShapeSparseR1CS
	}

	// The R1CS builder reserves wire 0 for the constant 1; the SCS builder
	// does not, so there wire 0 is the first declared public input. Reporting
	// or counting it wrong would hide a real defect in every PLONK circuit.
	first := 0
	if hasConstantWire(cs, shape) {
		first = 1
	}

	r := &Report{
		Shape:         shape,
		NbConstraints: cs.GetNbConstraints(),
		NbPublic:      nbPublic - first,
		NbSecret:      nbSecret,
		NbInternal:    cs.GetNbInternalVariables(),
	}
	for wire := first; wire < nbPublic+nbSecret; wire++ {
		if m.constrained[wire] {
			continue
		}
		kind := KindPublic
		if wire >= nbPublic {
			kind = KindSecret
		}
		r.Findings = append(r.Findings, Finding{
			Check: CheckUnconstrainedInput,
			Kind:  kind,
			Wire:  wire,
			Name:  cs.VariableToString(wire),
		})
	}
	return r
}

// hasConstantWire reports whether wire 0 is gnark's reserved constant rather
// than a declared input. The R1CS builder adds it as a public variable named
// "1" (frontend/cs/r1cs/builder.go:127); the SCS builder adds nothing.
//
// A system with no constraints gives the shape check nothing to work with, so
// it falls back to that reserved name. See docs/gnark-constraint-api.md.
func hasConstantWire[E constraint.Element](cs constraint.ConstraintSystemGeneric[E], shape Shape) bool {
	switch shape {
	case ShapeR1CS:
		return true
	case ShapeSparseR1CS:
		return false
	default:
		return cs.GetNbPublicVariables() > 0 && cs.VariableToString(0) == "1"
	}
}
