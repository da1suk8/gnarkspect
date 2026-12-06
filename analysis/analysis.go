// Package analysis inspects a compiled gnark constraint system for
// under-constrained wires.
//
// It works through the exported constraint-system API only, and only through
// the part of it that has kept the same shape since gnark v0.9.0. That is what
// lets one source tree be compiled into a module that pins any later gnark
// release: the circuit is compiled by the gnark it was written for, and the
// resulting system is handed to Analyze. See docs/gnark-versions.md.
//
// The rules for what counts as constrained follow
// constraint.System.CheckUnconstrainedWires as implemented upstream in
// Consensys-Incorporated/gnark#1827, with one exception where gnarkspect is
// stricter: an R1C with a factor that is identically zero does not constrain
// the other factor (see marker.r1c). Apart from findings that come from that
// rule, a finding here is a circuit that patch would refuse to compile.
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

// System is the part of a compiled constraint system that Analyze reads.
//
// The value frontend.Compile returns satisfies it on every gnark release from
// v0.9.0 on: constraint.ConstraintSystem up to v0.12, and
// constraint.ConstraintSystemGeneric[E] for any element type after that. None
// of these methods mentions the element type, which is why Analyze needs no
// type parameter and no per-version build tag.
type System interface {
	GetNbPublicVariables() int
	GetNbSecretVariables() int
	GetNbInternalVariables() int
	GetNbConstraints() int
	VariableToString(vID int) string
	GetCommitments() constraint.Commitments
}

// The two constraint walks. They are asserted for rather than required by
// System, because the interface frontend.Compile returns does not list them;
// the concrete system behind it implements both.
type (
	r1cSystem interface {
		GetR1CIterator() constraint.R1CIterator
	}
	sparseR1CSystem interface {
		GetSparseR1CIterator() constraint.SparseR1CIterator
	}
)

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
	Wire  int // wire id in the constraint system
	// Name is the name gnark recorded for the input: the path of the field in
	// the circuit struct joined with underscores ("Proof_Path_3"), or the name
	// given in the field's gnark tag. Empty if the system carries none.
	Name string
}

// unnamed is printed in place of the name of an input the system has no name
// for.
const unnamed = "<unnamed>"

// String is the one line a finding is reported as.
func (f Finding) String() string {
	name := unnamed
	if f.Name != "" {
		name = fmt.Sprintf("%q", f.Name)
	}
	return fmt.Sprintf("%s: %s input %s (wire %d) appears in no constraint", f.Check, f.Kind, name, f.Wire)
}

// A Report is the result of analysing one constraint system.
type Report struct {
	// Gnark is the gnark release the running binary was built against, as
	// GnarkVersion reports it. For a system compiled in this same binary that
	// is the version that compiled the circuit. For a system read back from
	// disk it is the version that read it, whichever one wrote it.
	Gnark         string
	Shape         Shape
	NbConstraints int
	// NbPublic counts inputs the circuit declared. For R1CS this excludes
	// gnark's reserved constant wire, so it is one less than
	// GetNbPublicVariables reports.
	NbPublic   int
	NbSecret   int
	NbInternal int
	Findings   []Finding
}

// String is a summary line followed by one line per finding.
func (r *Report) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "gnarkspect: gnark %s, %s, %d constraints, %d public and %d secret inputs: %d unconstrained\n",
		orUnknown(r.Gnark), r.Shape, r.NbConstraints, r.NbPublic, r.NbSecret, len(r.Findings))
	for _, f := range r.Findings {
		b.WriteString(f.String())
		b.WriteByte('\n')
	}
	return b.String()
}

func orUnknown(s string) string {
	if s == "" {
		return "(unknown version)"
	}
	return s
}

// Err returns an error listing the findings, or nil if there are none. It
// mirrors what gnark's CheckUnconstrainedWires returns, so the same result can
// be surfaced either as a report or as a compile error.
func (r *Report) Err() error {
	if len(r.Findings) == 0 {
		return nil
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%d unconstrained input(s):", len(r.Findings))
	for _, f := range r.Findings {
		name := f.Name
		if name == "" {
			name = unnamed
		}
		fmt.Fprintf(&b, "\n\t%s (%s, wire %d)", name, f.Kind, f.Wire)
	}
	return errors.New(b.String())
}

// Analyze walks every constraint in cs and reports declared inputs that none of
// them reference.
//
// It returns an error only when cs is not a system it knows how to walk; an
// unconstrained input is a finding in the report, not an error.
func Analyze(cs System) (*Report, error) {
	nbPublic := cs.GetNbPublicVariables()
	nbSecret := cs.GetNbSecretVariables()
	m := newMarker(nbPublic + nbSecret)

	// The shape is read off the commitment container, which gnark allocates
	// from the system type when the builder creates the system, before any
	// constraint exists. It cannot be read off the constraint walks instead:
	// the concrete system implements both, and an iterator asked for the shape
	// the system does not have skips every instruction by recursing, which
	// overflows the stack past roughly ten million instructions.
	commitments := cs.GetCommitments()
	shape := ShapeUnknown
	switch commitments.(type) {
	case constraint.Groth16Commitments:
		shape = ShapeR1CS
	case constraint.PlonkCommitments:
		shape = ShapeSparseR1CS
	}

	switch shape {
	case ShapeR1CS:
		sys, ok := cs.(r1cSystem)
		if !ok {
			return nil, fmt.Errorf("gnarkspect: %T is an R1CS without GetR1CIterator", cs)
		}
		for it := sys.GetR1CIterator(); ; {
			c := it.Next()
			if c == nil {
				break
			}
			m.r1c(*c)
		}
		m.groth16Commitments(commitments.(constraint.Groth16Commitments))
	case ShapeSparseR1CS:
		sys, ok := cs.(sparseR1CSystem)
		if !ok {
			return nil, fmt.Errorf("gnarkspect: %T is a SparseR1CS without GetSparseR1CIterator", cs)
		}
		for it := sys.GetSparseR1CIterator(); ; {
			c := it.Next()
			if c == nil {
				break
			}
			m.sparseR1C(*c)
		}
		// A PLONK commitment needs no rule of its own: each committed wire
		// is tied to it by a constraint the walk above has already seen.
	default:
		return nil, fmt.Errorf("gnarkspect: cannot tell whether %T is R1CS or SparseR1CS (commitments are %T)", cs, commitments)
	}

	// The R1CS builder reserves wire 0 for the constant 1; the SCS builder
	// does not, so there wire 0 is the first declared public input. Reporting
	// or counting it wrong would hide a real defect in every PLONK circuit.
	first := 0
	if shape == ShapeR1CS && nbPublic > 0 {
		first = 1
	}

	r := &Report{
		Gnark:         GnarkVersion(),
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
	return r, nil
}
