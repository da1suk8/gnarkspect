// Package gnarkspect inspects a compiled gnark constraint system for
// under-constrained wires.
//
// It runs two checks. The first reports declared inputs that appear in no
// constraint. The second reports values a hint computed that nothing reads.
//
// It works through exported names of the constraint package only, and only
// through the part of them that has kept the same shape since gnark v0.9.0.
// That is what lets one source tree be compiled into a module that pins any
// later gnark release: the circuit is compiled by the gnark it was written for,
// and the resulting system is handed to Analyze. See docs/gnark-versions.md.
// The input check uses methods alone. The hint check needs two exported fields
// that no method returns; see coreSystem.
//
// The rules for what counts as constrained follow
// constraint.System.CheckUnconstrainedWires as implemented upstream in
// Consensys-Incorporated/gnark#1827, with one exception where gnarkspect is
// stricter: an R1C with a factor that is identically zero does not constrain
// the other factor (see marker.r1c). Apart from findings that come from that
// rule, an unconstrained input reported here is a circuit that patch would
// refuse to compile. A hint output counts as read under the rule that patch
// uses for its warning.
//
// Scope: both are structural checks. They report wires that appear in no
// constraint at all. They do not decide whether the constraints that do mention
// a wire pin it to a unique value; that is a different and much harder problem,
// and is out of scope. See docs/motivation.md.
package gnarkspect

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/consensys/gnark/constraint"
)

const (
	// CheckUnconstrainedInput is the identifier reported for a declared
	// circuit input that appears in no constraint. For a public input that is
	// a soundness defect: the verifier accepts any value for it.
	CheckUnconstrainedInput = "unconstrained-input"

	// CheckUnusedHintOutput is the identifier reported for a wire a hint
	// produces that no constraint, no Groth16 commitment and no other hint
	// reads. The value never reaches the statement, so this is not a soundness
	// defect in itself. It is reported because a value computed outside the
	// circuit and then dropped is usually a constraint somebody meant to write.
	CheckUnusedHintOutput = "unused-hint-output"
)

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
	KindHintOutput
)

func (k Kind) String() string {
	switch k {
	case KindSecret:
		return "secret"
	case KindHintOutput:
		return "hint output"
	default:
		return "public"
	}
}

// A Finding is one wire a check reports.
type Finding struct {
	Check string // which check produced this, e.g. CheckUnconstrainedInput
	Kind  Kind
	Wire  int // wire id in the constraint system
	// Name is, for an input, the name gnark recorded for it: the path of the
	// field in the circuit struct joined with underscores ("Proof_Path_3"), or
	// the name given in the field's gnark tag. For a hint output it is the
	// name of the hint function, as gnark recorded it when the circuit called
	// the hint. Empty if the system carries none.
	Name string
	// Output is, for a hint output, its position among the values the hint
	// call returned, counting from 0. It is 0 for an input.
	Output int
}

// gnarkPackages is what the name of a hint function starts with when the
// function is declared in the gnark module. A fork put in place with a replace
// directive keeps these import paths.
const gnarkPackages = "github.com/consensys/gnark/"

// InGnark reports whether the finding is about one of gnark's own hints: a
// hint function declared in a package of the gnark module. gnark's gadgets
// call those on the circuit's behalf, and an output they leave unused is how
// the library is written, not something the circuit did.
//
// A circuit can call some of those functions itself. A compiled system does
// not record where a hint was called from, so such a call is not told apart.
func (f Finding) InGnark() bool {
	return f.Check == CheckUnusedHintOutput && strings.HasPrefix(f.Name, gnarkPackages)
}

// Key names what a finding is about, apart from where in the system it is:
// "unconstrained-input:Amount" for an input, and
// "unused-hint-output:example.org/zk.divMod#1" for output 1 of a hint. Wire
// ids are left out because they move whenever the circuit changes. It is what
// Report.Allow takes. A finding the system carries no name for has no key.
func (f Finding) Key() string {
	if f.Name == "" {
		return ""
	}
	if f.Check == CheckUnusedHintOutput {
		return f.Check + ":" + f.Name + "#" + strconv.Itoa(f.Output)
	}
	return f.Check + ":" + f.Name
}

// unnamed is printed in place of a name the system does not carry.
const unnamed = "<unnamed>"

func (f Finding) quotedName() string {
	if f.Name == "" {
		return unnamed
	}
	return fmt.Sprintf("%q", f.Name)
}

// String is the one line a finding is reported as.
func (f Finding) String() string {
	if f.Check == CheckUnusedHintOutput {
		return hintSite{name: f.Name, outputs: []int{f.Output}, calls: 1, wire: f.Wire}.String()
	}
	return fmt.Sprintf("%s: %s input %s (wire %d) appears in no constraint", f.Check, f.Kind, f.quotedName(), f.Wire)
}

// A hintSite is what one line about hints reports: a hint function, and a set
// of outputs that some of its calls leave unused.
type hintSite struct {
	name    string
	outputs []int // the outputs one call leaves unused, in order
	calls   int   // how many calls leave exactly those unused
	wire    int   // the first such wire of the first such call
}

func (s hintSite) String() string {
	subject, verb := "output", "is"
	if len(s.outputs) > 1 {
		subject, verb = "outputs", "are"
	}
	list := make([]string, len(s.outputs))
	for i, o := range s.outputs {
		list[i] = strconv.Itoa(o)
	}
	where := fmt.Sprintf("(wire %d)", s.wire)
	if len(s.outputs) > 1 || s.calls > 1 {
		where = fmt.Sprintf("(first at wire %d)", s.wire)
	}
	if s.calls > 1 {
		where = fmt.Sprintf("in %d calls %s", s.calls, where)
	}
	return fmt.Sprintf("%s: %s %s of hint %s %s read by no constraint and no other hint %s",
		CheckUnusedHintOutput, subject, strings.Join(list, ", "), Finding{Name: s.name}.quotedName(), verb, where)
}

// hintSites folds the hint findings into the lines they are reported as. A
// hint in a loop, or inside a gadget used many times, drops the same outputs
// on every call; those calls become one line that says how many there are.
// The findings about gnark's own hints are left out unless gnarkToo is set.
func (r *Report) hintSites(gnarkToo bool) []hintSite {
	var (
		sites []hintSite
		index = map[string]int{} // hint name and unused outputs, to position in sites
	)
	for i := 0; i < len(r.Findings); {
		f := r.Findings[i]
		if f.Check != CheckUnusedHintOutput || (f.InGnark() && !gnarkToo) {
			i++
			continue
		}
		// Findings of one call are consecutive, and share the wire the call's
		// first output was written to.
		start := f.Wire - f.Output
		site := hintSite{name: f.Name, calls: 1, wire: f.Wire}
		key := f.Name
		for ; i < len(r.Findings); i++ {
			g := r.Findings[i]
			if g.Check != CheckUnusedHintOutput || g.Name != f.Name || g.Wire-g.Output != start {
				break
			}
			site.outputs = append(site.outputs, g.Output)
			key += "\x00" + strconv.Itoa(g.Output)
		}
		if at, ok := index[key]; ok {
			sites[at].calls++
			continue
		}
		index[key] = len(sites)
		sites = append(sites, site)
	}
	return sites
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
	// HintsChecked says whether the hints of the system could be read. When it
	// is false no finding is about a hint, and that means nothing: the system
	// is not built the way gnark builds one, and its hints were not looked at.
	HintsChecked bool
	// NbHintOutputs counts the wires hints write to. It is 0 when HintsChecked
	// is false.
	NbHintOutputs int
	// Findings holds the unconstrained inputs in wire order, then the unused
	// hint outputs in the order the circuit called the hints. Check tells the
	// two apart.
	Findings []Finding
	// Allowed holds the findings Allow has set aside, in the same order. They
	// are counted in the summary line and otherwise left out.
	Allowed []Finding
}

// count returns how many of the findings a check produced.
func count(findings []Finding, check string) int {
	n := 0
	for _, f := range findings {
		if f.Check == check {
			n++
		}
	}
	return n
}

// String is a summary line, then one line per unconstrained input, then the
// unused hint outputs, folded as hintSites describes.
//
// The unused outputs of gnark's own hints are counted in the summary and not
// listed: there is nothing in the circuit to change about them. Verbose lists
// them. Findings set aside with Allow are counted as well, and listed by
// neither.
func (r *Report) String() string { return r.format(false) }

// Verbose is String with the unused outputs of gnark's own hints listed too.
func (r *Report) Verbose() string { return r.format(true) }

func (r *Report) format(gnarkToo bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "gnarkspect: gnark %s, %s, %d constraints, %d public and %d secret inputs: %d unconstrained",
		orUnknown(r.Gnark), r.Shape, r.NbConstraints, r.NbPublic, r.NbSecret, count(r.Findings, CheckUnconstrainedInput))
	if n := count(r.Allowed, CheckUnconstrainedInput); n > 0 {
		fmt.Fprintf(&b, ", %d allowed", n)
	}
	b.WriteString("; ")
	switch {
	case !r.HintsChecked:
		b.WriteString("hints not checked")
	case r.NbHintOutputs == 0:
		b.WriteString("no hints")
	default:
		inGnark := 0
		for _, f := range r.Findings {
			if f.InGnark() {
				inGnark++
			}
		}
		outputs := "outputs"
		if r.NbHintOutputs == 1 {
			outputs = "output"
		}
		fmt.Fprintf(&b, "%d hint %s: %d unused", r.NbHintOutputs, outputs, count(r.Findings, CheckUnusedHintOutput)-inGnark)
		if n := count(r.Allowed, CheckUnusedHintOutput); n > 0 {
			fmt.Fprintf(&b, ", %d allowed", n)
		}
		if inGnark > 0 {
			fmt.Fprintf(&b, ", %d unused in gnark's own hints", inGnark)
		}
	}
	b.WriteByte('\n')
	for _, f := range r.Findings {
		if f.Check != CheckUnusedHintOutput {
			b.WriteString(f.String())
			b.WriteByte('\n')
		}
	}
	for _, s := range r.hintSites(gnarkToo) {
		b.WriteString(s.String())
		b.WriteByte('\n')
	}
	return b.String()
}

// Allow sets aside the findings the caller accepts as they are. A key is what
// Finding.Key returns. The findings that have one of the keys move from
// Findings to Allowed: Err no longer sees them, and String counts them instead
// of listing them. The key of a hint output stands for that output in every
// call of the hint that leaves it unused.
//
// Allow returns the keys that matched no finding, in the order given. A list
// of accepted findings kept next to a circuit should fail on those: an entry
// that outlives the finding it was written for hides that finding when it
// comes back.
func (r *Report) Allow(keys ...string) (unmatched []string) {
	matched := make(map[string]bool, len(keys))
	for _, k := range keys {
		matched[k] = false
	}
	var kept []Finding
	for _, f := range r.Findings {
		k := f.Key()
		if _, ok := matched[k]; ok && k != "" {
			matched[k] = true
			r.Allowed = append(r.Allowed, f)
			continue
		}
		kept = append(kept, f)
	}
	r.Findings = kept
	for _, k := range keys {
		if hit, ok := matched[k]; ok && !hit {
			unmatched = append(unmatched, k)
			delete(matched, k) // a key given twice is reported once
		}
	}
	return unmatched
}

func orUnknown(s string) string {
	if s == "" {
		return "(unknown version)"
	}
	return s
}

// Err returns an error listing the unconstrained inputs, or nil if there are
// none. It mirrors what gnark's CheckUnconstrainedWires returns, so the same
// result can be surfaced either as a report or as a compile error. Like that
// function, it does not fail on an unused hint output.
func (r *Report) Err() error {
	n := count(r.Findings, CheckUnconstrainedInput)
	if n == 0 {
		return nil
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%d unconstrained input(s):", n)
	for _, f := range r.Findings {
		if f.Check != CheckUnconstrainedInput {
			continue
		}
		name := f.Name
		if name == "" {
			name = unnamed
		}
		fmt.Fprintf(&b, "\n\t%s (%s, wire %d)", name, f.Kind, f.Wire)
	}
	return errors.New(b.String())
}

// Analyze walks every constraint in cs and reports declared inputs that none of
// them reference. It then walks the hints and reports the outputs that nothing
// reads.
//
// It returns an error only when cs is not a system it knows how to walk; an
// unconstrained input is a finding in the report, not an error.
func Analyze(cs System) (*Report, error) {
	nbPublic := cs.GetNbPublicVariables()
	nbSecret := cs.GetNbSecretVariables()
	nbInternal := cs.GetNbInternalVariables()
	m := newMarker(nbPublic + nbSecret + nbInternal)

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
		NbInternal:    nbInternal,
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

	// Hints come after the constraints on purpose: whether an output is used
	// depends on every constraint and every other hint, wherever in the
	// circuit they are.
	sys := coreSystem(cs)
	if sys == nil {
		return r, nil
	}
	r.HintsChecked = true
	for _, call := range hintCalls(sys, m) {
		r.NbHintOutputs += int(call.end - call.start)
		for wire := call.start; wire < call.end; wire++ {
			if m.used(int(wire)) {
				continue
			}
			r.Findings = append(r.Findings, Finding{
				Check:  CheckUnusedHintOutput,
				Kind:   KindHintOutput,
				Wire:   int(wire),
				Name:   sys.MHintsDependencies[call.id],
				Output: int(wire - call.start),
			})
		}
	}
	return r, nil
}
