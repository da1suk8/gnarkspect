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
// Consensys-Incorporated/gnark#1827, with two exceptions where gnarkspect is
// stricter. An R1C with a factor that is identically zero does not constrain
// the other factor (see marker.r1c). And a Groth16 commitment constrains a
// public input it includes only when a constraint reads the commitment, and
// never a secret one, where that patch counts every wire a commitment includes
// (see marker.groth16Commitments). Apart from findings that come from those
// two rules, an unconstrained input reported here is a circuit that patch
// would refuse to compile. A hint output counts as read under the rule that
// patch uses for its warning.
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
	// circuit input that appears in no constraint. For a public input under
	// Groth16 that is a soundness defect: the verifier accepts any value for
	// it. Under PLONK the verifier accepts only the value the proof was made
	// with, but the circuit relates that value to nothing.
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
	before, after := f.aroundName()
	return before + f.Name + after
}

// aroundName returns what a key has before the name and after it.
func (f Finding) aroundName() (before, after string) {
	if f.Check == CheckUnusedHintOutput {
		return f.Check + ":", "#" + strconv.Itoa(f.Output)
	}
	return f.Check + ":", ""
}

// The name of an input is made of the names of struct fields and the indexes
// of arrays and slices, joined with underscores: Proof.Path[2] is
// "Proof_Path_2". An element that is made of digits is taken to be an index.
// That is a guess where a field is itself called "Round_2", and a harmless
// one: the fields "Round_1" and "Round_2" are then put on one line as the
// elements of an array would be.
//
// anyIndex stands for an index, in a line of a report and in a key given to
// Report.Allow.
const (
	nameSeparator = "_"
	anyIndex      = "*"
)

func isIndex(element string) bool {
	for i := 0; i < len(element); i++ {
		if element[i] < '0' || element[i] > '9' {
			return false
		}
	}
	return element != ""
}

// indexShape returns name with every index replaced by anyIndex, which is
// what two names have in common when they differ only in indexes. ok is false
// when the name has no index. It is false as well when an element of the name
// is anyIndex already, which the tag of a field can make it: such a name is
// left as it is, so that every anyIndex in a line of a report stands for
// indexes.
func indexShape(name string) (shape string, ok bool) {
	elements := strings.Split(name, nameSeparator)
	for i, e := range elements {
		switch {
		case e == anyIndex:
			return "", false
		case isIndex(e):
			elements[i], ok = anyIndex, true
		}
	}
	if !ok {
		return "", false
	}
	return strings.Join(elements, nameSeparator), true
}

// matchesName reports whether the name of a finding is one the pattern stands
// for: the two are the same, element by element, but for the elements of the
// pattern that are anyIndex, where the name has an index.
func matchesName(pattern, name string) bool {
	for {
		p, restOfPattern, morePattern := strings.Cut(pattern, nameSeparator)
		n, restOfName, moreName := strings.Cut(name, nameSeparator)
		if p != n && !(p == anyIndex && isIndex(n)) {
			return false
		}
		if !morePattern || !moreName {
			return morePattern == moreName
		}
		pattern, name = restOfPattern, restOfName
	}
}

// matchesKey reports whether key, as given to Report.Allow, stands for the
// finding without being its key: it is the key with anyIndex in place of some
// of the indexes in the name.
func (f Finding) matchesKey(key string) bool {
	before, after := f.aroundName()
	if f.Name == "" || len(key) < len(before)+len(after) || !strings.HasPrefix(key, before) || !strings.HasSuffix(key, after) {
		return false
	}
	return matchesName(key[len(before):len(key)-len(after)], f.Name)
}

// unnamed is printed in place of a name the system does not carry.
const unnamed = "<unnamed>"

func (f Finding) quotedName() string {
	if f.Name == "" {
		return unnamed
	}
	return fmt.Sprintf("%q", f.Name)
}

// String is the one line a finding is reported as when it has the line to
// itself. A report puts findings that belong together on one line; see
// Report.Lines.
func (f Finding) String() string {
	if f.Check == CheckUnusedHintOutput {
		return hintSite{name: f.Name, outputs: []int{f.Output}, calls: 1, wire: f.Wire}.String()
	}
	return fmt.Sprintf("%s: %s input %s (wire %d) appears in no constraint", f.Check, f.Kind, f.quotedName(), f.Wire)
}

// sharedName is the one name the inputs of a group are reported under. Their
// names differ in indexes alone. The name has anyIndex in place of each index
// that is not the same in all of them: the index that is the same stays, so
// that the name says no more than was found.
func sharedName(group []Finding) string {
	elements := strings.Split(group[0].Name, nameSeparator)
	differs := make([]bool, len(elements))
	for _, f := range group[1:] {
		for i, e := range strings.Split(f.Name, nameSeparator) {
			if e != elements[i] {
				differs[i] = true
			}
		}
	}
	for i := range elements {
		if differs[i] {
			elements[i] = anyIndex
		}
	}
	return strings.Join(elements, nameSeparator)
}

// inputsLine is the one line that the inputs of a group are reported as. They
// are in wire order.
func inputsLine(group []Finding) string {
	first := group[0]
	if len(group) == 1 {
		return first.String()
	}
	return fmt.Sprintf("%s: %d %s inputs %q (first at wire %d) appear in no constraint",
		first.Check, len(group), first.Kind, sharedName(group), first.Wire)
}

// A hintSite is what one line about hints reports: a hint function, and a set
// of outputs that some of its calls leave unused.
type hintSite struct {
	name    string
	outputs []int // the outputs one call leaves unused, in order
	calls   int   // how many calls leave exactly those unused
	wire    int   // the first such wire of the first such call

	findings []Finding // of all those calls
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
func (r *Report) hintSites() []hintSite {
	var (
		sites []hintSite
		index = map[string]int{} // hint name and unused outputs, to position in sites
	)
	for i := 0; i < len(r.Findings); {
		f := r.Findings[i]
		if f.Check != CheckUnusedHintOutput {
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
			site.findings = append(site.findings, g)
			key += "\x00" + strconv.Itoa(g.Output)
		}
		if at, ok := index[key]; ok {
			sites[at].calls++
			sites[at].findings = append(sites[at].findings, site.findings...)
			continue
		}
		index[key] = len(sites)
		sites = append(sites, site)
	}
	return sites
}

// A Line is one line a report prints under its summary line, and the findings
// the line is about. They are one finding, or several that belong together:
//
//   - Inputs of one kind whose names differ only in indexes, as the elements
//     of an array do. The line names them all at once, with a "*" in place of
//     each index that is not the same in all of them, and says how many they
//     are.
//   - The outputs of one hint that its calls leave unused, when every call
//     leaves the same ones unused. The line says how many calls there are.
//
// Findings is never empty, and holds the findings in the order Report.Findings
// has them. The wire a line of several findings names is that of the first.
type Line struct {
	Text     string
	Findings []Finding
}

// Lines returns the lines under the summary line: the unconstrained inputs,
// each at the place of its first finding, then the unused hint outputs. The
// lines about gnark's own hints are among them. Those are the lines Verbose
// prints; String leaves out the ones whose findings are InGnark.
//
// Each finding of the report is on exactly one line.
func (r *Report) Lines() []Line {
	var lines []Line
	for _, group := range r.inputGroups() {
		lines = append(lines, Line{Text: inputsLine(group), Findings: group})
	}
	for _, s := range r.hintSites() {
		lines = append(lines, Line{Text: s.String(), Findings: s.findings})
	}
	return lines
}

// inputGroups puts the findings that are not about hints into the groups that
// are reported at once: those of one check and one kind whose names differ
// only in indexes. A finding like no other is a group of one. The groups are
// in the order of their first findings, and so are the findings of each.
func (r *Report) inputGroups() [][]Finding {
	type key struct {
		check string
		kind  Kind
		shape string
	}
	var (
		groups [][]Finding
		index  = map[key]int{} // to position in groups
	)
	for _, f := range r.Findings {
		if f.Check == CheckUnusedHintOutput {
			continue
		}
		shape, indexed := indexShape(f.Name)
		if !indexed {
			groups = append(groups, []Finding{f})
			continue
		}
		k := key{f.Check, f.Kind, shape}
		if at, ok := index[k]; ok {
			groups[at] = append(groups[at], f)
			continue
		}
		index[k] = len(groups)
		groups = append(groups, []Finding{f})
	}
	return groups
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

// plonkNote is the line that follows the unconstrained inputs of a sparse R1CS
// system when one of them is public. Such a system is proved with PLONK, whose
// verifier uses every public input in the equation it checks, so the finding
// does not mean there what it means under Groth16, where the verifier accepts
// any value. The line says what it does mean.
//
// It starts with a word no finding starts with. cmd/gnarkspect passes such a
// line over when a report is handed back to it as the list of findings to
// accept.
const plonkNote = "note: for a public input, a PLONK verifier accepts only the value the proof was made with, but the circuit relates that value to nothing"

// Note returns the line String prints between the unconstrained inputs and the
// unused hint outputs, and "" when it prints none there. There is one for a
// sparse R1CS system with an unconstrained public input: it says what that
// finding means under PLONK, and starts with "note: ". It is not a finding, is
// on none of Lines and is not counted. To print a report line by line, print
// it after the lines whose findings are inputs.
func (r *Report) Note() string {
	if r.Shape != ShapeSparseR1CS {
		return ""
	}
	for _, f := range r.Findings {
		if f.Check != CheckUnusedHintOutput && f.Kind == KindPublic {
			return plonkNote
		}
	}
	return ""
}

// String is a summary line, then the lines of the unconstrained inputs, then
// those of the unused hint outputs. Findings that belong together share a
// line, as Lines describes. To print every finding on a line of its own,
// print each of Findings. The line Note returns, when there is one, comes
// after the inputs.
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
	// The lines of the inputs come first, and the note comes after the last
	// of them.
	note := r.Note()
	for _, l := range r.Lines() {
		first := l.Findings[0]
		if first.Check == CheckUnusedHintOutput && note != "" {
			b.WriteString(note)
			b.WriteByte('\n')
			note = ""
		}
		if first.InGnark() && !gnarkToo {
			continue
		}
		b.WriteString(l.Text)
		b.WriteByte('\n')
	}
	if note != "" {
		b.WriteString(note)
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
// A key may stand for the inputs whose names differ only in indexes, the way
// a line of a report does: where an index is in the name, the key has a "*".
// "unconstrained-input:Proof_Path_*" is Proof_Path_0, Proof_Path_1 and so on,
// however many there are, and "unconstrained-input:Rows_1_*" is the second of
// the Rows alone. A "*" stands for an index and nothing else, and has to be
// all there is between two underscores.
//
// The tag of a field can give an input a name that has such a "*" in it. A
// key is the key of that input first. It stands for the inputs that have an
// index there as well.
//
// Allow returns the keys that matched no finding, in the order given. A list
// of accepted findings kept next to a circuit should fail on those: an entry
// that outlives the finding it was written for hides that finding when it
// comes back.
func (r *Report) Allow(keys ...string) (unmatched []string) {
	matched := make(map[string]bool, len(keys))
	// The keys that may stand for several findings. Such a key and the key
	// of a finding it stands for have as many separators, which is what a
	// finding looks them up by.
	patterns := map[int][]string{}
	for _, k := range keys {
		if _, again := matched[k]; !again && strings.Contains(k, anyIndex) {
			n := strings.Count(k, nameSeparator)
			patterns[n] = append(patterns[n], k)
		}
		matched[k] = false
	}
	var kept []Finding
	for _, f := range r.Findings {
		k := f.Key()
		allowed := false
		if _, ok := matched[k]; ok && k != "" {
			matched[k], allowed = true, true
		}
		// Every key that fits is marked, not the first alone: a key comes
		// back only when no finding is left for it.
		if len(patterns) > 0 {
			for _, p := range patterns[strings.Count(k, nameSeparator)] {
				if f.matchesKey(p) {
					matched[p], allowed = true, true
				}
			}
		}
		if allowed {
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
//
// The error counts the inputs and then names them, one to a line. The inputs
// that share a line of the report share a line here, under the same name with
// a "*" in it; see Lines.
func (r *Report) Err() error {
	n := count(r.Findings, CheckUnconstrainedInput)
	if n == 0 {
		return nil
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%d unconstrained input(s):", n)
	for _, group := range r.inputGroups() {
		first := group[0]
		if first.Check != CheckUnconstrainedInput {
			continue
		}
		if len(group) > 1 {
			fmt.Fprintf(&b, "\n\t%s (%s, %d inputs, first at wire %d)", sharedName(group), first.Kind, len(group), first.Wire)
			continue
		}
		name := first.Name
		if name == "" {
			name = unnamed
		}
		fmt.Fprintf(&b, "\n\t%s (%s, wire %d)", name, first.Kind, first.Wire)
	}
	return errors.New(b.String())
}

// shapeOf reads the shape off the commitment container, which gnark allocates
// from the system type when the builder creates the system, before any
// constraint exists. It cannot be read off the constraint walks instead: the
// concrete system implements both, and an iterator asked for the shape the
// system does not have skips every instruction by recursing, which overflows
// the stack past roughly ten million instructions.
func shapeOf(commitments constraint.Commitments) Shape {
	switch commitments.(type) {
	case constraint.Groth16Commitments:
		return ShapeR1CS
	case constraint.PlonkCommitments:
		return ShapeSparseR1CS
	}
	return ShapeUnknown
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

	commitments := cs.GetCommitments()
	shape := shapeOf(commitments)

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
