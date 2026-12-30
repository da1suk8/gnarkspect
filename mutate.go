package gnarkspect

import (
	"fmt"
	"math/big"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/consensys/gnark/backend/witness"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/logger"
)

// This file is a prototype. Analyze reads a compiled system and never runs it;
// MutateHints runs it, many times, and needs a witness to do so.

// CheckFreeHintOutput is the identifier reported for values a hint returned
// that MutateHints replaced with other values without any constraint failing.
//
// The inputs were the same in both solves, so the constraints do not decide
// what those values are: a prover is free to pick them. That is not always a
// defect. A value the circuit only needs to exist, a square root of either
// sign or the inverse of something that happens to be zero, is free on
// purpose. It is reported because a value that is meant to be computed from
// the inputs and is free instead is a missing constraint.
const CheckFreeHintOutput = "free-hint-output"

// CheckFreePublicOutput is the identifier reported for a public input that
// MutateOptions.Outputs named as a result of the circuit, and that MutateHints
// moved, together with values a hint returned, without any constraint failing.
//
// The secret inputs and the other public inputs were the same in both solves,
// so the circuit proves two results for them, and the prover picks which one
// to publish. For a value the verifier reads as what the circuit computed,
// that is a soundness defect: nothing tells the verifier the two apart.
const CheckFreePublicOutput = "free-public-output"

// DefaultMaxRuns is what MutateOptions.MaxRuns is when it is not set.
const DefaultMaxRuns = 1000

const (
	// Two outputs are changed together only in a call with at most this many
	// outputs, and by at most this many of the call's inputs. The number of
	// such mutations grows with the square of the first and with the second.
	maxPairOutputs = 4
	maxPairInputs  = 4

	// A finding prints at most this many inputs of the call it is about.
	maxListedInputs = 4
)

// Solvable is the part of a compiled constraint system MutateHints runs. The
// value frontend.Compile returns satisfies it on every gnark release from
// v0.9.0 on.
type Solvable interface {
	IsSolved(w witness.Witness, opts ...solver.Option) error
}

// MutateOptions says how MutateHints is to run. The zero value is usable.
type MutateOptions struct {
	// Hints are the hint functions the circuit calls that are not registered
	// with solver.RegisterHint: the ones a project passes to the prover with
	// backend.WithSolverOptions(solver.WithHints(...)).
	Hints []solver.Hint
	// GnarkHints has the hints declared in the gnark module mutated as well.
	// By default they are run as they are: a value one of them leaves free is
	// how the library is written, and bit decompositions alone are most of
	// the outputs of a circuit. A circuit that uses a gadget outside the
	// conditions the gadget states can still leave such a value free, and
	// this is how to look for that.
	//
	// The mutations MutateHints has for every call of gnark's own hints have
	// MaxRuns runs of their own. The other hints have the runs they have
	// without GnarkHints, and the same mutations are tried of them, however
	// many calls of gnark's own hints there are.
	GnarkHints bool
	// MaxRuns bounds how many mutations are tried; each one is a solve of the
	// whole system. It bounds each of these on its own: the mutations
	// MutateHints has for every call of the hints that are not gnark's own,
	// those it has for every call of gnark's own hints, which GnarkHints
	// adds, and the ones it makes from the constraints around the calls. So
	// there are twice as many solves at most, three times as many with
	// GnarkHints, and a circuit with many calls has mutations of each tried.
	// 0 means DefaultMaxRuns. The report says how many mutations there were,
	// so a run that stopped short shows.
	MaxRuns int
	// Outputs names the public inputs that are results of the circuit: values
	// the prover computes and the verifier reads, rather than values the
	// verifier chooses. gnark has no outputs of its own, so a result is a
	// public input like any other, fixed by the witness, and a mutation that
	// keeps the witness as it is can never move one. For each name here,
	// MutateHints also tries mutations that move that public input together
	// with the outputs of a hint call, and reports the accepted ones under
	// CheckFreePublicOutput.
	//
	// A name is the one gnark records for the input, which is what Analyze
	// prints: the field's name, or for a field of a nested struct or an
	// element of an array the path to it joined with underscores. A name that
	// is no public input of the system is an error.
	Outputs []string
}

// A FreeHintOutput is one finding of MutateHints: outputs of one hint call
// that took other values with every constraint still satisfied, on their own
// or together with a public input named in MutateOptions.Outputs.
type FreeHintOutput struct {
	// Check is which check produced this: CheckFreeHintOutput when the
	// witness was kept as it is, CheckFreePublicOutput when a public input
	// was moved as well.
	Check string
	// Hint is the name of the hint function, as solver.GetHintName gives it.
	Hint string
	// Inputs are the values the call was given. A compiled system does not
	// record where a hint was called from, so the inputs are what tells one
	// call from another.
	Inputs []*big.Int
	// Calls is how many calls of the hint had exactly those inputs. They were
	// all changed together.
	Calls int
	// Outputs are the positions of the changed values among those the call
	// returned, counting from 0. From and To are those values as the hint
	// returned them and as they were replaced, reduced modulo the field.
	Outputs []int
	From    []*big.Int
	To      []*big.Int
	// Public is, for CheckFreePublicOutput, the name of the public input that
	// was moved with the outputs; PublicFrom and PublicTo are its value in
	// the witness and the value it was moved to, reduced modulo the field.
	// All three are empty for CheckFreeHintOutput.
	Public     string
	PublicFrom *big.Int
	PublicTo   *big.Int

	field *big.Int
}

// InGnark reports whether the finding is about one of gnark's own hints. See
// Finding.InGnark.
func (f FreeHintOutput) InGnark() bool {
	return strings.HasPrefix(f.Hint, gnarkPackages)
}

// Key names what a finding is about, apart from the values it was found with:
// "free-hint-output:example.org/zk.divMod#0,1" for outputs 0 and 1 of a hint
// that took other values together, and
// "free-public-output:Quotient@example.org/zk.divMod#0,1" when the public
// input Quotient moved with them. It is what MutationReport.Allow takes.
//
// The inputs of the call and the values are left out. They come from the
// witness, and a witness made with random values has others on every run. So
// a key stands for those outputs in every call of the hint, the way the key
// of an unused hint output does.
func (f FreeHintOutput) Key() string {
	positions := make([]string, len(f.Outputs))
	for i, o := range f.Outputs {
		positions[i] = strconv.Itoa(o)
	}
	outputs := f.Hint + "#" + strings.Join(positions, ",")
	if f.Check == CheckFreePublicOutput {
		return CheckFreePublicOutput + ":" + f.Public + "@" + outputs
	}
	return CheckFreeHintOutput + ":" + outputs
}

// String is the one line a finding is reported as when it has the line to
// itself. A report puts the findings that have one key on one line; see
// MutationReport.Lines.
func (f FreeHintOutput) String() string {
	subject := "output"
	if len(f.Outputs) > 1 {
		subject = "outputs"
	}
	positions := make([]string, len(f.Outputs))
	for i, o := range f.Outputs {
		positions[i] = strconv.Itoa(o)
	}
	inputs := f.Inputs
	more := ""
	if len(inputs) > maxListedInputs {
		inputs, more = inputs[:maxListedInputs], ", ..."
	}
	where := "inputs " + f.values(inputs) + more
	if len(f.Inputs) == 0 {
		where = "no inputs"
	}
	if f.Calls > 1 {
		where += fmt.Sprintf(", in %d calls", f.Calls)
	}
	if f.Check == CheckFreePublicOutput {
		return fmt.Sprintf("%s: public input %q can be %s in place of %s for the same secret inputs, with %s %s of hint %q %s in place of %s (%s)",
			CheckFreePublicOutput, f.Public, f.values([]*big.Int{f.PublicTo}), f.values([]*big.Int{f.PublicFrom}),
			subject, strings.Join(positions, ", "), f.Hint, f.values(f.To), f.values(f.From), where)
	}
	return fmt.Sprintf("%s: %s %s of hint %q can be %s in place of %s with every constraint still satisfied (%s)",
		CheckFreeHintOutput, subject, strings.Join(positions, ", "), f.Hint, f.values(f.To), f.values(f.From), where)
}

// values prints field elements the way they are easiest to recognise: an
// element in the upper half of the field as the negative number it stands for,
// so that p-1 reads -1.
func (f FreeHintOutput) values(vs []*big.Int) string {
	out := make([]string, len(vs))
	for i, v := range vs {
		out[i] = v.String()
		if f.field == nil {
			continue
		}
		if negated := new(big.Int).Sub(f.field, v); negated.Cmp(v) < 0 {
			out[i] = "-" + negated.String()
		}
	}
	return strings.Join(out, ", ")
}

// A MutationReport is the result of MutateHints on one constraint system and
// one witness.
type MutationReport struct {
	// Gnark is the gnark release the running binary was built against.
	Gnark string
	// NbCalls counts the hint calls the solver made. NbGnarkCalls counts those
	// among them that call a hint of gnark's own.
	NbCalls      int
	NbGnarkCalls int
	// GnarkHints repeats the option: whether gnark's own hints were mutated.
	GnarkHints bool
	// Outputs repeats the option: the public inputs named as results, each
	// once, in the order given.
	Outputs []string
	// NbUnseen counts the hint calls of the system that the solver made
	// without MutateHints seeing them, so that they were not mutated. It is 0
	// when the system is not laid out the way gnark lays one out, because its
	// hint calls could not be counted then.
	NbUnseen int
	// NbMutations is how many mutations there were to try and NbTried how
	// many were tried. They differ when MaxRuns was reached.
	NbMutations int
	NbTried     int
	// NbFromConstraints and NbFromConstraintsTried are the part of the two
	// that was made from the constraints around the calls, which MaxRuns
	// bounds apart from the others. NbConstraintsRefused is how many more of
	// those there would have been, had a constraint not been certain to refuse
	// them; see MutatedHint.
	NbFromConstraints, NbFromConstraintsTried, NbConstraintsRefused int
	// A mutation that was tried is accepted when the system is still solved,
	// rejected when a constraint fails, and undecided when a hint returned an
	// error or panicked on what the mutation made of its inputs. An honest
	// hint giving up says nothing about what the constraints allow.
	NbAccepted  int
	NbRejected  int
	NbUndecided int
	// NbPublicMutations counts, among the mutations, those that move a public
	// input named in Outputs together with the outputs of a hint call.
	// NbPublicTried counts the ones of them that were tried, and
	// NbPublicUndecided the ones of those that came out undecided. The three
	// are parts of NbMutations, NbTried and NbUndecided, and are 0 when
	// Outputs is empty.
	//
	// Of the kinds MutateHints has for every call, the mutations that keep
	// the witness as it is are tried before the ones that move a public
	// input, among those of gnark's own hints and among those of the other
	// hints. A run that MaxRuns cut short may therefore have tried none of
	// them that moves a public input. When there is none among those made
	// from the constraints either, it says nothing about the inputs named in
	// Outputs.
	NbPublicMutations int
	NbPublicTried     int
	NbPublicUndecided int
	// Hints says, for each hint function the solver called, how far the
	// mutations went in its calls, and what of them no constraint was asked
	// about and why. They are ordered by the name of the hint. The numbers
	// add up to the ones above: the calls of all of them are NbCalls and
	// NbUnseen, their mutations NbMutations, and so on.
	Hints []MutatedHint
	// Findings holds what the accepted mutations changed, one finding for
	// each set of outputs of each call, and for each public input moved with
	// them, ordered by the name of the hint and then by the inputs of the
	// call. The mutation kept is the first that was accepted. A pair of
	// outputs is left out when one of the two is free on its own.
	Findings []FreeHintOutput
	// Allowed holds the findings Allow has set aside, in the same order. They
	// are counted in the summary line and otherwise left out.
	Allowed []FreeHintOutput
}

// A MutatedHint is what MutateHints did with the calls of one hint function:
// how many there were, which of them and how many of their outputs a mutation
// that was tried was about, what came of the mutations, and what of the calls
// no constraint was asked about, and why.
type MutatedHint struct {
	// Hint is the name of the hint function, as solver.GetHintName gives it.
	// Calls made without MutateHints seeing them are under the name of the
	// function registered under the id they call, the one the solver ran.
	Hint string
	// NbCalls counts the calls of the hint the solver made, seen or not, and
	// NbOutputs the values those calls returned. NbCallsTried and
	// NbOutputsTried count the calls, and the values, that a mutation which
	// was tried was about, decided or not. Calls that cannot be told apart
	// are replaced together, and each of them is counted.
	NbCalls, NbOutputs           int
	NbCallsTried, NbOutputsTried int
	// The mutations of the calls, counted as MutationReport counts all of
	// them.
	NbMutations, NbTried, NbAccepted, NbRejected, NbUndecided int
	NbPublicMutations, NbPublicTried, NbPublicUndecided       int
	// NbFromConstraints counts, among NbMutations, those made from the
	// constraints around the calls, which the fixed kinds do not have, and
	// NbFromConstraintsTried the ones of them that were tried.
	// NbConstraintsRefused counts the ones that would have been made and were
	// not, because a constraint that was read cannot hold with them. They are
	// in no other number: the solver was not asked, and would have refused
	// them. When all three are 0, the constraints that could be used leave no
	// way to move the outputs that the fixed kinds do not have, unless
	// NotChecked says that the calls were left as they are, not seen, or that
	// their constraints were not read.
	NbFromConstraints, NbFromConstraintsTried, NbConstraintsRefused int
	// NotChecked has an entry for each reason that left calls of the hint,
	// or mutations of them, without a constraint asked about them, in the
	// order the reasons are declared in. It is empty, not nil, when no reason
	// holds.
	NotChecked []NotChecked
}

// InGnark reports whether the hint is one of gnark's own. See
// Finding.InGnark.
func (h MutatedHint) InGnark() bool {
	return strings.HasPrefix(h.Hint, gnarkPackages)
}

// A NotChecked is one reason why calls of a hint, or mutations of them, were
// not put to the constraints. NbCalls is how many calls it holds for.
// NbMutations is how many mutations it is about, for a reason about
// mutations that were made, and 0 for a reason about calls: the mutations
// those leave out were never made, and nothing counts them.
type NotChecked struct {
	Reason      string
	NbCalls     int
	NbMutations int
}

// The reasons of a NotChecked, in the order MutatedHint.NotChecked has them.
// The words are those of the -json document of the command, which runs
// MutateHints with -mutate and sets MaxRuns with -mutate-runs. The first eight
// are about calls, the last three about mutations.
const (
	// The hint is one of gnark's own and MutateOptions.GnarkHints is not set,
	// so its calls return what the hint computed.
	NotCheckedGnarkHints = "no-gnark-hints"
	// The solver made the calls without MutateHints seeing them, so nothing
	// they returned was replaced; see MutationReport.NbUnseen.
	NotCheckedNotSeen = "calls-not-seen"
	// The calls return more than 4 values. Each is replaced on its own, and
	// no two of them together.
	NotCheckedManyOutputs = "many-outputs"
	// The calls return 2 to 4 values and have no input that is not 0. One
	// output of a pair is moved by an input of the call, so no two are
	// changed together.
	NotCheckedNoStep = "no-nonzero-input"
	// The calls return 2 to 4 values and have more than 4 different inputs
	// that are not 0. A pair is moved by the first 4 of them alone.
	NotCheckedManyInputs = "many-inputs"
	// The constraints around the calls could not be read, so no mutation was
	// made from them: the system is not laid out the way gnark lays one out,
	// does not give the values of the wires the calls are given, or does not
	// have as many calls with these inputs as the solver made.
	NotCheckedNotRead = "constraints-not-read"
	// There is more around the calls than is read for one witness. The
	// mutations made from the constraints are the ones that those read leave.
	NotCheckedManyConstraints = "many-constraints"
	// The constraints read leave more ways to move the outputs together than
	// were made into mutations.
	NotCheckedManyDirections = "many-directions"
	// MaxRuns, or DefaultMaxRuns when it is 0, was reached before these
	// mutations were tried, among the ones it bounds together. How many of
	// them were made from the constraints is NbFromConstraints less
	// NbFromConstraintsTried.
	NotCheckedMaxRuns = "mutate-runs"
	// Under these mutations a hint returned an error or panicked. The solve
	// failed in the hint, which does not say whether the constraints hold.
	// They are undecided.
	NotCheckedHintFailed = "hint-failed"
	// Under these mutations the solver made no call with the inputs they are
	// about, so nothing was replaced: a public input was moved that is an
	// input of the call, or a hint before it does not return the same values
	// twice. They are undecided.
	NotCheckedCallNotMade = "call-not-made"
)

// notCheckedOrder is the order of the reasons.
var notCheckedOrder = []string{
	NotCheckedGnarkHints, NotCheckedNotSeen,
	NotCheckedManyOutputs, NotCheckedNoStep, NotCheckedManyInputs,
	NotCheckedNotRead, NotCheckedManyConstraints, NotCheckedManyDirections,
	NotCheckedMaxRuns, NotCheckedHintFailed, NotCheckedCallNotMade,
}

// A MutationLine is one line of a MutationReport under its summary line, with
// the findings it is about. Findings is never empty.
type MutationLine struct {
	Text     string
	Findings []FreeHintOutput
}

// Lines returns the lines under the summary line, the ones about gnark's own
// hints among them. The findings that have one key share a line: they are
// about the same outputs of the same hint, in calls that were given other
// inputs, and a circuit that calls a hint in a loop has one for every turn.
// The line is that of the first of them, and says how many calls the others
// are. To print every finding on a line of its own, print each of Findings.
func (r *MutationReport) Lines() []MutationLine {
	var (
		lines []MutationLine
		index = map[string]int{} // from a key to its position in lines
	)
	for _, f := range r.Findings {
		k := f.Key()
		if at, ok := index[k]; ok {
			lines[at].Findings = append(lines[at].Findings, f)
			continue
		}
		index[k] = len(lines)
		lines = append(lines, MutationLine{Findings: []FreeHintOutput{f}})
	}
	for i := range lines {
		lines[i].Text = lines[i].Findings[0].String()
		others := 0
		for _, f := range lines[i].Findings[1:] {
			others += f.Calls
		}
		if others > 0 {
			lines[i].Text += "; likewise in " + plural(others, "other call")
		}
	}
	return lines
}

// Allow sets aside the findings the caller accepts as they are. A key is what
// FreeHintOutput.Key returns. The findings that have one of the keys move
// from Findings to Allowed, and String counts them instead of listing them.
// A key stands for its outputs in every call of the hint.
//
// Allow returns the keys that matched no finding, in the order given. A list
// of accepted findings kept next to a circuit should fail on those: an entry
// that outlives the finding it was written for hides that finding when it
// comes back. What a run finds depends on its witness and on
// MutateOptions.Outputs, so a list holds for the runs that are made the same
// way.
func (r *MutationReport) Allow(keys ...string) (unmatched []string) {
	matched := make(map[string]bool, len(keys))
	for _, k := range keys {
		matched[k] = false
	}
	var kept []FreeHintOutput
	for _, f := range r.Findings {
		k := f.Key()
		if _, ok := matched[k]; ok {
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

// String is a summary line, then the lines of the findings, as Lines puts
// them together. The findings about gnark's own hints are counted and not
// listed; Verbose lists them. Findings set aside with Allow are counted as
// well, and listed by neither.
func (r *MutationReport) String() string { return r.format(false) }

// Verbose is String with the findings about gnark's own hints listed too.
func (r *MutationReport) Verbose() string { return r.format(true) }

func (r *MutationReport) format(gnarkToo bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "gnarkspect: gnark %s, %s", orUnknown(r.Gnark), plural(r.NbCalls, "hint call"))
	if r.NbGnarkCalls > 0 && !r.GnarkHints {
		fmt.Fprintf(&b, ", %d of gnark's own left as they are", r.NbGnarkCalls)
	}
	if r.NbUnseen > 0 {
		fmt.Fprintf(&b, ", %d not seen", r.NbUnseen)
	}
	if len(r.Outputs) > 0 {
		noun := "an output"
		if len(r.Outputs) > 1 {
			noun = "outputs"
		}
		fmt.Fprintf(&b, ", %s named as %s", quotedList(r.Outputs), noun)
	}
	fmt.Fprintf(&b, "; %d of %s tried", r.NbTried, plural(r.NbMutations, "mutation"))
	if r.NbTried < r.NbMutations && r.NbFromConstraints > 0 {
		fmt.Fprintf(&b, " (%d of %d made from the constraints)", r.NbFromConstraintsTried, r.NbFromConstraints)
	}
	fmt.Fprintf(&b, ": %d accepted", r.NbAccepted)
	if r.NbUndecided > 0 {
		fmt.Fprintf(&b, ", %d undecided", r.NbUndecided)
	}
	if n := len(r.Allowed); n > 0 {
		fmt.Fprintf(&b, "; %s allowed", plural(n, "finding"))
	}
	inGnark := 0
	for _, f := range r.Findings {
		if f.InGnark() {
			inGnark++
		}
	}
	if inGnark > 0 {
		fmt.Fprintf(&b, "; %s in gnark's own hints", plural(inGnark, "finding"))
	}
	b.WriteByte('\n')
	for _, l := range r.Lines() {
		if l.Findings[0].InGnark() && !gnarkToo {
			continue
		}
		b.WriteString(l.Text)
		b.WriteByte('\n')
	}
	return b.String()
}

func plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return strconv.Itoa(n) + " " + noun + "s"
}

// quotedList prints names as "A", "B".
func quotedList(names []string) string {
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = strconv.Quote(n)
	}
	return strings.Join(out, ", ")
}

// MutateHints solves cs with w over and over, each time with the outputs of
// one hint call replaced, and reports the replacements no constraint objected
// to.
//
// A hint is computed by the prover, outside the circuit. A prover who wants to
// cheat returns something else, and the constraints are all that stands in the
// way. MutateHints plays that prover in the plainest way there is: it lets the
// hint compute its values, changes one of them, or two of them together, and
// asks the solver whether the system is still solved.
//
// What it reports is evidence, and what it does not report is not. An accepted
// mutation is a second assignment that satisfies every constraint with the
// same inputs. A rejected one only says that this value was not allowed; there
// is no end of other values. The mutations tried for every call are:
//
//   - one output replaced by itself plus 1, itself minus 1, its negation, 0
//     and 1;
//   - two outputs of one call changed together, one moved by 1 and the other
//     by an input of the call the other way. That is what a quotient and a
//     remainder do when the remainder is not held below the divisor:
//     q⋅b + r == (q-1)⋅b + (r+b).
//
// Both keep the witness as it is. gnark has no outputs: what a circuit
// computes and publishes is a public input, fixed by the witness, so a result
// asserted equal to a hint output pins the output, and neither kind can move
// it. For each public input that MutateOptions.Outputs names as a result,
// three more kinds are tried, each moving that input along:
//
//   - one output replaced as above, and the public input set to the same
//     value: for a result that is the output itself;
//   - the pair above, with the public input moved by what one of the two
//     outputs is moved by: for a result that is the quotient, or the
//     remainder;
//   - one output replaced as above, and the public input set to 0, 1, itself
//     plus 1 or itself minus 1: for a result computed from the output, as a
//     flag is from an inverse.
//
// Those are tried for the hints that are not gnark's own, each output alone
// for every call, then the pairs, then the ones that move a public input,
// until MaxRuns is reached. When MutateOptions.GnarkHints asks for gnark's own
// hints, theirs are tried in the same order until MaxRuns is reached again:
// the two have MaxRuns runs each.
//
// After all of those come the mutations made from the constraints. Those around
// a call, as far as they are linear in what it returned, leave its outputs
// certain ways to move together, and with a public input named in Outputs: two
// limbs by 1 and by 2^32, a quotient, a remainder and a public input that is
// twice the quotient. The outputs are moved by the smallest whole numbers that
// go together, and each that moves by 1 and by -1 with the others along. One
// that a constraint is certain to refuse is left out and counted. MaxRuns
// bounds them apart from the others, and what it allows is shared out among the
// calls. docs/hint-mutation.md says which constraints are read, and which of
// these mutations are made.
//
// An accepted mutation that moves a public input is a second public result for
// the same secret inputs, and is reported under CheckFreePublicOutput.
//
// Three things it cannot see:
//
//   - A result that is not named in Outputs, or that is computed from a hint
//     output in a way none of the mutations covers: through a hash, a product
//     of two values that move, or another hint.
//   - A branch the witness does not take. A value that only matters when a
//     selector is 1 is free under a witness where it is 0. The finding is
//     true of that witness and may be how the circuit is meant to work.
//   - Instructions the solver computes that are not hints: lookup tables, and
//     batch inversion from gnark v0.15.0.
//
// Calls are told apart by the hint they call and the values they are given. A
// compiled system does not say where a hint was called from, and the solver
// does not say which call it is making. Calls of one hint with equal inputs
// are therefore changed together and reported as one.
//
// MutationReport.Hints says, hint by hint, how many calls and outputs the
// mutations reached, and what they left out and why.
//
// While it runs, gnark's logger is turned off, for the whole process: the
// solver logs every solve that fails as an error, and here nearly all of them
// fail by design. It is put back before MutateHints returns.
//
// The error is non-nil when w does not solve cs to begin with, or when a name
// in Outputs is no public input of cs. w itself is never written to: a
// mutation that moves a public input is solved with a witness of its own.
func MutateHints(cs Solvable, w witness.Witness, opts MutateOptions) (*MutationReport, error) {
	maxRuns := opts.MaxRuns
	if maxRuns <= 0 {
		maxRuns = DefaultMaxRuns
	}

	previous := logger.Logger()
	logger.Disable()
	defer logger.Set(previous)

	hints := wrappable(opts.Hints)

	baseline := &solveRun{}
	solution, err := solveOnce(cs, w, baseline.options(hints))
	if err != nil {
		if strings.Contains(err.Error(), missingHint) {
			if names := missingHints(cs, hints); len(names) > 0 {
				return nil, &MissingHintError{Hints: names}
			}
		}
		return nil, fmt.Errorf("gnarkspect: the witness does not solve the system as it is: %w", err)
	}
	groups := baseline.groups()

	// The public inputs named as outputs are looked up after the baseline
	// solve: a witness that does not solve the system is what to report
	// first.
	var (
		values  *witnessValues
		publics []publicInput
	)
	if len(opts.Outputs) > 0 {
		var err error
		if values, publics, err = namedPublicInputs(cs, w, opts.Outputs); err != nil {
			return nil, err
		}
	}

	r := &MutationReport{Gnark: GnarkVersion(), GnarkHints: opts.GnarkHints}
	for _, p := range publics {
		r.Outputs = append(r.Outputs, p.name)
	}
	for _, g := range groups {
		r.NbCalls += g.calls
		if g.inGnark() {
			r.NbGnarkCalls += g.calls
		}
	}
	// The solver has just run every instruction of the system, so every hint
	// call there is has been made. One that did not come through a wrapper
	// was made with a function MutateHints does not know under that id.
	sys := coreSystem(cs)
	var calls []hintCall
	if sys != nil {
		calls = hintCalls(sys, newMarker(0))
		if n := len(calls); n > r.NbCalls {
			r.NbUnseen = n - r.NbCalls
		}
	}

	// The mutations there are for every call, in two lists that are each
	// tried in their order until MaxRuns is reached: those of the hints that
	// are not gnark's own, and those of gnark's own. One list for both would
	// let GnarkHints take runs from the hints that are not gnark's, or the
	// other way round, by how the hints are called. With two, a run with
	// GnarkHints tries of the hints that are not gnark's what it tries
	// without, and of gnark's own what it would try if there were no others.
	var (
		sides     [2][]mutation
		mutations []mutation
		mutable   []*hintGroup
	)
	for _, g := range groups {
		if !g.inGnark() || opts.GnarkHints {
			mutable = append(mutable, g)
		}
	}
	for i, gnarks := range []bool{false, true} {
		var side []*hintGroup
		for _, g := range mutable {
			if g.inGnark() == gnarks {
				side = append(side, g)
			}
		}
		sides[i] = catalogue(side, publics)
		mutations = append(mutations, sides[i]...)
	}
	derived, refused := derivedMutations(solvedSystemOf(cs, w, solution, groups), mutable, publics, mutations, maxReadTerms, minReadShare)
	solution = nil // the values of every wire, which nothing needs from here on
	r.NbMutations = len(mutations) + len(derived)
	r.NbFromConstraints, r.NbConstraintsRefused = len(derived), len(refused)

	for _, list := range [][]mutation{mutations, derived} {
		for i := range list {
			t := &list[i].group.tally
			t.mutations++
			if list[i].public != nil {
				t.publicMutations++
				r.NbPublicMutations++
			}
			if list[i].derived {
				t.derived++
			}
		}
	}
	for i := range refused {
		refused[i].group.tally.refused++
	}
	mutations = nil
	for _, side := range sides {
		if len(side) > maxRuns {
			side = side[:maxRuns]
		}
		mutations = append(mutations, side...)
	}
	mutations = append(mutations, share(derived, maxRuns)...)

	var accepted []mutation
	for i := range mutations {
		r.NbTried++
		m := &mutations[i]
		t := &m.group.tally
		t.tried++
		if m.derived {
			t.derivedTried++
			r.NbFromConstraintsTried++
		}
		if t.outputs == nil {
			t.outputs = map[int]bool{}
		}
		for _, o := range m.outputs {
			t.outputs[o] = true
		}
		solved := w
		if m.public != nil {
			r.NbPublicTried++
			t.publicTried++
			var err error
			if solved, err = values.with(m.public.index, m.publicTo); err != nil {
				return nil, fmt.Errorf("gnarkspect: building a witness with %s set to %s: %w", m.public.name, m.publicTo, err)
			}
		}
		run := &solveRun{target: m}
		err := cs.IsSolved(solved, run.options(hints)...)
		switch {
		case run.hintFailed || run.applied == 0:
			// applied is 0 when the call was not made with these inputs. No
			// mutation changes what comes before the call it is about, so
			// that is a hint that does not return the same thing twice, or a
			// public input that is an input of the call and was moved.
			r.NbUndecided++
			if run.hintFailed {
				t.hintFailed++
			} else {
				t.notMade++
			}
			if m.public != nil {
				r.NbPublicUndecided++
				t.publicUndecided++
			}
		case err == nil:
			r.NbAccepted++
			t.accepted++
			accepted = append(accepted, *m)
		default:
			r.NbRejected++
			t.rejected++
		}
	}
	r.Hints = mutatedHints(groups, opts.GnarkHints, sys, calls)
	r.Findings = findings(accepted)
	return r, nil
}

// catalogue lists the mutations there are for every call of groups, without
// the constraints. The mutations of one output come before the pairs, for
// every call, and every mutation that keeps the witness before the ones that
// move a public input: where MaxRuns cuts the list short, it leaves out pairs
// before it leaves out an output alone. The mutations of one hint are in the
// order they are in when the list is of more hints.
func catalogue(groups []*hintGroup, publics []publicInput) []mutation {
	var mutations []mutation
	for _, pairs := range []bool{false, true} {
		for _, g := range groups {
			if pairs {
				mutations = append(mutations, g.pairMutations()...)
			} else {
				mutations = append(mutations, g.singleMutations()...)
			}
		}
	}
	if len(publics) == 0 {
		return mutations
	}
	byKind := make([][3][]mutation, len(groups))
	for i, g := range groups {
		byKind[i] = g.outputMutations(publics)
	}
	for kind := 0; kind < 3; kind++ {
		for i := range groups {
			mutations = append(mutations, byKind[i][kind]...)
		}
	}
	return mutations
}

// A groupTally counts what MutateHints did with the mutations of one group of
// calls; MutatedHint adds them up for a hint.
type groupTally struct {
	mutations, tried, accepted, rejected int
	hintFailed, notMade                  int // the undecided, by why
	publicMutations, publicTried         int
	publicUndecided                      int
	derived, derivedTried                int          // the ones made from the constraints
	refused                              int          // the ones a constraint read cannot hold with, which are not made
	outputs                              map[int]bool // the outputs a mutation that was tried was about
	// What the constraints around the calls were not asked for: they could not
	// be read, there were more than are read, or they leave more directions
	// than are tried.
	unread, cut, more bool
}

// mutatedHints puts together, for each hint the solver called, what
// MutateHints did with its calls: the groups of calls it saw, with what was
// tried of each, and the calls of the system that it did not see. calls are
// the hint calls of sys, which is nil when the system is not laid out the way
// gnark lays one out; then only the calls that were seen are known.
func mutatedHints(groups []*hintGroup, gnarkHints bool, sys *constraint.System, calls []hintCall) []MutatedHint {
	type reasonCount struct{ calls, mutations int }
	var (
		order   []string
		byName  = map[string]*MutatedHint{}
		reasons = map[string]map[string]*reasonCount{}
	)
	hint := func(name string) *MutatedHint {
		h := byName[name]
		if h == nil {
			h = &MutatedHint{Hint: name}
			byName[name] = h
			reasons[name] = map[string]*reasonCount{}
			order = append(order, name)
		}
		return h
	}
	note := func(name, reason string, calls, mutations int) {
		c := reasons[name][reason]
		if c == nil {
			c = &reasonCount{}
			reasons[name][reason] = c
		}
		c.calls += calls
		c.mutations += mutations
	}

	seenCalls := map[solver.HintID]int{}
	seenOutputs := map[solver.HintID]int{}
	for _, g := range groups {
		name := g.hint.name
		h := hint(name)
		outputs := g.calls * len(g.outputs)
		h.NbCalls += g.calls
		h.NbOutputs += outputs
		seenCalls[g.hint.id] += g.calls
		seenOutputs[g.hint.id] += outputs
		if g.inGnark() && !gnarkHints {
			note(name, NotCheckedGnarkHints, g.calls, 0)
			continue
		}
		t := &g.tally
		h.NbMutations += t.mutations
		h.NbTried += t.tried
		h.NbAccepted += t.accepted
		h.NbRejected += t.rejected
		h.NbUndecided += t.hintFailed + t.notMade
		h.NbPublicMutations += t.publicMutations
		h.NbPublicTried += t.publicTried
		h.NbPublicUndecided += t.publicUndecided
		h.NbFromConstraints += t.derived
		h.NbFromConstraintsTried += t.derivedTried
		h.NbConstraintsRefused += t.refused
		if t.tried > 0 {
			h.NbCallsTried += g.calls
		}
		h.NbOutputsTried += g.calls * len(t.outputs)
		switch n := len(g.outputs); {
		case n > maxPairOutputs:
			note(name, NotCheckedManyOutputs, g.calls, 0)
		case n >= 2:
			switch steps, more := g.pairSteps(); {
			case len(steps) == 0:
				note(name, NotCheckedNoStep, g.calls, 0)
			case more:
				note(name, NotCheckedManyInputs, g.calls, 0)
			}
		}
		if t.unread {
			note(name, NotCheckedNotRead, g.calls, 0)
		}
		if t.cut {
			note(name, NotCheckedManyConstraints, g.calls, 0)
		}
		if t.more {
			note(name, NotCheckedManyDirections, g.calls, 0)
		}
		if left := t.mutations - t.tried; left > 0 {
			note(name, NotCheckedMaxRuns, g.calls, left)
		}
		if t.hintFailed > 0 {
			note(name, NotCheckedHintFailed, g.calls, t.hintFailed)
		}
		if t.notMade > 0 {
			note(name, NotCheckedCallNotMade, g.calls, t.notMade)
		}
	}

	// The calls of the system that no wrapper saw, by the id they call.
	if sys != nil {
		made := map[solver.HintID]int{}
		madeOutputs := map[solver.HintID]int{}
		var ids []solver.HintID
		for _, c := range calls {
			if _, ok := made[c.id]; !ok {
				ids = append(ids, c.id)
			}
			made[c.id]++
			madeOutputs[c.id] += int(c.end - c.start)
		}
		for _, id := range ids {
			unseen := made[id] - seenCalls[id]
			if unseen <= 0 {
				continue
			}
			name := unseenName(sys, id)
			h := hint(name)
			h.NbCalls += unseen
			h.NbOutputs += madeOutputs[id] - seenOutputs[id]
			note(name, NotCheckedNotSeen, unseen, 0)
		}
	}

	sort.Strings(order)
	out := make([]MutatedHint, len(order))
	for i, name := range order {
		h := byName[name]
		h.NotChecked = []NotChecked{}
		for _, reason := range notCheckedOrder {
			if c := reasons[name][reason]; c != nil {
				h.NotChecked = append(h.NotChecked, NotChecked{Reason: reason, NbCalls: c.calls, NbMutations: c.mutations})
			}
		}
		out[i] = *h
	}
	return out
}

// unseenName names the hint of calls made by id without MutateHints seeing
// them: the function gnark has registered under the id, which is the one the
// solver ran, else the name the system records, else the id.
func unseenName(sys *constraint.System, id solver.HintID) string {
	if fn := solver.GetRegisteredHint(id); fn != nil {
		return solver.GetHintName(fn)
	}
	if name := sys.MHintsDependencies[id]; name != "" {
		return name
	}
	return strconv.FormatUint(uint64(id), 10)
}

// A MissingHintError is the error of MutateHints when the system calls a hint
// the solver has no function for: one that is neither registered with
// solver.RegisterHint nor given in MutateOptions.Hints. No witness solves the
// system until it has one.
type MissingHintError struct {
	// Hints are the names of those hints as the system records them, each
	// once, in the order the circuit first called them.
	Hints []string
}

func (e *MissingHintError) Error() string {
	noun := "hint"
	if len(e.Hints) > 1 {
		noun = "hints"
	}
	return fmt.Sprintf("gnarkspect: the solver has no function for %s %s: give it in MutateOptions.Hints, or register it with solver.RegisterHint", noun, quotedList(e.Hints))
}

// missingHint is in what the solver says when the system needs a hint it has
// no function for, on every release from v0.9.0 on: "solver missing hint(s):"
// with the names before it starts, in the order of a map, and "missing hint
// function" without a name should it come to calling one.
const missingHint = "missing hint"

// missingHints names the hints the system calls that are not among the
// functions MutateHints can put in the solver's place. The hints of gnark's
// own are left out: gnark registers those itself, some of them under an id
// that the function does not give away (see MutationReport.NbUnseen), and a
// hint the solver lacks is one of the circuit's.
func missingHints(cs Solvable, hints []wrappedHint) []string {
	sys := coreSystem(cs)
	if sys == nil {
		return nil
	}
	known := make(map[solver.HintID]bool, len(hints))
	for _, h := range hints {
		known[h.id] = true
	}
	var names []string
	for _, call := range hintCalls(sys, newMarker(0)) {
		if known[call.id] {
			continue
		}
		known[call.id] = true
		if name := sys.MHintsDependencies[call.id]; name != "" && !strings.HasPrefix(name, gnarkPackages) {
			names = append(names, name)
		}
	}
	return names
}

// A wrappedHint is a hint function MutateHints runs in place of the solver.
type wrappedHint struct {
	id   solver.HintID
	name string
	fn   solver.Hint
}

// wrappable lists the hint functions that can be put in the solver's place:
// the ones given, then the ones registered with gnark.
func wrappable(given []solver.Hint) []wrappedHint {
	var (
		hints []wrappedHint
		seen  = map[solver.HintID]bool{}
	)
	for _, list := range [][]solver.Hint{given, solver.GetRegisteredHints()} {
		for _, fn := range list {
			id := solver.GetHintID(fn)
			if seen[id] {
				continue
			}
			seen[id] = true
			hints = append(hints, wrappedHint{id: id, name: solver.GetHintName(fn), fn: fn})
		}
	}
	return hints
}

// A publicInput is one of the public inputs MutateOptions.Outputs named.
type publicInput struct {
	name  string
	index int      // its position in the public part of the witness
	value *big.Int // its value in the witness
}

// An outputSystem is what MutateHints needs from the system to move a public
// input: the names of the public inputs, to find the one named, and the
// field, to build a witness. The value frontend.Compile returns has both on
// every supported release.
type outputSystem interface {
	Field() *big.Int
	GetNbPublicVariables() int
	GetCommitments() constraint.Commitments
	VariableToString(vID int) string
}

// namedPublicInputs takes w apart and finds the public inputs that cs calls
// by the names given, each once. A name that is no public input is an error:
// a name mistyped would otherwise have nothing tried for it, and the report
// would say so only through the count of mutations.
func namedPublicInputs(cs Solvable, w witness.Witness, names []string) (*witnessValues, []publicInput, error) {
	sys, ok := cs.(outputSystem)
	if !ok {
		return nil, nil, fmt.Errorf("gnarkspect: %T does not name its public inputs, so none can be moved as an output", cs)
	}
	values, err := takeApart(w, sys.Field())
	if err != nil {
		return nil, nil, err
	}
	all := publicNames(sys)
	if len(all) != values.nbPublic {
		return nil, nil, fmt.Errorf("gnarkspect: the system has %d public inputs and the witness %d", len(all), values.nbPublic)
	}
	var publics []publicInput
next:
	for _, name := range names {
		for _, p := range publics {
			if p.name == name {
				continue next
			}
		}
		for i, public := range all {
			if public == name {
				publics = append(publics, publicInput{name: name, index: i, value: values.values[i]})
				continue next
			}
		}
		return nil, nil, fmt.Errorf("gnarkspect: no public input is named %q; the public inputs are %s", name, quotedList(all))
	}
	return values, publics, nil
}

// PublicInputs returns the names of the public inputs of cs, in the order a
// witness has their values. They are the names Analyze prints, and the ones
// MutateOptions.Outputs takes: a caller that has a name for some circuits and
// not for others can ask which circuits have it.
func PublicInputs(cs System) []string {
	return publicNames(cs)
}

// publicNames is PublicInputs for the part of a system that names its inputs.
func publicNames(sys interface {
	GetNbPublicVariables() int
	GetCommitments() constraint.Commitments
	VariableToString(vID int) string
}) []string {
	// The R1CS builder reserves wire 0 for the constant 1, which the witness
	// has no value for; see Analyze.
	nbPublic := sys.GetNbPublicVariables()
	first := 0
	if shapeOf(sys.GetCommitments()) == ShapeR1CS && nbPublic > 0 {
		first = 1
	}
	names := make([]string, 0, nbPublic-first)
	for wire := first; wire < nbPublic; wire++ {
		names = append(names, sys.VariableToString(wire))
	}
	return names
}

// A witnessValues is a witness taken apart into integers, so that one value
// can be replaced and a witness put back together. The vector a witness holds
// is of a type that depends on the field, and witness.Witness gives it back
// as an interface; what every element type has in common is a BigInt method.
type witnessValues struct {
	field    *big.Int
	nbPublic int
	values   []*big.Int // the public inputs, then the secret ones, as the witness orders them
}

func takeApart(w witness.Witness, field *big.Int) (*witnessValues, error) {
	all, err := elements(w.Vector())
	if err != nil {
		return nil, err
	}
	public, err := w.Public()
	if err != nil {
		return nil, fmt.Errorf("gnarkspect: reading the public part of the witness: %w", err)
	}
	publicValues, err := elements(public.Vector())
	if err != nil {
		return nil, err
	}
	if len(publicValues) > len(all) {
		return nil, fmt.Errorf("gnarkspect: the witness has %d values, %d of them public", len(all), len(publicValues))
	}
	return &witnessValues{field: field, nbPublic: len(publicValues), values: all}, nil
}

// elements reads a witness vector, a slice of field elements of whichever
// type the field calls for, as integers.
func elements(vector interface{}) ([]*big.Int, error) {
	v := reflect.ValueOf(vector)
	for v.Kind() == reflect.Ptr {
		v = v.Elem()
	}
	if v.Kind() != reflect.Slice {
		return nil, fmt.Errorf("gnarkspect: the witness holds a %T, not a slice of field elements", vector)
	}
	out := make([]*big.Int, v.Len())
	for i := range out {
		e, ok := v.Index(i).Addr().Interface().(interface{ BigInt(*big.Int) *big.Int })
		if !ok {
			return nil, fmt.Errorf("gnarkspect: the witness holds elements of type %s, which have no BigInt method", v.Type().Elem())
		}
		out[i] = e.BigInt(new(big.Int))
	}
	return out, nil
}

// with returns a witness with the value at index replaced by to and the rest
// as they are. The witness MutateHints was given is not touched.
func (v *witnessValues) with(index int, to *big.Int) (witness.Witness, error) {
	w, err := witness.New(v.field)
	if err != nil {
		return nil, err
	}
	ch := make(chan interface{}, len(v.values))
	for i, x := range v.values {
		if i == index {
			x = to
		}
		ch <- x
	}
	close(ch)
	if err := w.Fill(v.nbPublic, len(v.values)-v.nbPublic, ch); err != nil {
		return nil, err
	}
	return w, nil
}

// A hintGroup is the calls of one hint that were given the same inputs, which
// is as far as one call can be told from another.
type hintGroup struct {
	hint    *wrappedHint
	key     string
	field   *big.Int
	inputs  []*big.Int // reduced modulo field
	outputs []*big.Int // reduced modulo field
	calls   int
	order   int // position among the groups of the solve, as groups sorts them
	tally   groupTally
}

func (g *hintGroup) inGnark() bool {
	return strings.HasPrefix(g.hint.name, gnarkPackages)
}

// A mutation replaces some outputs of the calls in one group, and may move one
// public input of the witness along with them.
type mutation struct {
	group   *hintGroup
	outputs []int
	to      []*big.Int
	// public is the public input moved, or nil when the witness is kept as
	// it is, and publicTo the value it is moved to.
	public   *publicInput
	publicTo *big.Int
	// derived says that the mutation was made from the constraints and is not
	// one of the catalogue.
	derived bool
}

// add returns v + delta modulo the field of the group.
func (g *hintGroup) add(v, delta *big.Int) *big.Int {
	sum := new(big.Int).Add(v, delta)
	return sum.Mod(sum, g.field)
}

// singleMutations replaces each output in turn, by itself plus 1, itself minus
// 1, its negation, 0 and 1. A value that comes out the same as the output, or
// as an earlier one in that list, is left out.
func (g *hintGroup) singleMutations() []mutation {
	var (
		out      []mutation
		one      = big.NewInt(1)
		minusOne = big.NewInt(-1)
	)
	for i, v := range g.outputs {
		candidates := []*big.Int{
			g.add(v, one),
			g.add(v, minusOne),
			g.add(new(big.Int).Neg(v), new(big.Int)),
			new(big.Int),
			g.add(one, new(big.Int)),
		}
		tried := []*big.Int{v}
	next:
		for _, c := range candidates {
			for _, t := range tried {
				if c.Cmp(t) == 0 {
					continue next
				}
			}
			tried = append(tried, c)
			out = append(out, mutation{group: g, outputs: []int{i}, to: []*big.Int{c}})
		}
	}
	return out
}

// pairMutations moves one output by 1 and another by an input of the call the
// other way, for every ordered pair of outputs, the first few distinct inputs
// that are not zero, and both directions.
func (g *hintGroup) pairMutations() []mutation {
	if len(g.outputs) < 2 || len(g.outputs) > maxPairOutputs {
		return nil
	}
	steps, _ := g.pairSteps()
	var (
		out      []mutation
		one      = big.NewInt(1)
		minusOne = big.NewInt(-1)
	)
	for i := range g.outputs {
		for j := range g.outputs {
			if i == j {
				continue
			}
			for _, step := range steps {
				back := new(big.Int).Neg(step)
				out = append(out,
					mutation{group: g, outputs: []int{i, j}, to: []*big.Int{g.add(g.outputs[i], minusOne), g.add(g.outputs[j], step)}},
					mutation{group: g, outputs: []int{i, j}, to: []*big.Int{g.add(g.outputs[i], one), g.add(g.outputs[j], back)}},
				)
			}
		}
	}
	return out
}

// pairSteps returns what pairMutations moves an output by: the first few
// distinct inputs of the call that are not zero. more says that the call has
// other such inputs, which no pair is moved by.
func (g *hintGroup) pairSteps() (steps []*big.Int, more bool) {
	for _, in := range g.inputs {
		known := in.Sign() == 0
		for _, s := range steps {
			known = known || s.Cmp(in) == 0
		}
		if known {
			continue
		}
		if len(steps) == maxPairInputs {
			return steps, true
		}
		steps = append(steps, in)
	}
	return steps, false
}

// outputMutations returns, by kind, the mutations that move one of the public
// inputs named as outputs together with outputs of the group's calls:
//
//  0. one output replaced as singleMutations replaces it, and the public
//     input set to the same value, for a result that is the output itself;
//  1. a pair of pairMutations, with the public input moved by what one of the
//     two outputs is moved by, for a result that is either of them;
//  2. one output replaced as in 0, and the public input set to 0, 1, itself
//     plus 1 or itself minus 1, for a result computed from the output.
//
// A mutation an earlier kind already has is left out, and so is one that
// leaves the public input as it is, which singleMutations has tried.
func (g *hintGroup) outputMutations(publics []publicInput) [3][]mutation {
	var (
		out  [3][]mutation
		seen = map[string]bool{}
	)
	add := func(kind int, m mutation) {
		if m.publicTo.Cmp(m.public.value) == 0 {
			return
		}
		var key strings.Builder
		fmt.Fprintf(&key, "%v/%d/%s", m.outputs, m.public.index, m.publicTo.Text(16))
		for _, t := range m.to {
			key.WriteByte('/')
			key.WriteString(t.Text(16))
		}
		if seen[key.String()] {
			return
		}
		seen[key.String()] = true
		out[kind] = append(out[kind], m)
	}
	singles := g.singleMutations()
	pairs := g.pairMutations()
	for i := range publics {
		p := &publics[i]
		for _, s := range singles {
			add(0, mutation{group: g, outputs: s.outputs, to: s.to, public: p, publicTo: s.to[0]})
		}
		for _, pair := range pairs {
			for k, o := range pair.outputs {
				moved := new(big.Int).Sub(pair.to[k], g.outputs[o])
				add(1, mutation{group: g, outputs: pair.outputs, to: pair.to, public: p, publicTo: g.add(p.value, moved)})
			}
		}
		for _, c := range g.publicCandidates(p) {
			for _, s := range singles {
				add(2, mutation{group: g, outputs: s.outputs, to: s.to, public: p, publicTo: c})
			}
		}
	}
	return out
}

// publicCandidates lists the values a public input is moved to on its own
// account: 0, 1, itself plus 1 and itself minus 1, each once and none of them
// its value.
func (g *hintGroup) publicCandidates(p *publicInput) []*big.Int {
	var (
		out      []*big.Int
		one      = big.NewInt(1)
		minusOne = big.NewInt(-1)
		tried    = []*big.Int{p.value}
	)
next:
	for _, c := range []*big.Int{new(big.Int), g.add(one, new(big.Int)), g.add(p.value, one), g.add(p.value, minusOne)} {
		for _, t := range tried {
			if c.Cmp(t) == 0 {
				continue next
			}
		}
		tried = append(tried, c)
		out = append(out, c)
	}
	return out
}

// A solveRun is one solve of the system. Without a target it records the hint
// calls the solver makes. With one, it changes what the calls of the target's
// group return. The solver runs instructions on several goroutines.
type solveRun struct {
	target *mutation

	mu         sync.Mutex
	recorded   map[string]*hintGroup // without a target: the calls, by key
	applied    int                   // with a target: how many calls were changed
	hintFailed bool
}

// options puts a wrapper in the place of every hint function.
func (r *solveRun) options(hints []wrappedHint) []solver.Option {
	opts := make([]solver.Option, len(hints))
	for i := range hints {
		h := &hints[i]
		opts[i] = solver.OverrideHint(h.id, func(field *big.Int, inputs, outputs []*big.Int) (err error) {
			defer func() {
				if p := recover(); p != nil {
					err = fmt.Errorf("hint %s panicked: %v", h.name, p)
				}
				if err != nil {
					r.mu.Lock()
					r.hintFailed = true
					r.mu.Unlock()
				}
			}()
			// The key is taken before the call, in case the function writes
			// to its inputs.
			key := callKey(h.id, field, inputs, len(outputs))
			if err := h.fn(field, inputs, outputs); err != nil {
				return err
			}
			r.after(h, key, field, inputs, outputs)
			return nil
		})
	}
	return opts
}

// after is called with what a hint function returned, and either records the
// call or changes its outputs.
func (r *solveRun) after(h *wrappedHint, key string, field *big.Int, inputs, outputs []*big.Int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.target == nil {
		if r.recorded == nil {
			r.recorded = map[string]*hintGroup{}
		}
		g := r.recorded[key]
		if g == nil {
			g = &hintGroup{hint: h, key: key, field: new(big.Int).Set(field), inputs: reduced(inputs, field), outputs: reduced(outputs, field)}
			r.recorded[key] = g
		}
		g.calls++
		return
	}
	if r.target.group.key != key {
		return
	}
	for i, o := range r.target.outputs {
		outputs[o].Set(r.target.to[i])
	}
	r.applied++
}

// groups returns the recorded calls ordered by the name of the hint, then by
// the number of inputs, then by the inputs. The order the solver made them in
// is not the same from one solve to the next.
func (r *solveRun) groups() []*hintGroup {
	out := make([]*hintGroup, 0, len(r.recorded))
	for _, g := range r.recorded {
		out = append(out, g)
	}
	sort.Slice(out, func(a, b int) bool {
		x, y := out[a], out[b]
		if x.hint.name != y.hint.name {
			return x.hint.name < y.hint.name
		}
		if len(x.inputs) != len(y.inputs) {
			return len(x.inputs) < len(y.inputs)
		}
		for i := range x.inputs {
			if c := x.inputs[i].Cmp(y.inputs[i]); c != 0 {
				return c < 0
			}
		}
		return len(x.outputs) < len(y.outputs)
	})
	for i, g := range out {
		g.order = i
	}
	return out
}

// callKey names the calls that cannot be told apart: one hint, the same
// inputs, the same number of outputs.
func callKey(id solver.HintID, field *big.Int, inputs []*big.Int, nbOutputs int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%d/%d", id, nbOutputs)
	for _, in := range reduced(inputs, field) {
		b.WriteByte('/')
		b.WriteString(in.Text(16))
	}
	return b.String()
}

// reduced copies vs, each reduced modulo field.
func reduced(vs []*big.Int, field *big.Int) []*big.Int {
	out := make([]*big.Int, len(vs))
	for i, v := range vs {
		out[i] = new(big.Int).Mod(v, field)
	}
	return out
}

// findings folds the accepted mutations into what is reported: for each call,
// and for each public input moved with it or none, the first accepted mutation
// of each set of outputs. A pair is dropped when one of its two outputs was
// accepted alone, with the same public input moved or none, since it then says
// nothing more. A mutation made from the constraints is dropped when another
// kind had the same outputs accepted, in whatever order it names them.
func findings(accepted []mutation) []FreeHintOutput {
	type set struct {
		group   *hintGroup
		outputs string
		public  string // the name of the public input moved, or ""
	}
	name := func(outputs []int) string { return fmt.Sprint(outputs) }
	publicOf := func(m mutation) string {
		if m.public == nil {
			return ""
		}
		return m.public.name
	}

	alone := map[set]bool{}
	for _, m := range accepted {
		if len(m.outputs) == 1 {
			alone[set{m.group, name(m.outputs), publicOf(m)}] = true
		}
	}
	var (
		kept  []mutation
		seen  = map[set]bool{} // the outputs in the order the mutation has them
		moved = map[set]bool{} // the outputs in ascending order
	)
next:
	for _, m := range accepted {
		s := set{m.group, name(m.outputs), publicOf(m)}
		sorted := append([]int(nil), m.outputs...)
		sort.Ints(sorted)
		whole := set{m.group, name(sorted), publicOf(m)}
		if seen[s] || m.derived && moved[whole] {
			continue
		}
		if len(m.outputs) > 1 {
			for _, o := range m.outputs {
				if alone[set{m.group, name([]int{o}), s.public}] {
					continue next
				}
			}
		}
		seen[s], moved[whole] = true, true
		kept = append(kept, m)
	}
	// The mutations were tried kind by kind and not call by call: each output
	// alone for every call, then the pairs, then the ones that move a public
	// input, for the hints that are not gnark's own and then for gnark's, and
	// those made from the constraints last. Put what is about one call back
	// together, in the order of the calls.
	sort.SliceStable(kept, func(a, b int) bool {
		return kept[a].group.order < kept[b].group.order
	})

	out := make([]FreeHintOutput, len(kept))
	for i, m := range kept {
		from := make([]*big.Int, len(m.outputs))
		for j, o := range m.outputs {
			from[j] = m.group.outputs[o]
		}
		f := FreeHintOutput{
			Check:   CheckFreeHintOutput,
			Hint:    m.group.hint.name,
			Inputs:  m.group.inputs,
			Calls:   m.group.calls,
			Outputs: m.outputs,
			From:    from,
			To:      m.to,
			field:   m.group.field,
		}
		if m.public != nil {
			f.Check = CheckFreePublicOutput
			f.Public = m.public.name
			f.PublicFrom = m.public.value
			f.PublicTo = m.publicTo
		}
		out[i] = f
	}
	return out
}
