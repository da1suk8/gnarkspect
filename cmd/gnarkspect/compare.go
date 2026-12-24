package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"os"
	"sort"
	"strings"
)

// What changed between two runs.
//
// gnarkspect -compare old.json new.json reads two documents that earlier
// runs printed with -json, and says what changed from the old one to the
// new one: each change with a word for what it is and a verdict, worse,
// better or neither, or not-comparable for a part that one of the documents
// does not have or that this release cannot read. It runs no check.
// docs/command.md has the words and when each is said, and docs/report.md
// the lines of the text.
//
// A thing is compared by what names it in both documents: a circuit by its
// package and its name, a check by its id, a finding by its key, a witness
// by its number, a hint by its name and a reason by its word. Wires, places
// in the source and values are not compared: they move with every edit.

// The verdict of a change.
const (
	verdictWorse         = "worse"
	verdictBetter        = "better"
	verdictNeither       = "neither"
	verdictNotComparable = "not-comparable"
)

// What changed. docs/command.md says when each is said, and with which
// verdict.
const (
	changeExitStatus      = "exit-status"
	changeGoneCircuit     = "gone-circuit"
	changeNewCircuit      = "new-circuit"
	changeCheckLess       = "check-ran-less"
	changeCheckMore       = "check-ran-more"
	changeCheckReason     = "check-reason"
	changeNewFinding      = "new-finding"
	changeGoneFinding     = "gone-finding"
	changeFindingAllowed  = "finding-allowed"
	changeFindingNotAllow = "finding-not-allowed"
	changeGoneWitness     = "gone-witness"
	changeNewWitness      = "new-witness"
	changeHintLess        = "hint-checked-less"
	changeHintMore        = "hint-checked-more"
	changeNewHint         = "new-hint"
	changeGoneHint        = "gone-hint"

	// The parts that are not comparable, which are the change of an entry
	// whose verdict is verdictNotComparable.
	partChecks = "checks"
	partHints  = "hints"
)

// What a document is read as: the fields that docs/command.md lists under
// "What -compare refuses", and no other. A list that a release before the
// one that added it does not have is read as a pointer, nil when it is not
// there.
type (
	cmpDocument struct {
		ExitStatus *int          `json:"exit_status"`
		Packages   *[]cmpPackage `json:"packages"`
		PassedOver []cmpPassed   `json:"passed_over"`
	}

	cmpPassed struct {
		Package string `json:"package"`
		Type    string `json:"type"`
		Reason  string `json:"reason"`
	}

	cmpPackage struct {
		Package  string       `json:"package"`
		Circuits []cmpCircuit `json:"circuits"`
	}

	cmpCircuit struct {
		Circuit   string       `json:"circuit"`
		Checks    *[]jsonCheck `json:"checks"`
		Findings  []cmpFinding `json:"findings"`
		Mutations []cmpWitness `json:"mutations"`
	}

	cmpWitness struct {
		Witness  int          `json:"witness"`
		Error    string       `json:"error"`
		Hints    *[]cmpHint   `json:"hints"`
		Findings []cmpFinding `json:"findings"`
	}

	cmpHint struct {
		Hint       string            `json:"hint"`
		Calls      int               `json:"calls"`
		Mutations  int               `json:"mutations"`
		NotChecked *[]jsonNotChecked `json:"not_checked"`
	}

	cmpFinding struct {
		Check   string `json:"check"`
		Key     string `json:"key"`
		Allowed bool   `json:"allowed"`
		InGnark bool   `json:"in_gnark"`
	}
)

// The difference as -json prints it.
type (
	jsonComparison struct {
		ExitStatus int           `json:"exit_status"`
		Summary    jsonCmpCounts `json:"summary"`
		Changes    []jsonChange  `json:"changes"`
	}

	jsonCmpCounts struct {
		Worse         int `json:"worse"`
		Better        int `json:"better"`
		Neither       int `json:"neither"`
		NotComparable int `json:"not_comparable"`
	}

	// jsonChange is one change. The fields that name what changed are
	// there when the change is about such a thing. Old and New say what each
	// document has of it, as docs/command.md lists them, and are not there
	// where it lists nothing.
	jsonChange struct {
		Verdict string `json:"verdict"`
		Change  string `json:"change"`
		Package string `json:"package,omitempty"`
		Circuit string `json:"circuit,omitempty"`
		Check   string `json:"check,omitempty"`
		Key     string `json:"key,omitempty"`
		Witness *int   `json:"witness,omitempty"`
		Hint    string `json:"hint,omitempty"`
		Reason  string `json:"reason,omitempty"`
		// MissingIn is of a part that is not comparable because a document
		// does not have it: "old", "new" or "both".
		MissingIn string `json:"missing_in,omitempty"`
		Old       any    `json:"old,omitempty"`
		New       any    `json:"new,omitempty"`
	}

	// What Old and New hold, by the change.
	cmpExitSide struct {
		ExitStatus int `json:"exit_status"`
	}
	cmpCheckSide struct {
		Status string `json:"status"`
		Reason string `json:"reason,omitempty"`
	}
	cmpCircuitSide struct {
		// PassedOver is the reason the document gives for passing over a
		// type of the circuit's name in its package.
		PassedOver string `json:"passed_over,omitempty"`
	}
	cmpFindingSide struct {
		Allowed bool `json:"allowed"`
		InGnark bool `json:"in_gnark,omitempty"`
	}
	cmpWitnessSide struct {
		Error string `json:"error"`
	}
	cmpReasonSide struct {
		Calls         int `json:"calls"`
		HintCalls     int `json:"hint_calls"`
		Mutations     int `json:"mutations"`
		HintMutations int `json:"hint_mutations"`
	}
	cmpHintSide struct {
		Calls      int              `json:"calls"`
		Mutations  int              `json:"mutations"`
		NotChecked []jsonNotChecked `json:"not_checked"`
	}
)

// compareFiles reads the two documents and prints what changed, as text or
// with asJSON as a JSON document. The exit status is 2 when a part is not
// comparable, else 1 when something is worse, else 0. An error is a
// document that could not be read, and nothing is printed.
func compareFiles(oldFile, newFile string, asJSON bool, stdout io.Writer) (int, error) {
	old, err := readDocument(oldFile)
	if err != nil {
		return 0, err
	}
	cur, err := readDocument(newFile)
	if err != nil {
		return 0, err
	}
	changes := compareDocuments(old, cur)
	var n jsonCmpCounts
	for _, c := range changes {
		switch c.Verdict {
		case verdictWorse:
			n.Worse++
		case verdictBetter:
			n.Better++
		case verdictNeither:
			n.Neither++
		case verdictNotComparable:
			n.NotComparable++
		}
	}
	code := exitClean
	switch {
	case n.NotComparable > 0:
		code = exitError
	case n.Worse > 0:
		code = exitFindings
	}
	if asJSON {
		doc := jsonComparison{ExitStatus: code, Summary: n, Changes: changes}
		if doc.Changes == nil {
			doc.Changes = []jsonChange{}
		}
		enc := json.NewEncoder(stdout)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "\t")
		return code, enc.Encode(doc)
	}
	for _, c := range changes {
		fmt.Fprintln(stdout, c.line())
	}
	fmt.Fprintf(stdout, "gnarkspect: %d worse, %d better, %d neither, %d not comparable\n", n.Worse, n.Better, n.Neither, n.NotComparable)
	return code, nil
}

// readDocument reads a document of -json, and refuses the shapes that
// docs/command.md lists under "What -compare refuses", one test each in
// TestCompareRefuses. It is one when it has exit_status and packages; names
// no circuit of a package, check of a circuit, witness of a circuit, hint of
// a witness or reason of a hint twice; each package, circuit, check, hint
// and reason of not_checked has its name; each of its findings has a key and
// a check, which releases before v0.5.0 did not print; and each hint has
// not_checked, which every release that prints hints prints.
func readDocument(file string) (*cmpDocument, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, fmt.Errorf("-compare: %v", err)
	}
	if len(bytes.TrimSpace(data)) == 0 {
		// What a run leaves when it ends before it prints its document.
		return nil, fmt.Errorf("-compare: %s is not a document of gnarkspect -json: it is empty", file)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	var d cmpDocument
	if err := dec.Decode(&d); err != nil {
		var typed *json.UnmarshalTypeError
		if errors.As(err, &typed) && typed.Field != "" {
			return nil, fmt.Errorf("-compare: %s is not a document of gnarkspect -json: its %s is a JSON %s", file, typed.Field, typed.Value)
		}
		return nil, fmt.Errorf("-compare: %s is not a document of gnarkspect -json: %v", file, err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("-compare: %s is not a document of gnarkspect -json: something follows its JSON object", file)
	}
	if d.ExitStatus == nil || d.Packages == nil {
		return nil, fmt.Errorf("-compare: %s is not a document of gnarkspect -json: it has no exit_status or no packages", file)
	}
	seen := map[circuitID]bool{}
	for _, p := range *d.Packages {
		if p.Package == "" {
			return nil, fmt.Errorf("-compare: %s is not a document of gnarkspect -json: a package has no name", file)
		}
		for _, c := range p.Circuits {
			if c.Circuit == "" {
				return nil, fmt.Errorf("-compare: %s is not a document of gnarkspect -json: a circuit of %s has no name", file, p.Package)
			}
			id := circuitID{p.Package, c.Circuit}
			if seen[id] {
				return nil, fmt.Errorf("-compare: %s has circuit %s in %s twice", file, c.Circuit, p.Package)
			}
			seen[id] = true
			if c.Checks != nil {
				checks := map[string]bool{}
				for _, e := range *c.Checks {
					if e.Check == "" {
						return nil, fmt.Errorf("-compare: %s is not a document of gnarkspect -json: a check of %s in %s has no name", file, c.Circuit, p.Package)
					}
					if checks[e.Check] {
						return nil, fmt.Errorf("-compare: %s has check %s of %s in %s twice", file, e.Check, c.Circuit, p.Package)
					}
					checks[e.Check] = true
				}
			}
			findings := c.Findings
			for _, w := range c.Mutations {
				findings = append(findings[:len(findings):len(findings)], w.Findings...)
			}
			for _, f := range findings {
				if f.Key == "" {
					return nil, fmt.Errorf("-compare: %s is not a document of gnarkspect -json: a finding of %s in %s has no key", file, c.Circuit, p.Package)
				}
				if f.Check == "" {
					return nil, fmt.Errorf("-compare: %s is not a document of gnarkspect -json: finding %s of %s in %s has no check", file, f.Key, c.Circuit, p.Package)
				}
			}
			witnesses := map[int]bool{}
			for _, w := range c.Mutations {
				if witnesses[w.Witness] {
					return nil, fmt.Errorf("-compare: %s has witness %d of %s in %s twice", file, w.Witness, c.Circuit, p.Package)
				}
				witnesses[w.Witness] = true
				hints := map[string]bool{}
				if w.Hints == nil {
					continue
				}
				for _, h := range *w.Hints {
					if h.Hint == "" {
						return nil, fmt.Errorf("-compare: %s is not a document of gnarkspect -json: a hint under witness %d of %s in %s has no name", file, w.Witness, c.Circuit, p.Package)
					}
					if hints[h.Hint] {
						return nil, fmt.Errorf("-compare: %s has hint %s twice under witness %d of %s in %s", file, h.Hint, w.Witness, c.Circuit, p.Package)
					}
					hints[h.Hint] = true
					if h.NotChecked == nil {
						return nil, fmt.Errorf("-compare: %s is not a document of gnarkspect -json: hint %s under witness %d of %s in %s has no not_checked", file, h.Hint, w.Witness, c.Circuit, p.Package)
					}
					reasons := map[string]bool{}
					for _, r := range *h.NotChecked {
						if r.Reason == "" {
							return nil, fmt.Errorf("-compare: %s is not a document of gnarkspect -json: a reason in not_checked of hint %s under witness %d of %s in %s has no name", file, h.Hint, w.Witness, c.Circuit, p.Package)
						}
						if reasons[r.Reason] {
							return nil, fmt.Errorf("-compare: %s has reason %s twice in not_checked of hint %s under witness %d of %s in %s", file, r.Reason, h.Hint, w.Witness, c.Circuit, p.Package)
						}
						reasons[r.Reason] = true
					}
				}
			}
		}
	}
	return &d, nil
}

// circuitID names a circuit: its package and its name.
type circuitID struct{ pkg, circuit string }

// circuits returns the circuits of the document by what names them, and
// the names in order.
func (d *cmpDocument) circuits() (map[circuitID]*cmpCircuit, []circuitID) {
	byID := map[circuitID]*cmpCircuit{}
	var ids []circuitID
	for _, p := range *d.Packages {
		for i := range p.Circuits {
			id := circuitID{p.Package, p.Circuits[i].Circuit}
			byID[id] = &p.Circuits[i]
			ids = append(ids, id)
		}
	}
	return byID, ids
}

// passedOver returns the reason the document gives for passing over a type
// of that name in that package, or "".
func (d *cmpDocument) passedOver(id circuitID) string {
	for _, t := range d.PassedOver {
		if t.Package == id.pkg && t.Type == id.circuit {
			return t.Reason
		}
	}
	// A circuit of an external test package is in the package the report
	// names as externalPath says, and a type of it that is passed over is
	// listed under the package it tests.
	for _, t := range d.PassedOver {
		if t.Reason == passedExternalTest && externalPath(t.Package) == id.pkg && t.Type == id.circuit {
			return t.Reason
		}
	}
	return ""
}

// compareDocuments returns what changed from old to cur, in a fixed order:
// the exit status, then circuit by circuit in the order of their packages'
// names and their own.
func compareDocuments(old, cur *cmpDocument) []jsonChange {
	var out []jsonChange
	// The exit status is said when one run could not check what it was
	// asked to and the other could. The findings that make a 1 are said one
	// by one below. A status that is not one of the three is not
	// comparable, even when both documents have it.
	known := func(status int) bool {
		return status == exitClean || status == exitFindings || status == exitError
	}
	switch o, n := *old.ExitStatus, *cur.ExitStatus; {
	case !known(o) || !known(n):
		out = append(out, jsonChange{Verdict: verdictNotComparable, Change: changeExitStatus, Old: cmpExitSide{o}, New: cmpExitSide{n}})
	case o != n && (o == exitError || n == exitError):
		v := verdictWorse
		if o == exitError {
			v = verdictBetter
		}
		out = append(out, jsonChange{Verdict: v, Change: changeExitStatus, Old: cmpExitSide{o}, New: cmpExitSide{n}})
	}
	olds, oldIDs := old.circuits()
	curs, curIDs := cur.circuits()
	ids := append([]circuitID{}, oldIDs...)
	for _, id := range curIDs {
		if olds[id] == nil {
			ids = append(ids, id)
		}
	}
	sort.SliceStable(ids, func(i, j int) bool {
		if ids[i].pkg != ids[j].pkg {
			return ids[i].pkg < ids[j].pkg
		}
		return ids[i].circuit < ids[j].circuit
	})
	for _, id := range ids {
		o, n := olds[id], curs[id]
		at := jsonChange{Package: id.pkg, Circuit: id.circuit}
		switch {
		case n == nil:
			c := at
			c.Verdict, c.Change = verdictWorse, changeGoneCircuit
			if r := cur.passedOver(id); r != "" {
				c.New = cmpCircuitSide{PassedOver: r}
			}
			out = append(out, c)
			continue
		case o == nil:
			c := at
			c.Verdict, c.Change = verdictNeither, changeNewCircuit
			if r := old.passedOver(id); r != "" {
				c.Old = cmpCircuitSide{PassedOver: r}
			}
			out = append(out, c)
		}
		out = append(out, compareCircuit(at, o, n)...)
	}
	return out
}

// compareCircuit returns what changed in a circuit that the new document
// has: its checks, its findings, and what -mutate did with each witness.
// old is nil for a circuit the old document does not have: its findings
// are all new, and there is nothing to compare the rest with.
func compareCircuit(at jsonChange, old, cur *cmpCircuit) []jsonChange {
	if old == nil {
		return compareFindings(at, &cmpCircuit{}, cur)
	}
	out := compareChecks(at, old, cur)
	out = append(out, compareFindings(at, old, cur)...)
	return append(out, compareWitnesses(at, old.Mutations, cur.Mutations)...)
}

// The status of a check, from the most of it that ran.
var statusRank = map[string]int{statusRan: 2, statusInPart: 1, statusNotRun: 0}

// compareChecks compares the checks of a circuit both documents have: those
// of the old document in its order, then those only the new one has, then
// those that a finding of the circuit names and neither has. A check is not
// comparable, even when both documents say the same of it, when one of them
// does not have it, when its status is a word this release does not know,
// or when a document says it did not run and has a finding of it: lookedFor
// cannot say of such a check whether a finding of the old document was
// looked for, and no other line would say why the finding is gone.
func compareChecks(at jsonChange, old, cur *cmpCircuit) []jsonChange {
	notComparable := func(check, missing string) jsonChange {
		c := at
		c.Verdict, c.Change, c.Check, c.MissingIn = verdictNotComparable, partChecks, check, missing
		return c
	}
	switch {
	case old.Checks == nil && cur.Checks == nil:
		return []jsonChange{notComparable("", "both")}
	case old.Checks == nil:
		return []jsonChange{notComparable("", "old")}
	case cur.Checks == nil:
		return []jsonChange{notComparable("", "new")}
	}
	var ids []string
	olds := map[string]jsonCheck{}
	for _, e := range *old.Checks {
		olds[e.Check] = e
		ids = append(ids, e.Check)
	}
	curs := map[string]jsonCheck{}
	for _, e := range *cur.Checks {
		if _, ok := olds[e.Check]; !ok {
			ids = append(ids, e.Check)
		}
		curs[e.Check] = e
	}
	// The checks the findings of each document name.
	checksOf := func(c *cmpCircuit) map[string]bool {
		named := map[string]bool{}
		byKey, keys := c.findings()
		for _, key := range keys {
			named[byKey[key].check] = true
		}
		return named
	}
	oldNamed, curNamed := checksOf(old), checksOf(cur)
	var named []string
	for _, of := range []map[string]bool{oldNamed, curNamed} {
		for check := range of {
			_, inOld := olds[check]
			_, inNew := curs[check]
			if !inOld && !inNew && !contains(named, check) {
				named = append(named, check)
			}
		}
	}
	sort.Strings(named)
	ids = append(ids, named...)
	var out []jsonChange
	for _, id := range ids {
		o, inOld := olds[id]
		n, inNew := curs[id]
		switch {
		case !inOld && !inNew:
			out = append(out, notComparable(id, "both"))
			continue
		case !inOld:
			out = append(out, notComparable(id, "old"))
			continue
		case !inNew:
			out = append(out, notComparable(id, "new"))
			continue
		}
		c := at
		c.Check, c.Old, c.New = id, o.side(), n.side()
		ro, okOld := statusRank[o.Status]
		rn, okNew := statusRank[n.Status]
		switch {
		case !okOld || !okNew,
			o.Status == statusNotRun && oldNamed[id],
			n.Status == statusNotRun && curNamed[id]:
			c.Verdict, c.Change = verdictNotComparable, partChecks
		case o == n:
			continue
		case rn < ro:
			c.Verdict, c.Change = verdictWorse, changeCheckLess
		case rn > ro:
			c.Verdict, c.Change = verdictBetter, changeCheckMore
		default:
			c.Verdict, c.Change = verdictNeither, changeCheckReason
		}
		out = append(out, c)
	}
	return out
}

func contains(list []string, s string) bool {
	for _, e := range list {
		if e == s {
			return true
		}
	}
	return false
}

// side is a check as Old or New has it: without its id, which the change
// has.
func (e jsonCheck) side() cmpCheckSide { return cmpCheckSide{Status: e.Status, Reason: e.Reason} }

// keyed is what a document says of the findings of a circuit that have one
// key: all of them, those of the checks of the system and those -mutate
// found with every witness.
type keyed struct {
	check string
	// counts says that one of them is counted by the last line of the
	// report: it is not accepted, and it is not about a hint of gnark's own,
	// unless it is a free public output.
	counts  bool
	allowed bool // every one of them is accepted
	inGnark bool
	// witnesses are the witnesses -mutate found it with.
	witnesses map[int]bool
}

func (k *keyed) side() cmpFindingSide { return cmpFindingSide{Allowed: k.allowed, InGnark: k.inGnark} }

// findings returns what the circuit has of each key, and the keys in order.
func (c *cmpCircuit) findings() (map[string]*keyed, []string) {
	byKey := map[string]*keyed{}
	var keys []string
	add := func(f cmpFinding, witness int, mutated bool) {
		k := byKey[f.Key]
		if k == nil {
			k = &keyed{check: f.Check, allowed: true, witnesses: map[int]bool{}}
			byKey[f.Key] = k
			keys = append(keys, f.Key)
		}
		k.counts = k.counts || (!f.Allowed && (!f.InGnark || f.Check == checkFreePublic))
		k.allowed = k.allowed && f.Allowed
		k.inGnark = k.inGnark || f.InGnark
		if mutated {
			k.witnesses[witness] = true
		}
	}
	for _, f := range c.Findings {
		add(f, 0, false)
	}
	for _, w := range c.Mutations {
		if w.Error != "" {
			continue
		}
		for _, f := range w.Findings {
			add(f, w.Witness, true)
		}
	}
	sort.Strings(keys)
	return byKey, keys
}

// compareFindings compares the findings of a circuit by their keys. A
// finding the new document has and the old does not is new; one the old
// has and the new does not is gone, but only where the new document looked
// for it: see lookedFor.
func compareFindings(at jsonChange, old, cur *cmpCircuit) []jsonChange {
	olds, oldKeys := old.findings()
	curs, curKeys := cur.findings()
	keys := append([]string{}, oldKeys...)
	for _, k := range curKeys {
		if olds[k] == nil {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	var out []jsonChange
	for _, key := range keys {
		o, n := olds[key], curs[key]
		c := at
		c.Key = key
		switch {
		case o == nil:
			c.Check, c.Change, c.New = n.check, changeNewFinding, n.side()
			c.Verdict = verdictNeither
			if n.counts {
				c.Verdict = verdictWorse
			}
		case n == nil:
			if !lookedFor(o, cur) {
				continue
			}
			c.Check, c.Change, c.Old = o.check, changeGoneFinding, o.side()
			c.Verdict = verdictNeither
			if o.counts {
				c.Verdict = verdictBetter
			}
		case o.allowed == n.allowed:
			continue
		case n.allowed:
			c.Check, c.Change, c.Verdict, c.Old, c.New = n.check, changeFindingAllowed, verdictNeither, o.side(), n.side()
		default:
			c.Check, c.Change, c.Verdict, c.Old, c.New = n.check, changeFindingNotAllow, verdictNeither, o.side(), n.side()
		}
		out = append(out, c)
	}
	return out
}

// lookedFor says whether the new document looked for a finding of the old
// one: the circuit has the finding's check, and it ran there or ran in
// part; and for a finding of -mutate, each witness it was found with in
// the old document could be used in the new.
func lookedFor(old *keyed, cur *cmpCircuit) bool {
	if cur.Checks == nil {
		return false
	}
	ran := false
	for _, e := range *cur.Checks {
		if e.Check == old.check {
			ran = e.Status == statusRan || e.Status == statusInPart
		}
	}
	if !ran {
		return false
	}
	used := map[int]bool{}
	for _, w := range cur.Mutations {
		if w.Error == "" {
			used[w.Witness] = true
		}
	}
	for w := range old.witnesses {
		if !used[w] {
			return false
		}
	}
	return true
}

// compareWitnesses compares what -mutate did with the witnesses of a
// circuit both documents have. A witness is one that could be used, and
// the hints of one that both documents could use are compared.
func compareWitnesses(at jsonChange, old, cur []cmpWitness) []jsonChange {
	byNumber := func(list []cmpWitness) (map[int]*cmpWitness, []int) {
		m := map[int]*cmpWitness{}
		var order []int
		for i := range list {
			m[list[i].Witness] = &list[i]
			order = append(order, list[i].Witness)
		}
		return m, order
	}
	olds, oldOrder := byNumber(old)
	curs, curOrder := byNumber(cur)
	numbers := append([]int{}, oldOrder...)
	for _, w := range curOrder {
		if olds[w] == nil {
			numbers = append(numbers, w)
		}
	}
	sort.Ints(numbers)
	usable := func(w *cmpWitness) bool { return w != nil && w.Error == "" }
	errorOf := func(w *cmpWitness) any {
		if w == nil {
			return nil
		}
		return cmpWitnessSide{Error: w.Error}
	}
	var out []jsonChange
	for _, number := range numbers {
		number := number // a variable of its own, which c points to
		o, n := olds[number], curs[number]
		c := at
		c.Witness = &number
		switch {
		case usable(o) && !usable(n):
			c.Verdict, c.Change, c.New = verdictWorse, changeGoneWitness, errorOf(n)
			out = append(out, c)
		case !usable(o) && usable(n):
			c.Verdict, c.Change, c.Old = verdictBetter, changeNewWitness, errorOf(o)
			out = append(out, c)
		case usable(o) && usable(n):
			out = append(out, compareHints(c, o.Hints, n.Hints)...)
		}
	}
	return out
}

// compareHints compares, hint by hint, how far -mutate went in the calls
// of a witness that both documents could use. A reason of not_checked is
// compared by the part of the hint it holds for: its calls out of the
// hint's calls, and its mutations out of the hint's mutations.
func compareHints(at jsonChange, old, cur *[]cmpHint) []jsonChange {
	notComparable := func(missing string) []jsonChange {
		c := at
		c.Verdict, c.Change, c.MissingIn = verdictNotComparable, partHints, missing
		return []jsonChange{c}
	}
	switch {
	case old == nil && cur == nil:
		return notComparable("both")
	case old == nil:
		return notComparable("old")
	case cur == nil:
		return notComparable("new")
	}
	olds := map[string]*cmpHint{}
	for i := range *old {
		olds[(*old)[i].Hint] = &(*old)[i]
	}
	curs := map[string]*cmpHint{}
	for i := range *cur {
		curs[(*cur)[i].Hint] = &(*cur)[i]
	}
	var names []string
	for name := range olds {
		names = append(names, name)
	}
	for name := range curs {
		if olds[name] == nil {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	var out []jsonChange
	for _, name := range names {
		o, n := olds[name], curs[name]
		c := at
		c.Hint = name
		switch {
		case o == nil:
			c.Verdict, c.Change, c.New = verdictNeither, changeNewHint, n.side()
			out = append(out, c)
		case n == nil:
			c.Verdict, c.Change, c.Old = verdictNeither, changeGoneHint, o.side()
			out = append(out, c)
		default:
			out = append(out, compareReasons(c, o, n)...)
		}
	}
	return out
}

func (h *cmpHint) side() cmpHintSide {
	s := cmpHintSide{Calls: h.Calls, Mutations: h.Mutations, NotChecked: *h.NotChecked}
	if s.NotChecked == nil {
		s.NotChecked = []jsonNotChecked{}
	}
	return s
}

// compareReasons compares the reasons of not_checked of one hint. A reason
// one document does not have holds there for no call and no mutation. It
// is worse when it holds for a larger part of the hint's calls or of its
// mutations, and better when for neither a larger part and for one a
// smaller. It is not comparable when, in either document, it holds for
// fewer than none or for more than the hint has, even when both documents
// have the same numbers: there is no part to compare.
func compareReasons(at jsonChange, old, cur *cmpHint) []jsonChange {
	var reasons []string
	olds := map[string]jsonNotChecked{}
	for _, r := range *old.NotChecked {
		olds[r.Reason] = r
		reasons = append(reasons, r.Reason)
	}
	curs := map[string]jsonNotChecked{}
	for _, r := range *cur.NotChecked {
		if _, ok := olds[r.Reason]; !ok {
			reasons = append(reasons, r.Reason)
		}
		curs[r.Reason] = r
	}
	var out []jsonChange
	for _, reason := range reasons {
		o := cmpReasonSide{Calls: olds[reason].Calls, HintCalls: old.Calls, Mutations: olds[reason].Mutations, HintMutations: old.Mutations}
		n := cmpReasonSide{Calls: curs[reason].Calls, HintCalls: cur.Calls, Mutations: curs[reason].Mutations, HintMutations: cur.Mutations}
		c := at
		c.Reason, c.Old, c.New = reason, o, n
		if !o.whole() || !n.whole() {
			c.Verdict, c.Change = verdictNotComparable, partHints
			out = append(out, c)
			continue
		}
		calls := compareParts(o.Calls, o.HintCalls, n.Calls, n.HintCalls)
		mutations := compareParts(o.Mutations, o.HintMutations, n.Mutations, n.HintMutations)
		switch {
		case calls > 0 || mutations > 0:
			c.Verdict, c.Change = verdictWorse, changeHintLess
		case calls < 0 || mutations < 0:
			c.Verdict, c.Change = verdictBetter, changeHintMore
		default:
			continue
		}
		out = append(out, c)
	}
	return out
}

// compareParts compares the part a of b with the part c of d, none of
// them below 0: 1 when the second is larger, -1 when it is smaller, 0 when
// they are the same. A part of nothing is none. The products are taken in
// 128 bits, so that no count a document can hold makes them wrap.
func compareParts(a, b, c, d int) int {
	if b == 0 {
		a, b = 0, 1
	}
	if d == 0 {
		c, d = 0, 1
	}
	xHi, xLo := bits.Mul64(uint64(a), uint64(d))
	yHi, yLo := bits.Mul64(uint64(c), uint64(b))
	switch {
	case yHi > xHi || yHi == xHi && yLo > xLo:
		return 1
	case yHi < xHi || yHi == xHi && yLo < xLo:
		return -1
	}
	return 0
}

// line is the change as the text has it: the verdict, the change, where it
// is, and what each document has.
func (c jsonChange) line() string {
	parts := []string{c.Verdict, c.Change}
	if c.Circuit != "" || c.Package != "" {
		parts = append(parts, c.Circuit+" in "+c.Package)
	}
	if c.Witness != nil {
		parts = append(parts, fmt.Sprintf("witness %d", *c.Witness))
	}
	if c.Hint != "" {
		parts = append(parts, "hint "+c.Hint)
	}
	if c.Check != "" && c.Key == "" {
		parts = append(parts, c.Check)
	}
	if c.Key != "" {
		parts = append(parts, c.Key)
	}
	if c.Reason != "" {
		parts = append(parts, c.Reason)
	}
	if what := c.said(); what != "" {
		parts = append(parts, what)
	}
	return strings.Join(parts, ": ")
}

// said is what the line says after the names: what each document has.
func (c jsonChange) said() string {
	if c.MissingIn != "" {
		part := c.Change
		if c.Check != "" {
			part = "such check"
		}
		if c.MissingIn == "both" {
			return "neither document has " + part
		}
		return "the " + c.MissingIn + " document has no " + part
	}
	both := func(o, n string) string { return "old " + o + ", new " + n }
	switch o := c.Old.(type) {
	case cmpExitSide:
		return both(fmt.Sprint(o.ExitStatus), fmt.Sprint(c.New.(cmpExitSide).ExitStatus))
	case cmpCheckSide:
		return both(o.said(), c.New.(cmpCheckSide).said())
	case cmpReasonSide:
		return both(o.said(), c.New.(cmpReasonSide).said())
	}
	var side any
	var doc string
	switch {
	case c.New != nil:
		side, doc = c.New, "new"
	case c.Old != nil:
		side, doc = c.Old, "old"
	}
	switch s := side.(type) {
	case cmpCircuitSide:
		return fmt.Sprintf("the %s document passes over a type of this name: %s", doc, s.PassedOver)
	case cmpWitnessSide:
		return fmt.Sprintf("could not be used in the %s run", doc)
	case cmpHintSide:
		if len(s.NotChecked) == 0 {
			return ""
		}
		var words []string
		for _, r := range s.NotChecked {
			words = append(words, r.Reason)
		}
		return "not checked: " + strings.Join(words, ", ")
	case cmpFindingSide:
		if c.Change != changeNewFinding && c.Change != changeGoneFinding {
			return ""
		}
		switch {
		case s.Allowed:
			return "allowed"
		case s.InGnark && c.Check != checkFreePublic:
			return "of gnark's own hint"
		}
	case nil:
		switch c.Change {
		case changeGoneWitness:
			return "not in the new document"
		case changeNewWitness:
			return "not in the old document"
		}
	}
	return ""
}

func (e cmpCheckSide) said() string {
	status := e.Status
	if status == "" {
		status = "no status"
	}
	if e.Reason == "" {
		return status
	}
	return status + " (" + e.Reason + ")"
}

// whole says that the reason holds for a part of its hint: for none of its
// calls and mutations or more, and for all of them or fewer.
func (r cmpReasonSide) whole() bool {
	return r.Calls >= 0 && r.Calls <= r.HintCalls && r.Mutations >= 0 && r.Mutations <= r.HintMutations
}

func (r cmpReasonSide) said() string {
	return fmt.Sprintf("%d of %d calls and %d of %d mutations", r.Calls, r.HintCalls, r.Mutations, r.HintMutations)
}
