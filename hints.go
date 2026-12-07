package gnarkspect

import (
	"reflect"

	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/constraint/solver"
)

// coreSystem returns the constraint.System a compiled constraint system is
// built around, or nil if cs is not laid out that way.
//
// A hint is an instruction, and telling which instructions are hints takes two
// fields of that struct, Instructions and Blueprints. Both are exported, but no
// method of the compiled system returns them. Every system gnark compiles, for
// every curve, is a pointer to a struct that embeds constraint.System by value,
// so the embedded struct is looked up by its name, here and nowhere else. What
// is done with it afterwards is ordinary field access, which the compiler
// checks against each gnark release.
//
// The input check does not depend on this. A system it does not work for still
// gets its inputs checked; the report says that its hints were not.
func coreSystem(cs interface{}) *constraint.System {
	v := reflect.ValueOf(cs)
	for v.Kind() == reflect.Ptr || v.Kind() == reflect.Interface {
		if v.IsNil() {
			return nil
		}
		v = v.Elem()
	}
	if v.Kind() != reflect.Struct {
		return nil
	}
	f := v.FieldByName("System")
	if !f.IsValid() || !f.CanAddr() || !f.Addr().CanInterface() {
		return nil
	}
	sys, _ := f.Addr().Interface().(*constraint.System)
	return sys
}

// hintCall is one hint instruction: the function it calls and the wires that
// receive what the function returns.
type hintCall struct {
	id         solver.HintID
	start, end uint32 // the outputs are the wires [start, end)
}

// hintCalls walks the instructions of sys, records in m the wires every hint
// reads, and returns the hints in the order the circuit made them.
//
// Only instructions whose blueprint is a constraint.BlueprintHint are hints
// here, which is what api.Compiler().NewHint produces. gnark has other
// instructions the solver computes without a constraint of their own (lookup
// tables, and batch inversion from v0.15.0). Their outputs are not checked,
// and a wire that only they read does not count as read.
func hintCalls(sys *constraint.System, m *marker) []hintCall {
	var (
		calls []hintCall
		h     constraint.HintMapping
	)
	for i := range sys.Instructions {
		id := int(sys.Instructions[i].BlueprintID)
		if id >= len(sys.Blueprints) {
			continue
		}
		b, ok := sys.Blueprints[id].(constraint.BlueprintHint)
		if !ok {
			continue
		}
		b.DecompressHint(&h, sys.Instructions[i].Unpack(sys))
		for _, in := range h.Inputs {
			m.hintInput(in)
		}
		calls = append(calls, hintCall{id: h.HintID, start: h.OutputRange.Start, end: h.OutputRange.End})
	}
	return calls
}
