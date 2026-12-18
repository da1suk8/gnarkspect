# What it prints

One summary line, then one line for each unconstrained input, then the unused
hint outputs. The command prints the same lines under a `# ` line that names
the package and a `== ` line that names the circuit:

```
gnarkspect: gnark v0.14.0, R1CS, 3 constraints, 2 public and 4 secret inputs: 2 unconstrained; no hints
unconstrained-input: public input "Amount" (wire 2) appears in no constraint
unconstrained-input: secret input "Proof_Path_2" (wire 6) appears in no constraint
```

- The summary names the gnark the test binary was built against. For a circuit
  compiled in the test, that is the gnark that compiled it. Check that it is
  the version the module pins.
- Each finding says whether the input is public or secret, and gives the name
  gnark recorded for it: the path of the field in the circuit struct joined
  with underscores (`Proof.Path[2]` is `Proof_Path_2`), or the name in the
  field's `gnark:"..."` tag if it has one.
- On SparseR1CS, which PLONK proves, a line follows the inputs when one of
  them is public. It says what that finding means there, which is not what it
  means under Groth16. It is not a finding and is not counted:

  ```
  note: for a public input, a PLONK verifier accepts only the value the proof was made with, but the circuit relates that value to nothing
  ```

  `report.Note()` returns the line, and nothing when the report has none.

- The summary ends with the hints: `no hints`, or how many wires hints write
  to and how many of those nothing reads. `hints not checked` means the system
  is not laid out the way gnark lays one out, so its hints could not be read;
  the inputs were still checked.
- `, 1 allowed` after either count is a finding that was
  [accepted](command.md#accepting-a-finding). It is counted and not listed.
- A circuit with nothing to report prints the summary line alone.
- Inputs whose names differ only in an index share a line: the elements of an
  array, or one field of each element. The line gives their name with a `*`
  where the index is, and says how many they are:

  ```
  unconstrained-input: 3 secret inputs "Proof_Path_*" (first at wire 6) appear in no constraint
  ```

  The summary still counts inputs, not lines. Only an index that is not the
  same in all of them becomes a `*`: `"Rows_1_*"` is the second row, and says
  nothing about the first. The wire is that of the first input, and so is the
  place the command puts in front. An element of a name that is made of
  digits is taken to be an index, so the fields `Round_1` and `Round_2` share
  a line as well.

  A circuit that verifies another proof has such inputs by the hundred. One
  made with gnark's `std/recursion/plonk` (v0.14.0, a BN254 proof verified
  over BN254) has 1,440 unconstrained inputs under its verifying key, on 8
  lines. These are two of them:

  ```
  recplonk/rec.go:21: unconstrained-input: 8 secret inputs "VerifyingKey_Kzg_G2_*_P_X_A0_Limbs_*" (first at wire 101) appear in no constraint
  recplonk/rec.go:21: unconstrained-input: 352 secret inputs "VerifyingKey_Kzg_G2_*_Lines_1_*_R0_A0_Limbs_*" (first at wire 1173) appear in no constraint
  ```

  `-each` prints every finding on a line of its own; in a test, print each of
  `report.Findings`. `report.Lines()` returns the lines with the findings each
  is about. The error that `report.Err()` returns puts the same inputs
  together, as `Proof_Path_* (secret, 3 inputs, first at wire 6)`.
- The command starts the line of an input with the place the input is declared
  at, written the way a compiler writes one, so that an editor or a CI log
  leads there:

  ```
  circuit/merkle.go:9: unconstrained-input: secret input "Proof_Path_2" (wire 6) appears in no constraint
  ```

  The place is the line of the struct field, in a file named from the
  directory the command is run in. For a field of a struct inside the circuit
  it is the innermost field that is declared in a package of the run:
  `Proof_Path_2` is at `Path`, in the struct that `Proof` is. If that struct
  comes from another module, or from a package the run was not pointed at, it
  is at `Proof`, in the circuit's own struct. An input whose field was not
  found has its line without a place.
- Under the first line of a circuit that is about a hint, the command lists
  where the source passes that hint to `NewHint`:

  ```
  unused-hint-output: output 1 of hint "example.org/zkapp/circuit.divMod" is read by no constraint and no other hint (wire 4)
  note: hint "example.org/zkapp/circuit.divMod" is passed to NewHint at circuit/divide.go:21 and circuit/split.go:40; a compiled system does not record which call a finding is about, and it may be one that is not listed
  ```

  The line of the finding itself is as the library prints it, with no place
  in front: a compiled system has the name of the hint function and not where
  it was called from. The calls are looked up in the source of the packages
  of the run by that name: a call of a function or method whose own name
  starts with `NewHint`, with the hint function among its arguments, by its
  name or by `pkg.Name`. No types are checked.

  The list is of the calls the source shows, which need not be all there
  are. Not on it: a hint that is a method, a function literal or a generic
  function; a hint that reaches `NewHint` in a variable or a parameter; a
  call that comes after the function around it has declared a variable of
  the hint's name; a call in a package the run is not pointed at, which is
  where gnark calls its own hints. A call of anything else whose name starts
  with `NewHint` is on it. So the finding may be about a call that is not listed, also
  when one is, and a hint with no call found has no such line. The list is
  where to look. It is not part of the finding, of its key or of the exit
  status, and an allow file does not read it. The findings of
  [`-mutate`](hint-mutation.md#from-the-command) have the same line.
- A run of the command on more than one circuit ends with a line that counts
  them:

  ```
  gnarkspect: 6 circuits in 2 packages: 1 with unconstrained inputs, 0 with unused hint outputs, 1 could not be checked, 1 skipped
  ```

  A circuit that could not be checked is one with an `error:` line. The
  outputs of gnark's own hints and accepted findings are not counted here, and
  `, 1 skipped` is there only when a circuit was
  [left out](command.md#leaving-a-circuit-out).

What an unconstrained input means under each proof system is in
[checks.md](checks.md#what-an-unconstrained-input-means).

A circuit that drops a value it took from a hint prints this (`example/`, on
gnark v0.10.0):

```
gnarkspect: gnark v0.10.0, R1CS, 2 constraints, 2 public and 0 secret inputs: 0 unconstrained; 2 hint outputs: 1 unused
unused-hint-output: output 1 of hint "github.com/da1suk8/gnarkspect/example.divMod" is read by no constraint and no other hint (wire 4)
```

Outputs are numbered from 0 in the order the hint returns them. A hint called
many times would repeat the same line, so calls that leave the same outputs
unused share one line, which says how many calls there are and where the first
one is. `-each` prints a line for each output of each call.

The unused outputs of gnark's own hints are counted in the summary and not
listed, because nothing in the circuit can be changed about them. A product in
a non-native field (`emulated.Field.Mul`, on gnark v0.14.0) prints one line:

```
gnarkspect: gnark v0.14.0, R1CS, 390 constraints, 0 public and 12 secret inputs: 0 unconstrained; 332 hint outputs: 0 unused, 4 unused in gnark's own hints
```

`-gnark-hints` lists them as well; in a test, print `report.Verbose()`. This
line is from ECDSA verification:

```
unused-hint-output: outputs 1, 2, 3, 4 of hint "github.com/consensys/gnark/std/math/emulated.mulHint" are read by no constraint and no other hint in 8 calls (first at wire 1639)
```

With `-mutate`, a circuit the module gives a witness for has more lines under
these: one for each witness, which starts with `gnarkspect: witness 1 of 2:`,
and under it the lines of what solving the circuit with other values found.
The last line of the report then counts those circuits too. They are in
[hint-mutation.md](hint-mutation.md#from-the-command).
