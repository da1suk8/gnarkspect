# gnarkspect

[![test](https://github.com/da1suk8/gnarkspect/actions/workflows/test.yml/badge.svg)](https://github.com/da1suk8/gnarkspect/actions/workflows/test.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/da1suk8/gnarkspect.svg)](https://pkg.go.dev/github.com/da1suk8/gnarkspect)

A static analyzer for [gnark](https://github.com/Consensys-Incorporated/gnark) constraint
systems. It walks a compiled constraint system and reports declared inputs that
appear in no constraint, and hint outputs that nothing reads.

gnark calls `CheckUnconstrainedWires()` after every compile and ships an option
to bypass it, but from v0.9.0 on the implementation is empty:

```go
// constraint/core.go
func (system *System) CheckUnconstrainedWires() error {
	// TODO @gbotrel
	return nil
}
```

**Status: early.** `gnarkspect.Analyze` runs two checks, on both R1CS (Groth16)
and SparseR1CS (PLONK):

- **Unconstrained inputs.** Declared inputs, public or secret, that appear in
  no constraint. For a public input under Groth16 this is a soundness defect:
  the verifier accepts any value for it. Under PLONK the verifier accepts only
  the value the proof was made with, but the circuit relates that value to
  nothing.
- **Unused hint outputs.** Values a hint computed that no constraint and no
  other hint reads. This is not a soundness defect in itself, but it is usually
  a constraint somebody meant to write.

It works on circuits in any Go module that pins gnark v0.9.0 to v0.16.5; the
circuit is compiled by that module's own gnark.

The input check is proposed upstream in
[Consensys-Incorporated/gnark#1827](https://github.com/Consensys-Incorporated/gnark/pull/1827),
a pull request that is not merged yet. gnarkspect follows its rules and is
stricter in one place, described under
[What counts as constrained](docs/checks.md#what-counts-as-constrained). Apart
from findings that come from that rule, an unconstrained input reported here is
a circuit that patch would refuse to compile. For hint outputs that patch logs
a warning with a count; gnarkspect says which hint and which output.

## Checking a circuit in another module

There are two ways, and both compile the circuit with the gnark its module
pins:

- [One command](#with-one-command), which changes nothing in the module. Use it
  for a first look, and to keep the check running in CI.
- [A test file](docs/test-file.md) kept in the module. Use it for a circuit
  the command does not compile the way the project does: with compile options,
  build tags, or a compile function of the project's own.

### With one command

```bash
cd /path/to/their/module                   # the directory that holds their go.mod

go run github.com/da1suk8/gnarkspect/cmd/gnarkspect@latest
```

The command goes through every package below the current directory. In each,
it finds the types that have a `Define(frontend.API) error` method, compiles
each from its zero value, and prints a report for it. A package without such a
type is passed over. The method is found as well when it is written with a
name the package has declared for the interface, as `Define(api API) error`
is after `type API = frontend.API`.

```
# example.org/zkapp/circuit
== Transfer
gnarkspect: gnark v0.14.0, R1CS, 3 constraints, 2 public and 4 secret inputs: 2 unconstrained; no hints
circuit/transfer.go:12: unconstrained-input: public input "Amount" (wire 2) appears in no constraint
circuit/merkle.go:9: unconstrained-input: secret input "Proof_Path_2" (wire 6) appears in no constraint
gnarkspect: no circuit was checked for free hint outputs or free public outputs: no-mutate (the run has no -mutate)
gnarkspect: a circuit without a finding is not shown to be sound; what each check has shown: https://github.com/da1suk8/gnarkspect/blob/main/docs/checks.md#what-no-finding-says
```

`#` names the package and `==` the circuit. The lines under them are described
in [What it prints](docs/report.md); the line of an input starts with the file
and the line the input is declared at, and a `note:` line under a finding
about a hint lists where the source calls the hint. The last two lines are
about the run: [what no circuit was checked for](docs/report.md#checks-that-did-not-run),
and that a circuit without a finding is not thereby sound. To check less than the
whole module, name the packages, as for `go test`: `./circuit`, `./zk/...`.
The report of such a run is of those packages alone. So that it is not read
as one about the whole module, it counts the types with a `Define` method
that the other packages declare and names the first of them, in `note:`
lines after the last package:
[Packages the run was not given](docs/report.md#packages-the-run-was-not-given).
With `-json`, the document lists every one, as
[`not_in_run`](docs/command.md#packages-the-run-was-not-given).

Not every type with a `Define` method has a zero value the command can
compile: one whose `Define` is written in a `_test.go` file is not looked for,
and a generic one has no type arguments. The report has nothing about the
circuits of such a type, so the run names the types themselves, in `note:`
lines after the last package: where each is declared, and what to write to
have it checked. They are in
[Types that were passed over](docs/report.md#types-that-were-passed-over).
One of them is a type declared in an external test package, the test files
that say `package circuit_test`: a `GnarkspectCircuits` function declared in
that package gives its circuits, and the report has them under a `#` line of
their own,
[`# example.org/zkapp/circuit_test [example.org/zkapp/circuit.test]`](docs/command.md#circuits-of-an-external-test-package).
A type that is not there to be checked, one that a test wraps a gadget in,
is said to be so by a `passed over` line in the `-allow` file, and is then
[no longer named](docs/command.md#a-type-that-is-not-there-to-be-checked).

Nothing in the module is written to: not `go.mod`, not `go.sum`, and no file is
added. The command writes the test file of [docs/test-file.md](docs/test-file.md)
into a temporary directory and has the go command read it from there, together
with a copy of `go.mod` that has gnarkspect in it (`go test -overlay -modfile`).
It stops if adding gnarkspect would move the module's gnark.

The exit status is 0 when no input is unconstrained, 1 when one is, and 2 when
a circuit could not be checked, a package
[did not load](docs/command.md#a-package-that-does-not-load) or the `-allow`
file has an entry that matches nothing. `go run` turns every failure into 1; install the command to get the
status itself, and a shorter line to type:

```bash
go install github.com/da1suk8/gnarkspect/cmd/gnarkspect@latest
```

```bash
gnarkspect
```

The rest of the command is in [docs/command.md](docs/command.md):

- [When the zero value is not the circuit](docs/command.md#when-the-zero-value-is-not-the-circuit).
  A circuit with a slice of inputs has to be sized first, and the command
  reports an empty slice as an error instead of a report on the wrong circuit.
  `-circuit` names a circuit for one run, and a `GnarkspectCircuits` function
  in the package says once how its circuits are made. A circuit declared in
  an external test package (`package circuit_test`) has
  [`-external-circuit` and a function of its own](docs/command.md#circuits-of-an-external-test-package).
- [Flags](docs/command.md#flags): the builder, the curve, and how much is
  printed.
- [Accepting a finding](docs/command.md#accepting-a-finding),
  [leaving a circuit out](docs/command.md#leaving-a-circuit-out) and
  [saying that a type is not there to be checked](docs/command.md#a-type-that-is-not-there-to-be-checked),
  with a file named by `-allow`.
- [JSON output](docs/command.md#json-output), for a program to read. It says
  of every circuit [which checks ran](docs/command.md#which-checks-ran) on
  it, and why one did not, and which types with a `Define` method are in the
  [packages the run was not given](docs/command.md#packages-the-run-was-not-given).
- [Comparing two runs](docs/command.md#comparing-two-runs): what changed
  between two documents of `-json`, what is worse and what is better, for
  a pull request against its base.

### In CI

One step of a GitHub Actions job, after the steps that check out the module
and set up Go:

```yaml
      - name: gnarkspect
        run: go run github.com/da1suk8/gnarkspect/cmd/gnarkspect@v0.23.0 -allow gnarkspect.allow
```

- Name a release, not `@latest`. A release that reports more would otherwise
  fail the job on a day the circuits did not change.
- The step fails when an input is unconstrained, when a circuit could not be
  checked or a package did not load, and when the allow file has an entry
  that matches nothing. `go run`
  exits with 1 for all of them, and the report in the log says which it was. For
  the exit status itself, 1 or 2, install the command in the step and run it:

  ```yaml
        run: |
          go install github.com/da1suk8/gnarkspect/cmd/gnarkspect@v0.23.0
          gnarkspect -allow gnarkspect.allow
  ```

- `gnarkspect.allow` is a file of the repository: the findings that are
  [accepted](docs/command.md#accepting-a-finding), the circuits that are
  [left out](docs/command.md#leaving-a-circuit-out) and the types that are
  [not there to be checked](docs/command.md#a-type-that-is-not-there-to-be-checked).
  Leave `-allow` out as long as there are none.
- For a module that is not at the root of the repository, give the step a
  `working-directory`. The file names in the report start from there.

On a pull request, the report says what was checked and found on the pull
request, not what changed from its base: that a check which ran on the base
does not run now, that a circuit is no longer checked, that `-mutate` goes
less far in a hint, or that a finding is gone. `-compare` says what
changed, from two documents of `-json`: one of the base, and one of the
pull request. It is in the command from release v0.19.0 on. A step of the
same job, after the step `gnarkspect` in either of the forms above; it
installs the command for itself:

```yaml
      - name: gnarkspect, against the base
        if: github.event_name == 'pull_request'
        env:
          BASE: ${{ github.event.pull_request.base.sha }}
        run: |
          go install github.com/da1suk8/gnarkspect/cmd/gnarkspect@v0.23.0
          gnarkspect -json -allow gnarkspect.allow > "$RUNNER_TEMP/new.json" || true
          git fetch --depth=1 origin "$BASE"
          git worktree add --detach "$RUNNER_TEMP/base" "$BASE"
          (cd "$RUNNER_TEMP/base" && gnarkspect -json -allow gnarkspect.allow > "$RUNNER_TEMP/old.json") || true
          gnarkspect -compare "$RUNNER_TEMP/old.json" "$RUNNER_TEMP/new.json"
```

- The step fails when something is worse on the pull request than on its
  base: a finding that is new, a check that ran less, a circuit or a
  witness that is gone, a hint that `-mutate` went less far in, or an exit
  status of 2 that the run of the base did not have. Each is a line that
  starts with `worse: `. What is better, and what is neither, has a line
  too, and does not fail the step. A part of the documents that cannot be
  compared fails it, with a line that starts with `not-comparable: `; two
  documents of one release from v0.18.0 on have none. The words are in
  [Comparing two runs](docs/command.md#comparing-two-runs).
- When the run of the base already ends with 2, a new reason for 2 on the
  pull request has no line of its own: a package that no longer loads is
  seen only in the circuits it had, which are gone, and an allow entry
  that matches nothing is not seen. The step `gnarkspect` itself fails on
  both.
- `|| true` keeps the step going when a run has findings: the comparison is
  what fails it. A run that ends before it has a document to print leaves
  an empty file, and the comparison fails on that file and says so.
- Give the two runs the same flags. Each reads the allow file of its own
  checkout. For a module that is not at the root, `cd` into the same
  directory under `$RUNNER_TEMP/base`.

## What it does not check

Both checks are structural. They ask whether anything mentions a wire, not
whether the constraints that mention it pin it to one value. A circuit with
nothing to report can still be under-constrained: a remainder that is not held
below the divisor, or a comparison whose operands are not range-checked, is
not found.

The library has a prototype that goes after that one case at a time,
`MutateHints`: it solves the system with a witness, replaces what one hint
call returned, and reports a replacement that every constraint accepts. The
command runs it with `-mutate`, on the circuits a module gives a witness for.
[docs/hint-mutation.md](docs/hint-mutation.md) has how to run it, and what it
was measured to find and not to find.

What each check leaves out is in [docs/checks.md](docs/checks.md), and what
the command does not do yet in
[docs/command.md](docs/command.md#what-the-command-does-not-do-yet).

A report without a finding does not say that a circuit is sound.
[What no finding says](docs/checks.md#what-no-finding-says) has what each
check has shown when it ran and found nothing. For the circuits it has a
summary line for, the report says
[what was not checked for](docs/report.md#checks-that-did-not-run), once for
the run or under the circuit, and with `-json` every circuit says
[which checks ran](docs/command.md#which-checks-ran) on it, and why one did
not: `-mutate` was not given, the package has no witness for the circuit,
the hint calls the run saw are all of gnark's own hints. With `-mutate` the
document also says for each witness,
[hint by hint](docs/hint-mutation.md#how-far-it-went-in-each-hint), how far
the replacements went, what they left out, and why.

## Documentation

- [docs/command.md](docs/command.md) — the command: circuits that have to be
  set up, flags, accepted findings, JSON output, comparing two runs.
- [docs/test-file.md](docs/test-file.md) — the same check as a test file kept
  in the module, and the library calls it makes.
- [docs/report.md](docs/report.md) — what the report prints, line by line.
- [docs/checks.md](docs/checks.md) — what a finding means, what counts as
  constrained, and when a hint output counts as read.
- [docs/hint-mutation.md](docs/hint-mutation.md) — `MutateHints`, a prototype
  the command runs with `-mutate`: how to run it, what it finds, and what it
  misses.
- [docs/motivation.md](docs/motivation.md) — why this project exists.
- [docs/gnark-constraint-api.md](docs/gnark-constraint-api.md) — notes on the
  gnark API the implementation is built on.
- [docs/gnark-versions.md](docs/gnark-versions.md) — what differs between gnark
  releases and how gnarkspect stays compatible with all of them.

## Supported gnark versions

| gnark | |
|---|---|
| v0.9.0 – v0.16.5 | Supported. Every release tag in the range is tested. |
| after v0.16.5 | Not released yet. gnark's `master` is tested once a week. A gnark that makes the input check itself, as [Consensys-Incorporated/gnark#1827](https://github.com/Consensys-Incorporated/gnark/pull/1827) does, was tried from that branch: the command still prints its report, because it compiles with `frontend.IgnoreUnconstrainedInputs()`. |
| v0.8.x | Not supported. gnark's own check is still implemented there: compile without `frontend.IgnoreUnconstrainedInputs()` and `frontend.Compile` fails on an input that appears in no constraint. Its rules are not the same as gnarkspect's in every case. |

Details, and why `go.mod` pins the oldest of these rather than the newest, are
in [docs/gnark-versions.md](docs/gnark-versions.md).

## Development

```bash
go test ./...                      # against the gnark in go.mod, the oldest supported
scripts/test-gnark-versions.sh     # the same tests and the command against every supported gnark, plus example/
go run ./internal/comparerelease   # each call the last release's tests of the command make, answered by it and by this checkout
go run ./internal/pr/evidence      # the "Evidence" and "Existing tests" sections of a pull request's description
go run ./internal/pr/merge         # who merges a pull request: its author, or the owner and why
```

CI runs the first two on every push, with one job for each gnark release. A
second workflow runs the version script against gnark's `master` once a week
(`scripts/test-gnark-versions.sh master`), so that a change there shows before
it is in a release. The third is run by whoever writes or judges a change;
its package comment says what it compares and what it does not. The fourth
runs the checks on the last commit and prints what a pull request pastes:
each command with its exit status and closing lines, every hunk of an
existing test that changed, and last, before the comment that ends the
block, the line ``Who merges, as `go run ./internal/pr/merge` says of this
commit: `` with what the fifth prints, `author may merge`,
`author may merge if they ask for no less: ` and what to read, or `owner: `
and the reasons. The workflow
`merge` publishes that line as the status `who merges` of the commit.
`CLAUDE.md` says what each of them is for.

## License

Apache-2.0. See [LICENSE](LICENSE).
