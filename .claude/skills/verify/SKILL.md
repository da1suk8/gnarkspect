---
name: verify
description: Run gnarkspect's checks and show evidence that a change works. Use before committing any change to the library, the command, the example, the scripts or the docs' examples, and when asked whether the repository is in a releasable state.
---

# verify

A change is verified by running the checks below on the working tree, in this
order, and quoting what they printed. CI (`.github/workflows/test.yml`) runs
them on every pull request and on every push to `main`, all but the
comparison with the last release, which no CI job runs. A branch that has no
pull request yet has no CI run.

## Launch

Go 1.25 or newer on the host (`go version`). Nothing to start. The version
script downloads other gnark releases the first time it runs, and a newer Go
toolchain for the releases that need one; later runs use the module cache. It
fails with `GOTOOLCHAIN=local`. CI sets `GOTOOLCHAIN=auto`, which is also the
go command's default.

## Doctor

```bash
git status --short && go version && go build ./...
```

A working tree with changes that are not part of the task is said so before
anything is run: the checks judge the tree, not the diff.

## Drive

| Check | Command | Time | Run it when |
|---|---|---|---|
| format | `test -z "$(gofmt -l . \| grep -v '^\.claude/')"` | under 1 s | always |
| vet | `go vet ./... && (cd example && go vet ./...)` | 3 s | always |
| tests | `go test ./...` | 80 to 100 s | always |
| one other gnark | `scripts/test-gnark-versions.sh v0.16.0` | 30 s once the module cache has that release | the library, the command or `example/` changed |
| every supported gnark | `scripts/test-gnark-versions.sh` | long; CI runs it as one job for each release | before a release, or when the change touches how a constraint system is read |
| against the last release | `scripts/compare-with-release.sh` | about 3 min once the module cache has the two gnark releases it uses | the library, the command, `example/` or `internal/circuits/` changed: before asking for the verifier, and before a release |

The times are those of a machine that runs nothing else. Checks that run side
by side slow each other, the checks of other sessions included: `go test ./...`
has taken 200 to 370 s next to one other session's checks, and 611 s, ending
in the go command's 10-minute limit, next to several comparisons with the
last release.

The format check leaves out `.claude/`, where other sessions keep their
worktrees: `gofmt -l .` reads them and `go vet` and `go test` do not. CI runs
`gofmt -l .` on a checkout that has none.

A line `ok ... (cached)` from `go test` counts: the go command prints it only
when the same files passed before.

`go test ./...` covers the gnark that `go.mod` pins, the oldest supported one,
and says nothing about newer ones. The version script is what does: for each
release it builds a throwaway module on that gnark, runs the suite there, then
runs `cmd/gnarkspect` on the circuits of `example/` (plain, `-each`, with its
own report as the allow list, `-json`, and `-mutate`).

To see the command as a user does, run it on `example/`:

```bash
cd example && go run github.com/da1suk8/gnarkspect/cmd/gnarkspect -lib .. ./...
```

Its last line is `exit status 1`: `example/` has findings on purpose. Read
that line and not `$?`. `go run` exits with 1 for every failure of the
program it ran, so the shell sees 1 for status 2 (could not check) as well.

`scripts/compare-with-release.sh` builds the command twice, from the newest
tag and from the working tree, and runs both with the same arguments on the
same circuits: a fixed list of invocations, on the gnark `go.mod` pins and on
the newest supported one. For each invocation it prints one line with the two
exit statuses, the keys of the findings and how many lines are gone and new.
It exits with 0 when nothing the release did has changed, with 1 when an exit
status differs, a key was added or removed or a line of the release is gone,
and with 2 when it could not compare. Lines that are only new do not fail it;
they are listed, and reading them is still to be done. Its list has, for each
invocation, the exit status that invocation is there to get. After a change
to `example/` or `internal/circuits/` an invocation may no longer get it from
either build, or the packages the script writes may no longer compile: the
script then exits with 2 and names what does not fit, and its packages or its
list are changed in the same pull request, which says so. A tag or a commit as
its argument is what it compares with in place of the newest tag:
`scripts/compare-with-release.sh "$(git merge-base main HEAD)"` shows what a
branch alone changed when `main` has changes that no tag has. CI does not run
it. Its header says what it does not compare; the short of it is everything
outside its list, and whether the output is right.

A status 1 from it is not by itself a mistake, and not something to make go
away by changing the script: a `fix` changes what the release did on purpose.
Every line that starts with `DIFFERS` goes in the pull request, with why. One
that shows another exit status or another key is a breaking change (`CLAUDE.md`,
"What must not change").

A change to what the command prints is checked against `docs/command.md` and
`docs/report.md` by reading both: the docs quote the output.

If `CLAUDE.local.md` is present, run the checks it names as well.

## Before asking for the verifier

A verifier pass starts from nothing, and every finding costs another pass.
The inputs below are the ones passes have broken changes with most often: 19
of the 45 findings that were not about the wording of rules, up to December
2026, were the change run on one of them. Try the ones that fit the
change, on throwaway files outside the repository, after the comparison with
the last release of the table above. What an input shows is
fixed, or said in the docs, before the verifier is asked; the pull request
names the inputs that were tried under "Evidence".

A change to which packages and types the command reads, names or leaves out:

- a package whose test file does not compile, and one whose test file does
  not parse;
- a package with nothing to check: its only types with a `Define` method are
  in test files, or it has only an external test package;
- a test file behind a build constraint;
- a generic type, and a generic type that another package's
  `GnarkspectCircuits` returns, also when that other package fails;
- a type declared inside a function under the name of a type of the package;
- a `Define` declared on a type alias, reached through an embedded type, or
  with its receiver in brackets (`func (c *(T)) Define`); a file that imports
  "C"; a file that dot-imports the package of `API`;
- a `GnarkspectCircuits` that panics;
- two packages that fail in one run: is the order of what is printed fixed?
- a name in the checked package that the generated test also uses (`result`,
  `err`, `circuits`), and two calls on one source line.

A new or changed script:

- stopped in the middle by `SIGINT`, `SIGTERM` and `SIGQUIT`: what is left
  running, and what is left on disk;
- `TMPDIR` with a space in it, and `TMPDIR` inside the repository;
- `GOFLAGS=-trimpath` in the environment;
- a file added to a directory the script copies by name.

The list holds what was found, not what can be found: 21 of those 45 findings
needed an input or a reading that no list has, and the verifier still tries
its own. An input that a verifier finds a second time is added here.

A commit that answers a finding is tried the same way before the verifier is
asked again, on the input of the finding and on the inputs next to it: of the
36 findings that second and later passes made, 18 were in what the commits
since the pass before had added or changed, and 6 of those were a case that a
fix had left of the defect it was for.

## Evidence

| Claim | Evidence |
|---|---|
| "the change works" | the last lines of `go test ./...` (`ok` for each package) and of the version script, with the versions that were run |
| "nothing else changed" | `git diff --stat`, and for output changes the before and after of the command on `example/` |
| "it works on every supported gnark" | the version script without arguments, or the CI run of the pull request's last commit (`gh pr checks <number>`) |
| "the docs match" | the lines of the doc that quote the changed output |
| "no key and no exit status changed" | the first two lines and the last line of `scripts/compare-with-release.sh`, and every line of it that does not start with `same`. It is evidence for the invocations of its list, on the two gnark releases it ran on, and for nothing else |

Not evidence: a build that succeeds, a test that was not run, a check
described from memory.

A private check's result is reported as counts only. Names of projects,
files and findings from it are never written in this repository, its commit
messages or its pull requests.

## Cleanup

The version script removes its throwaway modules, and so does the comparison
with the last release. `git status --short` at the end shows only the files
of the change.
