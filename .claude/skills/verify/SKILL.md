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
| tests | `go test ./...` | 2 to 3 min | always |
| one other gnark | `scripts/test-gnark-versions.sh v0.16.0` | 30 s once the module cache has that release | the library, the command or `example/` changed |
| every supported gnark | `scripts/test-gnark-versions.sh` | long; CI runs it as one job for each release | before a release, or when the change touches how a constraint system is read |
| against the last release | `go run ./internal/comparerelease` | about 4 min | the library or the command changed: before asking for the verifier, and before a release |

The time of `go test ./...` is that of the machine these sessions share, with
other sessions working: 119 to 168 s on 21 December 2026, nearly all of it
the tests of `cmd/gnarkspect` that run the command, one after another. In the
`check` job of CI that package took 59 to 88 s. The other times are those of a
machine that runs nothing else. Checks that run side by side slow each other:
`go test ./...` has taken 200 to 370 s next to one other session's checks,
and 142 s, within the range above, next to `go run ./internal/comparerelease`.
The go command stops the tests of a package after 10 minutes; on a machine
that busy, that failure says nothing about the change.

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

`go run ./internal/comparerelease` runs the tests of `cmd/gnarkspect` of the
newest tag `vX.Y.Z` reachable from `HEAD`, in a copy of that tag, and has each call
they make to the command answered twice: by the release, as its tests
expect, and right after by the command built from the working tree, in the
same directory with the same arguments and environment. It prints each call
whose exit status, stdout or stderr differ, byte for byte, or after which
the working tree's command left a file or directory under the call's
directory added, removed or changed, then
`N of M calls the same, made by K tests of <tag>`. It exits with 0 when every
call is the same, with 1 when one differs and with 2 when it could not
compare. `go run` turns every failure into 1, so read the line
`exit status 2` it prints. A tag or a commit as its argument replaces the
newest tag: `go run ./internal/comparerelease "$(git merge-base main HEAD)"`
shows what a branch alone changed when `main` has changes that no tag has.

It covers the calls those tests make, and nothing else. A rule of the
command that no test calls is not compared; that is a missing test in
`cmd/gnarkspect`, and the test is added there. A difference is not by itself
a mistake: a `fix` changes what the release did on purpose. Every `DIFFERS`
block goes in the pull request, with why. One that shows another exit status
or another key is a breaking change (`CLAUDE.md`, "What must not change").

A change to what the command prints is checked against `docs/command.md` and
`docs/report.md` by reading both: the docs quote the output.

If `CLAUDE.local.md` is present, run the checks it names as well.

## The block of a pull request

```bash
go run ./internal/pr/evidence
```

For the commit that is checked out, this runs the build of "Doctor" and the
first four rows of the table, one after the other, and prints the "Evidence"
and "Existing tests" sections of the pull request's description: the commit
and its tree, the base, `git diff --stat`, each command with its exit status,
how long it took and its closing lines (without the go command's lines
about what it downloaded), what was not run, and every hunk of the diff of
a test on the base or of what one runs on, read as text whatever an
attribute of git says.
The fourth row is left out, and named as not run, when every file the
branch changes ends in `.md` or is under `docs/`, `.claude/` or `.github/`.
The program's exit status is 0 when every command passed, 1 when one did
not, and 2 when no block could be printed; `go run` prints `exit status 2`
for the last and itself exits with 1.

The commands do not run on the working files. The program checks the commit
out in a directory of its own and runs them there, so that they read the
files of the commit and nothing else: not a file git ignores, nor one it was
told to skip. That directory is a worktree of the repository under the
user's cache directory, one for each checkout, kept from run to run and
listed by `git worktree list`. The commands are not given the variables
named `GNARKSPECT_` that the tests and scripts read, such as
`GNARKSPECT_WANT_GNARK`, which skips the tests that do not hold for another
gnark; only those of `scripts/in-turn.pl` are passed on. No block is printed
when something is not committed, when `GOFLAGS` is not empty, when the
settings of the repository change a file on its way out of git (a filter, a
conversion of line ends), when a link of the commit leads out of that
directory, or when a file of the commit changed in that directory while the
commands ran.

When the base has `scripts/in-turn.pl`, the program starts `go test ./...`
and the version script through the base's copy of it, so that they wait
while the checks of other sessions on the machine leave no room for them.
The commit's copy is never run: a branch that adds or changes the script
runs its checks as its base would. The block then gives for each how long it
ran and how long it waited for its turn, and quotes none of the lines the
script prints while it waits.

With `GNARKSPECT_PRIVATE_CHECK` set to the command `CLAUDE.local.md` names,
it runs that as well. Of what that command prints, the block has numbers,
whether the lines ran now or are a reused answer, and when the reused run
finished. For a pull request the command is the one `CLAUDE.local.md` gives
for judging a change, whatever files the branch changes: the author's block
and the verifier's then hold the same counts.
`-base <branch>` names a base other than `origin/main`.

The description gets the block as printed. No line of it is typed, edited
or left out, and it is printed again after every push. What the description
says elsewhere about these commands (an exit status, a count, a line one of
them printed) is in the block. `-against <file>` prints the block and
compares it with the one in a description saved to that file
(`gh pr view <number> --json body -q .body`), leaving out how long a
command and a package's tests took, how long a command waited for its turn
and, on the line of the private check as
the program writes it, whether it ran now and whether a line of it was
weak. The section of existing tests is compared as it is. The file is read
before the commands run; its exit status is 1 also when the two differ.

## Before asking for the verifier

A verifier pass starts from nothing, and every finding costs another pass.
The inputs below are the ones passes have broken changes with most often: 19
of the 45 findings that were not about the wording of rules, up to December
2026, were the change run on one of them. Try the ones that fit the
change, on throwaway files outside the repository, after the comparison with
the last release (`go run ./internal/comparerelease`, in the table above).
What an input shows is
fixed, or said in the docs, before the verifier is asked; the pull request
names the inputs that were tried, and what each showed, under a heading of
its own after the block of `go run ./internal/pr/evidence`, to which no line
is added.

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
| "the command answers the release's tests as the release did" | the last line of `go run ./internal/comparerelease` and every block above it. It is evidence for the calls the tests of that tag make, and for nothing else |

Not evidence: a build that succeeds, a test that was not run, a check
described from memory.

A private check's result is reported as counts only. Names of projects,
files and findings from it are never written in this repository, its commit
messages or its pull requests.

## Cleanup

The version script removes its throwaway modules, and so does the comparison
with the last release. `git status --short` at the end shows only the files
of the change.
