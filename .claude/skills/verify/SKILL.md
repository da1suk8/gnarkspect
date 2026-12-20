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

Go 1.25 or newer on the host (`go version`), and Perl (`perl -v`): the tests
of `scripts/in-turn.pl` run it, and fail without it, in `go test ./...` and in
the version script. Nothing to start. The version
script downloads other gnark releases the first time it runs, and a newer Go
toolchain for the releases that need one; later runs use the module cache. It
fails with `GOTOOLCHAIN=local`. CI sets `GOTOOLCHAIN=auto`, which is also the
go command's default.

Other sessions run the same checks on the same machine, each in its own
checkout. Outside CI, start the checks that take minutes through
`scripts/in-turn.pl`, and the comparison with the last release with `-heavy`:

```bash
scripts/in-turn.pl go test ./...
scripts/in-turn.pl scripts/test-gnark-versions.sh v0.16.0
scripts/in-turn.pl -heavy scripts/compare-with-release.sh
```

It decides when the command starts and nothing else: the command, its
output and its exit status are what they are without it, and it prints
nothing when there is nothing to wait for. Commands started without `-heavy`
run next to each other. A command started with `-heavy` runs next to at most
one other such command and never next to one started without it. They are
served in the order they asked. While a command waits, the script says so on
standard error, with the commands it waits for. A check that waits has not
run: waiting is not a result, and not a reason to skip the check or to start
it without the script. The wait is not in the times of the table below and
can be longer than the check, so start the command in the background or with
a time limit that allows for both. The header of the script says where the
runs are written down, and that after 30 minutes of waiting a command runs
next to whatever is running.

Why two kinds, measured on the 16 processors these sessions share, while
other sessions were working: three `go test ./...` at once took 174 s each,
where one took 209 s minutes before. Next to
comparisons with the last release a `go test ./...` hardly moves: started
with two of them it ended 150 s after they did, and of 14 runs that had
comparisons next to them 9 were stopped by the ten minutes the go command
gives a package, a failure that says nothing about the change. Two
comparisons at once took 310 s each where one took 250 s. With four
comparisons and three `go test ./...` started within 150 s of each other,
all seven passed through the script, the tests 603 s after they were asked
for and the last comparison after 1066 s; without it the comparisons were
done after 608 s and the three `go test ./...` were stopped.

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
| tests | `go test ./...` | 75 s | always |
| one other gnark | `scripts/test-gnark-versions.sh v0.16.0` | 30 s once the module cache has that release | the library, the command or `example/` changed |
| every supported gnark | `scripts/test-gnark-versions.sh` | long; CI runs it as one job for each release | before a release, or when the change touches how a constraint system is read |
| against the last release | `scripts/compare-with-release.sh` | about 3 min once the module cache has the two gnark releases it uses | the library, the command, `example/` or `internal/circuits/` changed: before asking for the verifier, and before a release |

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
