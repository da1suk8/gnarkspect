---
name: verify
description: Run gnarkspect's checks and show evidence that a change works. Use before committing any change to the library, the command, the example, the scripts or the docs' examples, and when asked whether the repository is in a releasable state.
---

# verify

A change is verified by running the checks below on the working tree, in this
order, and quoting what they printed. CI (`.github/workflows/test.yml`) runs
them on every pull request and on every push to `main`. A branch that has no
pull request yet has no CI run.

## Launch

Go 1.25 or newer on the host (`go version`). Nothing to start. The version
script downloads other gnark releases the first time it runs, and a newer Go
toolchain for the releases that need one; later runs use the module cache. It
fails with `GOTOOLCHAIN=local`. CI sets `GOTOOLCHAIN=auto`, which is also the
go command's default.

Other sessions run the same checks on the same machine, each in its own
checkout. Outside CI, start the checks that take minutes through
`scripts/in-turn.sh`, and a command that starts dozens of go commands at
once, as the comparison with the last release does, with `-heavy`:

```bash
scripts/in-turn.sh go test ./...
scripts/in-turn.sh scripts/test-gnark-versions.sh v0.16.0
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
a time limit that allows for both. The script builds the program in
`internal/inturn` the first time it runs after that program changed, in a
second or two. The package comment of that program says where the runs are
written down, and that after 30 minutes of waiting a command runs next to
whatever is running.

Why two kinds, measured on the 16 processors these sessions share, while
other sessions were working, with a comparison with the last release that
ran up to 32 `go test` at once: three `go test ./...` at once took 174 s
each, where one took 209 s minutes before. Next to such comparisons a
`go test ./...` hardly moves: started with two of them it ended 150 s after
they did, and of 14 runs that had comparisons next to them 9 were stopped by
the ten minutes the go command gives a package, a failure that says nothing
about the change. Two comparisons at once took 310 s each where one took
250 s. With four comparisons and three `go test ./...` started within 150 s
of each other and served by these rules, all seven passed, the tests 603 s
after they were asked for and the last comparison after 1066 s; started all
at once, the comparisons were done after 608 s and the three `go test ./...`
were stopped.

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

Not evidence: a build that succeeds, a test that was not run, a check
described from memory.

A private check's result is reported as counts only. Names of projects,
files and findings from it are never written in this repository, its commit
messages or its pull requests.

## Cleanup

The version script removes its throwaway modules. `git status --short` at the
end shows only the files of the change.
