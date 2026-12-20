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
| tests | `go test ./...` | 75 s | always |
| one other gnark | `scripts/test-gnark-versions.sh v0.16.0` | 30 s once the module cache has that release | the library, the command or `example/` changed |
| every supported gnark | `scripts/test-gnark-versions.sh` | long; CI runs it as one job for each release | before a release, or when the change touches how a constraint system is read |
| against the last release | `go run ./internal/comparerelease` | about 4 min | the library or the command changed: before asking for the verifier, and before a release |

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
newest tag reachable from `HEAD`, in a copy of that tag, and has each call
they make to the command answered twice: by the release, as its tests
expect, and right after by the command built from the working tree, in the
same directory with the same arguments and environment. It prints each call
whose exit status, stdout or stderr differ (all but the random number in a
path to the command's temporary directory, `gnarkspect-<number>`, inside the
temporary directory the tool gives it), or after which the working tree's
command left a file or directory under the call's directory added, removed
or changed, then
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
