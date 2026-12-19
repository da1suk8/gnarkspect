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

## The block of a pull request

```bash
go run ./internal/pr/evidence
```

On the commit that is checked out, this runs the build of "Doctor" and the
first four rows of the table, one after the other, and prints the "Evidence"
and "Existing tests" sections of the pull request's description: the commit
and its tree, the base, `git diff --stat`, each command with its exit status,
how long it took and its closing lines (without the go command's lines
about what it downloaded), what was not run, and every hunk
that removes or changes a line of a test on the base or of what one runs on.
The fourth row is left out, and named as not run, when every file the
branch changes ends in `.md` or is under `docs/`, `.claude/` or `.github/`.
The exit status is 0 when every command passed, 1 when one did not, and 2
when no block could be printed. The working tree has to be the commit when
the program starts and when it ends.

With `GNARKSPECT_PRIVATE_CHECK` set to the command `CLAUDE.local.md` names,
it runs that as well. Of what that command prints, the block has numbers,
whether the lines ran now or are a reused answer, and when the reused run
finished. `-base <branch>` names a base other than `origin/main`.

The description gets the block as printed. No line of it is typed, edited
or left out, and it is printed again after every push. What the description
says elsewhere about these commands (an exit status, a count, a line one of
them printed) is in the block. `-against <file>` prints the block and
compares it with the one in a description saved to that file
(`gh pr view <number> --json body -q .body`), leaving out how long a
command and a package's tests took and whether the private check ran now;
its exit status is 1 also when the two differ.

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
