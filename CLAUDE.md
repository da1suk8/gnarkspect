# gnarkspect: instructions for agents

gnarkspect checks compiled gnark constraint systems. Its users add it to
their own modules and CI, so what it prints, the keys of its findings and its
exit status are things other people's builds depend on.

Changes here are written by coding agents and judged by checks that run
without a person. This file says what the checks are and what an agent may
not change on its own.

## How to work here

- Before saying a change works, and before committing it: use the `verify`
  skill (`.claude/skills/verify/SKILL.md`). It says how to run every check,
  how long each takes and what counts as evidence.
- A change to behaviour changes its documentation in the same commit:
  `README.md` for what a first-time reader needs, `docs/` for the reference
  (`checks.md`, `command.md`, `report.md`, `hint-mutation.md`, `test-file.md`,
  `gnark-versions.md`).
- State what was checked and what was not. "The tests pass" names the
  commands that ran. A check that was skipped is said to be skipped.
- If `CLAUDE.local.md` is present, it names checks that are not public. They
  are part of verifying a change. What they print stays out of this
  repository; see the next section.

## What must not change, and why

- **Nothing about other people's code.** No name of a project a finding was
  made in, no file path or circuit name from one, no finding that its
  maintainers have not published, in code, tests, docs, commit messages,
  issues or pull requests. This repository is public and a finding is
  reported to the maintainers first. Evidence from a private check is given
  as counts ("7 of 7 lines passed"), never as names.
- **The tests are the judge.** A change may add tests. It does not delete,
  skip or loosen an existing test to pass. When a test is wrong, stop and say
  what it asserts and what the code does.
- **Keys and exit status are an interface.** Projects keep lists of accepted
  findings by key (`-allow`, `Report.Allow`) and gate CI on the exit status
  (0 clean, 1 findings, 2 could not check; `README.md`, "With one command").
  A change to either is a breaking change: say so, and do not make it as a
  side effect.
- **`go.mod` pins the oldest supported gnark on purpose**
  (`docs/gnark-versions.md`). Do not raise it to make something compile. The
  same source builds on every supported release: no build tag selects a
  gnark release.
- **A tag is never moved, deleted or pushed again.** The Go module proxy
  keeps a version forever, so a release that is wrong is answered by the next
  one. An agent tags only as "Releasing" below says.
- **Findings that look harmless are not hidden by a rule.** A mutation
  finding that looks like "the value is unused in this branch" has pointed at
  a real defect before. Group them, explain them, show them.
- **Out of scope unless the owner says otherwise**: SMT or formal
  verification of uniqueness, analysis of Go source, proof systems other than
  gnark. `docs/motivation.md` section 4 says what gnarkspect does not claim.

## From a goal to `main`

The owner gives the aim: for any gnark circuit, evidence that a program
produced and a program can read, of what was checked, what was found, and
what was not checked and why. A person or a coding agent decides from it how
far to trust the circuit, without help from gnarkspect's author and without
trusting whoever wrote the circuit.

An agent chooses the next goal towards it, or takes one the owner gives, and
takes it to `main` without waiting for a review. A goal an agent chooses
changes what a user of gnarkspect sees, or adds a test of it. A goal that
changes how gnarkspect is developed or judged is taken when the owner gives
it, or as "When something goes wrong twice" below says. The owner reads
`main` afterwards. The pull request says why this goal was the next one.
"Out of scope" above is not chosen. What makes this safe is the order below,
not the agent's care.

`main` is a protected branch. A change reaches it only through a pull
request whose CI jobs all passed on its last commit, for the owner's account
as well, and it cannot be force-pushed or deleted. That is a repository
setting and the owner's to change; it names the CI jobs one by one, so a job
added to the workflow is not required until the owner adds it there. What
the setting does not hold is held by this file: the verifier, the private
check, and that an agent merges only what the status `who merges` leaves to
its author.

1. **One change, one branch, one pull request.** Nothing is pushed to `main`.
   A pull request is small enough to be reverted alone; a goal that needs
   more is split.
2. **The pull request carries its evidence.** `.github/pull_request_template.md`
   asks for why the goal was the next one when the agent chose it, the
   commands that ran on the last commit, what they printed, everything of an
   existing test that changed, what was not checked, and who wrote the
   change and who judged it. A private check appears as counts. Its
   "Evidence" and "Existing tests" sections are what
   `go run ./internal/pr/evidence` printed on the last commit, pasted as
   printed: no line of them is typed or edited.
3. **Someone who did not write it tries to break it, when the kind of
   change asks for it.** The `verifier` agent (`.claude/agents/verifier.md`)
   gets the pull request and nothing of the conversation that produced it.
   The files a pull request changes give its kind, but the pull request of
   a release is kind 5. A file that fits none of the first four makes it
   kind 5, and a pull request with files of several kinds is of the one that
   comes last here:
   1. Only instructions for agents: a file named `CLAUDE.md`, `AGENTS.md`,
      `GEMINI.md` or `.cursorrules`, a `.md` file under `.claude/`, or
      `.github/pull_request_template.md`. No verifier; the owner merges
      these.
   2. Only what a user reads: `README.md` and files under `docs/`. The
      verifier when a sentence about behaviour changed (what is printed, a
      key, the exit status, a flag), and none otherwise. The files do not
      tell which: the pull request says which, from a reading of what the
      changed sentences say.
   3. Only tests added: `*_test.go` files and files of `internal/circuits/`,
      of a `testdata/` or of `example/`, with no line of the base removed or
      changed. The verifier. Under a heading of its own after the block, the
      pull request shows for each new test or case the change to the code
      that breaks the rule it checks, and what the test printed with it.
   4. Programs that judge: `internal/pr/`, `internal/comparerelease/`,
      `scripts/` and the rest of `.github/`. The verifier; the owner merges.
   5. Behaviour a user sees (a `feat` or a `fix`), a key, the exit status,
      and a release, whose verifier "Releasing" gives the range of commits.
      The verifier.

   A pull request gets at most two passes: the first, and a second after
   the commits that answer the first, only when the first had a finding
   that stops the merge. A finding stops the merge when the verifier
   reproduced it and it is about the change itself: behaviour that is
   wrong, a key or the exit status changed, an existing test that asks for
   less, a sentence of `README.md` or `docs/` that is false, something about
   other people's code, or anything else under "What must not change". An
   evidence block that is false or not as printed stops it too, and so does,
   in kind 3, a new test or case that still passes with the rule it checks
   broken, or whose steps in the pull request do not run. A finding about
   how the description is worded is corrected by the author, and anything
   smaller is fixed or listed in the pull request; neither asks for another
   pass. What the verifier cannot reproduce is not a finding. When the
   second pass still has a finding that stops the merge, there is no third:
   the author closes the pull request and opens one that claims less, or
   one for each part of it, each naming in its description the pull request
   it replaces and getting passes of its own; or it leaves the pull request
   for the owner, with those findings listed in its description.
4. **The author merges its own pull request**, as a squash whose subject is
   the pull request's title and whose body is written as "Writing" below
   says, not the list of the branch's commits, once all of these hold for
   the last commit:
   every CI job passed; the status `who merges` says `author may merge`;
   the private check passed, when `CLAUDE.local.md` is present and names one
   for the files changed; and, for a kind of change that gets the verifier,
   its latest pass found nothing that stops the merge. A red job is fixed
   in the change, never by rerunning until it passes and never by changing
   the job. The status `who merges` is not a job: red, it says that the
   pull request is the owner's and why.

An agent that coordinates several changes writes none of them. It splits the
goal, hands each piece to its own session and reads what comes back.

Who merges a pull request is said by a check, not worked out from this
file. The workflow `merge` runs `go run ./internal/pr/merge`, the program as
it is on `main`, on what the pull request changes against its base, and
publishes the line it prints as the status `who merges` of the last commit.
A line that starts with `owner: ` gives the reasons, and the pull request is
opened and left for the owner, never merged by an agent. The line is the
rule. A pull request is not argued out of it: it is changed until the
program prints another line, or it is left.

The line starts with `owner: ` when the pull request

- removes or changes a line of an existing test or of what one runs on: a
  `*_test.go` file, or a file of `internal/circuits/`, of a `testdata/` or
  of `example/`, that is on the base. Deleting such a file, moving it and
  changing its mode count, and so does one that is not text. Names are
  compared without case, which a file system may not tell apart;
- touches what judges a change: `.github/`, `.claude/`, `scripts/`,
  `internal/pr/` or `internal/comparerelease/`, which the verifier runs for
  the keys and the exit status; a `.claude/` directory, or a file named
  `CLAUDE.md`, `CLAUDE.local.md`, `AGENTS.md`, `GEMINI.md`, `.cursorrules`
  or `.mcp.json`, in any directory; or, outside a `testdata/`, a `go.mod`,
  `go.sum`, `go.work`, `go.work.sum` or `vendor/`, which decide what the
  tests build with and which packages `go test ./...` runs. Names are
  compared without case here too;
- cannot be read by the program.

`author may merge` says that the program found none of these. It does not
read what follows, which the verifier judges and which leaves a pull request
for the owner as well:

- a change to a finding's key or to the exit status;
- anything that makes an existing test ask for less without removing or
  changing a line of it: lines added to it or to what it runs on, a new
  test file, or code outside the tests that skips or stops them, such as an
  `init` that ends the process. The line of the status counts the lines
  added to tests and to what they run on, and names each file of Go
  outside the tests whose added lines are in an `init` function or in the
  value of a variable of the package that calls a function, or name
  `os.Exit`, `syscall.Exit` or `runtime.Goexit` by whatever name the file
  imports their package, and each such file that does not parse:
  `author may merge if they ask for no less: ...`. Code can stop the tests
  in other ways, and the verifier reads it;
- anything else that makes the `verify` skill, the `verifier` or the pull
  request template ask for less, such as a change to another program that
  one of them runs;
- a finding that stops the merge and that the author disputes rather than
  answers, or that the last pass still has (step 3).

An existing test is everything of it that is on `main`: its cases, what each
case runs on (a circuit, a source, the arguments, a witness, whether that is
in the test file, in `internal/circuits/`, in a `testdata/` or in
`example/`), how what the code returned is compared, and what is expected.
Lines that are only added leave it asking for no less when they are one of
these:

- they check something further: a case, an expected text, a text that must
  not appear or a check. A value a case leaves out is there too: it is
  expected as what the test takes its absence to mean, no error or no
  finding, and giving it a value changes it;
- they are lines or fields that a text it expects gained for output the
  pull request adds. Each one gained is output that `README.md` or `docs/`
  now say is printed there, and no sentence of theirs on `main` says
  otherwise, changed by the pull request or not. An exact text also says
  what is not printed, so a line gained where the docs have none takes a
  check away. What counts is what their sentences say: an example of output
  they quote says nothing of a line it does not show.

Any other added line makes the test ask for less. That includes a line that
skips a test or a case or ends it early; a line or a file added to what a
case already there runs on; a line that filters or rewrites what the code
returned before it is compared; and a new test file that changes how the
tests already in its package run, with a `TestMain` or an `init`.

The block that `go run ./internal/pr/evidence` prints shows the lines a
pull request adds to existing tests and to what they run on, and names the
files it adds there. Under it the pull request says of them which of these
they are. What it does not place,
and what the verifier cannot place, count as asking for less.

Only the owner's: repository settings, and anything sent to the maintainers
of another project.

## Releasing

An agent tags a release when `main` holds a change that a user of gnarkspect
would see, a `feat` or a `fix`, and that no tag has. It does not wait to
collect more. A CI job that names a release, as `README.md` tells it to, is
not changed by a new one. A command that says `@latest` runs the new one
from then on, which is what the checks below are for. Changes to
instructions, tests and docs alone are not released.

A `fix` alone raises the patch number, a `feat` the minor number. A release
that holds a change to a key or to the exit status is the owner's to number
and to tag. An agent releases only from a checkout that has `CLAUDE.local.md`
and the private check it names; elsewhere it prepares step 1 and stops.

The steps, in this order:

1. A pull request on top of the last commit of `main` that names the new
   version in the CI example of `README.md` and changes nothing else.
2. On the last commit of that pull request, checked out: the private check
   in full, and a `verifier` given the range from the last tag to that
   commit in place of a pull request. The release stops and the pull request
   is closed when the private check fails, when the verifier finds a key or
   the exit status changed, or when it finds something that asks for less
   and that the pull request which changed it did not list. What a pull
   request listed was left for the owner when it was merged.
3. The pull request is merged like any other, and nothing else is merged
   until the tag is pushed. The commit to tag is its squash on `main`, by
   name (`gh pr view <number> --json mergeCommit`, then `git fetch origin`).
   Its tree is the tree the checks ran on
   (`git diff --quiet <checked> <squash>`), and the jobs of `test.yml` passed
   for it on `main`.
4. The tag names that commit, is annotated, has the version as its message
   and is pushed once: `git tag -a vX.Y.Z -m vX.Y.Z <squash>`,
   `git push origin refs/tags/vX.Y.Z`.
5. The released version is run from a module outside the repository, through
   the proxy alone, to see that the proxy serves it:
   `GOPROXY=https://proxy.golang.org go run github.com/da1suk8/gnarkspect/cmd/gnarkspect@vX.Y.Z`.
6. The agent tells the owner the version, the changes in it and what the
   checks printed, the private check as counts.

If a job fails on `main` in step 3, `README.md` names a version that does
not exist yet. The fix is the next pull request and nothing is merged before
it. Steps 2 and 3 are done again on it, and the tag goes on its squash.

## When something goes wrong twice

Fix it at the strongest place that can hold it, in this order:

1. the code, so the mistake cannot be written;
2. a test, a vet check or CI, so it cannot be merged;
3. this file or the skill, so the next agent is told;
4. the owner noticing in review. Whatever is still here is a candidate to
   move up.

## Writing

- Commit subjects are one Conventional Commits line (`type(scope): what`).
  A body only for a reason the diff does not show, as `- ` lines.
- A commit an agent wrote says so in a trailer that names the model, on its
  own line after the body: `Co-Authored-By: Claude <model> <noreply@anthropic.com>`.
  The squash that reaches `main` carries it too. This is a tool that checks
  other people's work, so how it is made is not hidden, and the history can
  be searched for what a model wrote.
- Docs and comments say what is true now, in plain sentences. No history of
  how the code got here; that is what `git log` is for.
- No terms that only make sense inside one conversation.
