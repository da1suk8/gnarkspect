#!/usr/bin/env bash
#
# Runs cmd/gnarkspect as a release built it and as this checkout builds it,
# with the same arguments on the same circuits, and says what differs.
#
#   scripts/compare-with-release.sh                  # against the newest tag reachable from HEAD
#   scripts/compare-with-release.sh v0.12.0          # against that tag, or any other commit
#   scripts/compare-with-release.sh v0.13.0 v0.14.0  # against tag v0.13.0, on gnark v0.14.0 alone
#
# The exit status is 0 when nothing the release did has changed, 1 when
# something has, and 2 when the comparison could not be made: a build failed,
# the tag is not there, a gnark could not be fetched, the packages and the
# list below no longer fit the working tree, or the script was stopped by a
# signal or could not print its last line. Stopped, it ends what it started
# and removes its directory first. The signals are those that end a process
# and that a script can take: not SIGKILL, and not the ones a fault in a
# program raises (SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGTRAP, SIGSYS, SIGEMT),
# which end bash with a status above 128 as they do any program.
#
# What is compared
#
# Two builds of the command. "release" is built from the files of the tag,
# exported with git archive into a throwaway directory. "tree" is built from
# the working tree as it is on disk, changes that are not committed included.
# Each checks with the library it was built from, which is what the command
# does when it is given no -lib.
#
# Both are run in the same throwaway module, once for each gnark: the one
# go.mod pins and the newest one in the list of scripts/test-gnark-versions.sh,
# unless gnark versions are named after the tag. The module holds copies of
# the Go files of example/ and of internal/circuits/ as they are in the
# working tree, and the packages written at "The packages" below. Left out of
# the copy is gnarkspect_test.go of example/, which imports gnarkspect. A Go
# file in a directory below the two would not be copied, so the script stops
# when there is one. The copy of internal/circuits/ gets a witness for each of
# its circuits that is there to be solved. Nothing in this repository is
# written to.
#
# The list at "The invocations" below is run with both builds. Each entry is
# run twice by each build: as it is written, and with -json in front. For an
# entry this script prints one line:
#
#   same     gnarkspect -mutate ./example | exit 1 = 1 | 3 keys, the same | lines: 0 gone, 0 new | -json: 0 gone, 0 new
#
#   - exit: the exit status of the release, then of the tree. When a build
#     exits with another status under -json, that pair is printed as well.
#   - keys: read from the "key" fields of the -json document, not from the
#     text. A key is taken together with the package and the circuit it is
#     under and with its "allowed" field, so a finding that moved to another
#     circuit, or that an allow file no longer accepts, is a key removed and a
#     key added.
#   - lines: how many lines the release printed that the tree does not
#     (gone), and how many the tree printed that the release does not (new).
#     The lines are compared in the order they were printed, the way diff
#     does it, so a line that moved is gone where it was and new where it is.
#     Standard output and standard error are both compared, standard output
#     first, and a line is taken together with the stream it was on. "-json"
#     is the same count for the -json run, where a line is a line of the
#     document as the command indents it.
#
# The line starts with "same" when nothing differs, with "added" when the only
# difference is lines that are new, and with "DIFFERS" when an exit status
# differs, a key was added or removed, or a line of the release is gone.
# Under a line that does not start with "same" come the keys and the lines it
# counted. "added" does not fail the script: a feat adds output on purpose.
# Reading the new lines is left to whoever judges the change.
#
# An entry is in the list to get one exit status, which the list has in front
# of it: a report with findings, a report without, or a refusal. When both
# builds exit with the same status and it is another one, as written or with
# -json, the line starts with "UNFIT": the entry no longer tests what it was
# written for, as when a circuit it names was renamed and both builds fail on
# it alike. Then the script exits with 2, whatever the other entries say, and
# the packages or the list have to be brought back in step with the working
# tree. For the same reason the packages the script runs the command on are
# compiled with their tests before the first run, and the script exits with 2
# if one does not. Two are not compiled then, and only the exit status the
# list has for them tells that they still fit: the one that is there not to
# compile, and the one that is there not to load.
#
# What counts as the same line
#
# Both builds run in the same directory on the same files, so a path or a
# line number of the module that is checked is the same text in both, and is
# compared as it is. A position that moved is a difference in the command.
# What differs between two runs for no reason of the command's is replaced
# before the comparison:
#
#   - the directory a build's source is in becomes <gnarkspect>, and a line
#     number that follows a file under it becomes <line>;
#   - the temporary directory a run makes becomes <tmp>, written from the
#     root or, as the go command writes a path that is shorter that way, from
#     the directory the run is in. The runs make it in a directory of this
#     script's, as the go command makes its own (TMPDIR), so that a run that
#     is stopped leaves nothing outside what the script removes;
#   - a line number in the test file the command generates becomes <line>;
#   - the time `go test` prints after a package becomes <time>;
#   - the directory this script keeps the files of one run in becomes <run>,
#     and the directory it keeps everything else in becomes <compare>;
#   - in the -json run, a comma at the end of a line is dropped, so that a
#     field which gained a field after it is the same line.
#
# The two commands are built with -trimpath=false, whatever GOFLAGS says: a
# command that does not know where its source is cannot check with the
# library it was built from.
#
# What is not compared
#
#   - Anything outside the list: other circuits, other flags, other gnark
#     releases. The list holds what the release can already do. An entry for
#     a flag the release does not have would differ until the next release,
#     so it is added after that release.
#     -lib is in no entry: given to both builds, it would have them check
#     with one library, where each is compared with the library it was built
#     from.
#   - Whether the output is right. Two builds that are wrong in the same way
#     are "same". The tests and scripts/test-gnark-versions.sh say what is
#     right.
#   - New lines against the docs. Whether README.md and docs/ say that a new
#     line is printed is not looked at.
#   - The library called from Go (Analyze, MutateHints, Report.Allow) other
#     than through the command, and the test file of docs/test-file.md.
#   - The files of the checked module. The command leaves go.mod and go.sum
#     alone; scripts/test-gnark-versions.sh checks that.
#   - The fixtures as the release had them. Both builds check the circuits of
#     the working tree, so a change to example/ or internal/circuits/ changes
#     what both are given, not what is compared.
#
# A release may need a newer Go than the one installed; the go command fetches
# it (GOTOOLCHAIN=auto). The first run downloads the gnark releases it uses.

# The script is written for bash outside its POSIX mode, the mode bash is in
# when it is started as sh or with POSIXLY_CORRECT in its surroundings: there
# kill -l prints the signals without their numbers, and a trap that fails
# ends the shell. Another shell stops here, before a line it cannot read.
if [ -z "${BASH_VERSION:-}" ]; then
	echo "compare-with-release: this script runs in bash, as bash $0; the comparison was not made" >&2
	exit 2
fi
unset POSIXLY_CORRECT
set +o posix
set -euo pipefail

# Four things of the surroundings that would change what this script does.
# With CDPATH, cd prints where it went, into what the script reads. With
# GOTMPDIR, the go command makes its temporary directories there, outside the
# directory this script removes. In a workspace, a go.work above the checkout
# or one GOWORK names, the go command answers for the workspace: the gnark
# go.mod pins would be the one another module of the workspace asks for. And
# in a locale with an encoding, sed stops at bytes that are not text in it:
# what the two builds print is compared byte for byte, whatever it is.
unset CDPATH GOTMPDIR
export GOWORK=off
export LC_ALL=C

root=$(cd "$(dirname "$0")/.." && pwd)
gnark=github.com/consensys/gnark

# Every way out but the two at the end of this script is the comparison not
# having been made.
tmp=
compared=0
said=0
caught=
# stop_runs ends what this script started and is still running: on a signal
# the entries in the background would go on, and write into the directory
# that is being removed. A process that is killed while it starts another
# leaves that one without a parent to find it by, so nothing is killed before
# everything is stopped: a stopped process starts nothing and keeps its
# children. What this script started is every process that descends from it,
# and every process whose command line names the directory of this script,
# which is how one is found whose parent a signal to the whole process group
# ended first.
stop_runs() {
	local all found pid new stopped="" calm=0 round
	for round in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
		all=$(ps -A -ww -o pid= -o ppid= -o command= 2>/dev/null) || break
		found=$(awk -v root=$$ -v mark="$tmp/" '
			{ parent[$1] = $2; if (index($0, mark)) named[$1] = 1 }
			END {
				for (pid in parent) {
					if (pid == root) continue
					up = pid
					while (up in parent && up != root && parent[up] != up) up = parent[up]
					if (up == root || pid in named) print pid
				}
			}' <<<"$all")
		# The ps above is in the list, and is gone by now.
		new=""
		for pid in $found; do
			# A process id and nothing else: 0 would be every process of
			# the group this script is in.
			case $pid in
			"" | *[!0-9]* | 0 | 1 | $$) continue ;;
			esac
			case " $stopped " in
			*" $pid "*) ;;
			*) ! kill -STOP "$pid" 2>/dev/null || new="$new $pid" ;;
			esac
		done
		stopped="$stopped$new"
		# Two looks in a row that find nothing new: nothing is left to start
		# anything.
		if [ -z "$new" ]; then
			calm=$((calm + 1))
			[ "$calm" -lt 2 ] || break
		else
			calm=0
		fi
	done
	[ -n "$stopped" ] || return 0
	# No longer jobs of this shell, which would print a line about each one
	# that was killed.
	disown -a 2>/dev/null
	# shellcheck disable=SC2086
	kill -KILL $stopped 2>/dev/null
	# Until they are gone, for a little while.
	for round in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
		found=""
		for pid in $stopped; do
			! kill -0 "$pid" 2>/dev/null || found="$found $pid"
		done
		[ -n "$found" ] || break
		stopped=$found
		sleep 0.1
	done
}

# finish is how the script ends, whatever ended it. Nothing in it may end it
# early: the place the last message goes to may be closed, which is one of
# the ways to get here.
finish() {
	local status=$?
	set +e
	[ -z "$caught" ] || trap '' $caught
	# Nothing more goes to standard output. A line that could not be written
	# to it is still held by the shell, and would come out in the next
	# command substitution: this lets go of it.
	exec >/dev/null
	echo
	if [ -n "$tmp" ]; then
		[ "$compared" -eq 1 ] || stop_runs
		rm -rf "$tmp" 2>/dev/null
	fi
	if [ "$compared" -ne 1 ]; then
		[ "$said" -eq 1 ] || echo "compare-with-release: could not build or run; the comparison was not made" >&2
		exit 2
	fi
	exit "$status"
}
trap finish EXIT
# Every signal that ends a process and that a script can take ends this one
# through finish. Without a trap of its own, bash runs finish and is then
# ended by the signal, whatever status finish asked for. Left out: what
# cannot be caught, what stops or is passed by unless asked otherwise, and
# what a fault in bash itself would raise, where going on is not safe.
# kill -l prints them as a table, "1) SIGHUP 2) SIGINT" and so on.
passed="KILL STOP TSTP TTIN TTOU CONT CHLD URG WINCH INFO ILL TRAP FPE BUS SEGV SYS EMT"
# SIGIO is passed by on macOS and ends a process on Linux.
[ "$(uname)" != Darwin ] || passed="$passed IO"
while read -r number name; do
	case "$number" in
	"" | *[!0-9]*) continue ;;
	esac
	case " $passed " in
	*" $name "*) continue ;;
	esac
	# shellcheck disable=SC2064
	trap "exit $((128 + number))" "$name"
	caught="$caught $name"
done <<EOF
$(kill -l | tr ')' ' ' | awk '{ for (i = 1; i < NF; i += 2) { sub(/^SIG/, "", $(i + 1)); print $i, $(i + 1) } }')
EOF
for name in HUP INT QUIT PIPE TERM; do
	case " $caught " in
	*" $name "*) ;;
	*)
		echo "compare-with-release: cannot read the signals from kill -l; the comparison was not made" >&2 || true
		said=1
		exit 2
		;;
	esac
done

fail() {
	echo "compare-with-release: $*; the comparison was not made" >&2 || true
	said=1
	exit 2
}

case ${1:-} in
-*)
	sed -n '2,/^$/s/^# \{0,1\}//p' "$0"
	fail "no flag is taken: $1"
	;;
esac

[ $# -eq 0 ] || [ -n "$1" ] ||
	fail "the release is named as the empty string; name a tag or a commit, or give no argument for the newest tag"
release=${1:-}
if [ -z "$release" ]; then
	release=$(git -C "$root" describe --tags --abbrev=0) ||
		fail "no tag is reachable from HEAD; name a tag or a commit (a shallow clone has no tags: git fetch --tags --unshallow)"
fi
commit=$(git -C "$root" rev-parse --verify --quiet "$release^{commit}") ||
	fail "$release is not a tag or a commit of this repository"
[ $# -eq 0 ] || shift

gnarks=("$@")
if [ ${#gnarks[@]} -eq 0 ]; then
	pinned=$(cd "$root" && go list -m -f '{{.Version}}' "$gnark")
	# The last release in the list the version script runs without arguments.
	newest=$(sed -n '/^[[:space:]]*versions=(v/,/)/p' "$root/scripts/test-gnark-versions.sh" |
		grep -o 'v[0-9][0-9.]*' | tail -n 1)
	case $newest in
	v[0-9]*.[0-9]*.[0-9]*) ;;
	*) fail "cannot read the newest supported gnark from scripts/test-gnark-versions.sh" ;;
	esac
	gnarks=("$pinned" "$newest")
fi
named=""
for v in "${gnarks[@]}"; do
	case $v in
	*[!A-Za-z0-9.+-]*) fail "\"$v\" is not a gnark release; one is named as v0.9.0" ;;
	v[0-9]*) ;;
	*) fail "\"$v\" is not a gnark release; one is named as v0.9.0" ;;
	esac
	case " $named " in
	*" $v "*) fail "gnark $v is named twice" ;;
	esac
	named="$named $v"
done

# All of them are read and the first is named: a head that leaves early ends
# find with a closed pipe when there are many, and the script with it.
below=$(find "$root/example" "$root/internal/circuits" -mindepth 2 -name '*.go')
below=${below%%$'\n'*}
[ -z "$below" ] ||
	fail "${below#"$root"/} is in a directory this script does not copy; it copies the Go files of example/ and of internal/circuits/ and nothing below them"

# In TMPDIR when there is one, as on Linux: the mktemp of macOS does not read
# it unless it is given a place.
tmp=$(mktemp -d "${TMPDIR:-/tmp}/tmp.XXXXXXXXXX")
tmp=$(cd "$tmp" && pwd -P)
mkdir "$tmp/release" "$tmp/bin" "$tmp/allow" "$tmp/keys" "$tmp/t"
# Where the go command and the runs make their temporary directories from
# here on, so that a run that is stopped leaves nothing outside what this
# script removes. Its name is short because it is in what the go command
# prints.
export TMPDIR="$tmp/t"

echo "release: $release ($(git -C "$root" rev-parse --short "$commit"))"
echo "tree:    $(git -C "$root" rev-parse --short HEAD)$([ -z "$(git -C "$root" status --porcelain)" ] || echo ' and changes that are not committed')"

git -C "$root" archive "$commit" | tar -x -C "$tmp/release"
(cd "$tmp/release" && go build -trimpath=false -o "$tmp/bin/release" ./cmd/gnarkspect) ||
	fail "cmd/gnarkspect of $release does not build"
(cd "$root" && go build -trimpath=false -o "$tmp/bin/tree" ./cmd/gnarkspect) ||
	fail "cmd/gnarkspect of the working tree does not build"

# The keys of a -json document, one on a line with the package and the
# circuit it is under and its "allowed" field. A file that is empty has none.
# A file that is not empty and not a JSON document is said to be one, on a
# line that no key looks like.
cat >"$tmp/keys/keys.go" <<'GO'
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
)

func walk(v interface{}, pkg, circuit string) {
	switch v := v.(type) {
	case map[string]interface{}:
		if s, ok := v["package"].(string); ok {
			pkg = s
		}
		if s, ok := v["circuit"].(string); ok {
			circuit = s
		}
		if key, ok := v["key"].(string); ok {
			fmt.Printf("%s == %s: %s (allowed: %v)\n", pkg, circuit, key, v["allowed"])
		}
		for _, child := range v {
			walk(child, pkg, circuit)
		}
	case []interface{}:
		for _, child := range v {
			walk(child, pkg, circuit)
		}
	}
}

func main() {
	data, err := os.ReadFile(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return
	}
	var doc interface{}
	if err := json.Unmarshal(data, &doc); err != nil {
		fmt.Println("standard output is not a JSON document")
		return
	}
	walk(doc, "", "")
}
GO
(cd "$tmp/keys" && go build -o "$tmp/bin/keys" keys.go) || fail "the reader of -json documents does not build"

# The packages
#
# write_packages <module directory> fills a module with what both builds are
# run on. example/ and circuits/ are copies. The rest is written here, each
# package for something the copies do not have.
write_packages() {
	local dir=$1
	mkdir "$dir/example" "$dir/circuits" "$dir/nohint" "$dir/twohints" "$dir/passedover" "$dir/slices" "$dir/empty" "$dir/broken" "$dir/_noload"

	# gnarkspect_test.go of example/ is left out: it imports gnarkspect, and
	# the module the command is tried on does not require it.
	local file
	for file in "$root"/example/*.go; do
		[ "${file##*/}" = gnarkspect_test.go ] || cp "$file" "$dir/example/"
	done

	cp "$root"/internal/circuits/*.go "$dir/circuits/"
	# The witnesses the comments of internal/circuits/solved.go give.
	cat >"$dir/circuits/witnesses_test.go" <<'GO'
package circuits

import (
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
)

func GnarkspectWitnesses() map[string][]frontend.Circuit {
	return map[string][]frontend.Circuit{
		"UnboundedRemainder":  {&UnboundedRemainder{Dividend: 17, Divisor: 5}},
		"BoundedRemainder":    {&BoundedRemainder{Dividend: 17, Divisor: 5}},
		"HintOutputInDeadEnd": {&HintOutputInDeadEnd{Square: 9, Preimage: 3}},
		"HintFeedingHint":     {&HintFeedingHint{Square: 9, Preimage: 3}},
		"LooseHints":          {&LooseHints{Square: 9, Preimage: 3}},
		"PublishedQuotient":   {&PublishedQuotient{Dividend: 17, Divisor: 5, Quotient: 3}},
		"PublishedHintOutput": {&PublishedHintOutput{Score: 3, Seed: 3}},
		"PublishedZeroFlag":   {&PublishedZeroFlag{Value: 1, Blocked: 0}},
	}
}

func init() {
	solver.RegisterHint(DivModHint, IdentityHint, OnlyThreeHint, PairHint, InverseHint)
}
GO

	# Circuits without a hint: one with nothing to report, one with an input
	# in no constraint, and one whose findings share a line until -each.
	cat >"$dir/nohint/nohint.go" <<'GO'
package nohint

import "github.com/consensys/gnark/frontend"

type Bound struct {
	Square   frontend.Variable `gnark:",public"`
	Preimage frontend.Variable `gnark:",secret"`
}

func (c *Bound) Define(api frontend.API) error {
	api.AssertIsEqual(api.Mul(c.Preimage, c.Preimage), c.Square)
	return nil
}

type Unbound struct {
	Square   frontend.Variable `gnark:",public"`
	Session  frontend.Variable `gnark:",public"`
	Preimage frontend.Variable `gnark:",secret"`
}

func (c *Unbound) Define(api frontend.API) error {
	api.AssertIsEqual(api.Mul(c.Preimage, c.Preimage), c.Square)
	return nil
}

type Rows struct {
	Total frontend.Variable       `gnark:",public"`
	Rows  [2][3]frontend.Variable `gnark:",secret"`
}

func (c *Rows) Define(api frontend.API) error {
	sum := frontend.Variable(0)
	for _, cell := range c.Rows[0] {
		sum = api.Add(sum, cell)
	}
	api.AssertIsEqual(sum, c.Total)
	return nil
}
GO

	# One circuit that calls two hints. With X 6 and Y 3 they return 3 and 0,
	# and 9. The second output of the first is dropped, and the output of the
	# second is held to nothing but not being zero.
	cat >"$dir/twohints/twohints.go" <<'GO'
package twohints

import (
	"math/big"

	"github.com/consensys/gnark/frontend"
)

func half(_ *big.Int, inputs, outputs []*big.Int) error {
	outputs[0].Rsh(inputs[0], 1)
	outputs[1].And(inputs[0], big.NewInt(1))
	return nil
}

func square(_ *big.Int, inputs, outputs []*big.Int) error {
	outputs[0].Mul(inputs[0], inputs[0])
	return nil
}

type TwoHints struct {
	X frontend.Variable `gnark:",public"`
	Y frontend.Variable `gnark:",public"`
}

func (c *TwoHints) Define(api frontend.API) error {
	halves, err := api.Compiler().NewHint(half, 2, c.X)
	if err != nil {
		return err
	}
	api.AssertIsEqual(api.Add(halves[0], halves[0]), c.X)
	squares, err := api.Compiler().NewHint(square, 1, c.Y)
	if err != nil {
		return err
	}
	api.AssertIsDifferent(squares[0], 0)
	return nil
}
GO
	cat >"$dir/twohints/witnesses_test.go" <<'GO'
package twohints

import (
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
)

func GnarkspectWitnesses() map[string][]frontend.Circuit {
	return map[string][]frontend.Circuit{
		"TwoHints": {&TwoHints{X: 6, Y: 3}, &TwoHints{X: 8, Y: 1}},
	}
}

func init() {
	solver.RegisterHint(half, square)
}
GO

	# Types the command makes no circuit of: a generic one, and one whose
	# Define is in a test file.
	cat >"$dir/passedover/passedover.go" <<'GO'
package passedover

import "github.com/consensys/gnark/frontend"

type Plain struct {
	Square   frontend.Variable `gnark:",public"`
	Preimage frontend.Variable `gnark:",secret"`
}

func (c *Plain) Define(api frontend.API) error {
	api.AssertIsEqual(api.Mul(c.Preimage, c.Preimage), c.Square)
	return nil
}

type Sized[T any] struct {
	Square   frontend.Variable `gnark:",public"`
	Preimage frontend.Variable `gnark:",secret"`
}

func (c *Sized[T]) Define(api frontend.API) error {
	api.AssertIsEqual(api.Mul(c.Preimage, c.Preimage), c.Square)
	return nil
}
GO
	cat >"$dir/passedover/passedover_test.go" <<'GO'
package passedover

import "github.com/consensys/gnark/frontend"

type inTestFile struct {
	Square   frontend.Variable `gnark:",public"`
	Preimage frontend.Variable `gnark:",secret"`
}

func (c *inTestFile) Define(api frontend.API) error {
	api.AssertIsEqual(api.Mul(c.Preimage, c.Preimage), c.Square)
	return nil
}
GO

	# Slices nobody sized: one the circuit ranges over, and one it indexes, so
	# that its compile fails.
	cat >"$dir/slices/slices.go" <<'GO'
package slices

import "github.com/consensys/gnark/frontend"

type Ranged struct {
	Total frontend.Variable   `gnark:",public"`
	Terms []frontend.Variable `gnark:",secret"`
}

func (c *Ranged) Define(api frontend.API) error {
	sum := frontend.Variable(0)
	for _, term := range c.Terms {
		sum = api.Add(sum, term)
	}
	api.AssertIsEqual(sum, c.Total)
	return nil
}

type Indexed struct {
	Root   frontend.Variable   `gnark:",public"`
	Leaves []frontend.Variable `gnark:",secret"`
}

func (c *Indexed) Define(api frontend.API) error {
	api.AssertIsEqual(c.Leaves[0], c.Root)
	return nil
}
GO

	cat >"$dir/empty/empty.go" <<'GO'
// Package empty has no circuit.
package empty

func Double(x int) int { return 2 * x }
GO

	cat >"$dir/broken/broken.go" <<'GO'
package broken

import "github.com/consensys/gnark/frontend"

type Broken struct {
	Square frontend.Variable `gnark:",public"`
}

func (c *Broken) Define(api frontend.API) error {
	api.AssertIsEqual(c.Square, notDeclared)
	return nil
}
GO

	# A package the go command cannot load, where broken/ is one it loads
	# and cannot compile. Its directory starts with "_", so ./... and what
	# this script compiles before the runs pass it by, and it is checked
	# only when it is named: alone, and next to a package that loads, where
	# the command checks the one that loads and names the other as not
	# checked. The import is of this module, so nothing is looked up on the
	# network.
	cat >"$dir/_noload/noload.go" <<'GO'
package noload

import (
	"github.com/consensys/gnark/frontend"

	_ "gnarkspect.invalid/compare/nowhere"
)

type NoLoad struct {
	Square   frontend.Variable `gnark:",public"`
	Preimage frontend.Variable `gnark:",secret"`
}

func (c *NoLoad) Define(api frontend.API) error {
	api.AssertIsEqual(api.Mul(c.Preimage, c.Preimage), c.Square)
	return nil
}
GO
}

# The allow files that are not a report. Their paths are the same for both
# builds. "missing" is not written.
: >"$tmp/allow/empty"
cat >"$tmp/allow/stale" <<'ALLOW'
// Square is in a constraint, so this entry matches nothing.
# gnarkspect.invalid/compare/example
== OneInputUnused
unconstrained-input: public input "Square" (wire 1) appears in no constraint
ALLOW
cat >"$tmp/allow/skipped" <<'ALLOW'
# gnarkspect.invalid/compare/example
== SliceOfInputs
skipped: sized somewhere else
== OneInputUnused
unconstrained-input: public input "Nonce"
ALLOW
cat >"$tmp/allow/passed" <<'ALLOW'
# gnarkspect.invalid/compare/passedover
passed over: Sized (passedover/passedover.go:15)
passed over: inTestFile: only there for the tests
ALLOW
cat >"$tmp/allow/passed-stale" <<'ALLOW'
// Plain is compiled from its zero value, so the run does not pass it over.
# gnarkspect.invalid/compare/passedover
passed over: Plain
ALLOW

# The invocations
#
# One on a line: the exit status the entry is there to get, the directory to
# run in, where "." is the root of the module, then the arguments. Arguments
# are split at spaces, so none has a space in it. After -allow comes the name
# of a file:
#
#   OWN      the report the same build prints for the other arguments
#   RELEASE  the report the release prints for them, given to both builds: a
#            file somebody saved with the release has to be accepted still
#   EMPTY    a file with nothing in it
#   STALE    an entry that matches nothing
#   SKIPPED  a circuit left out, and a finding accepted without its position
#   PASSED   the types the run passes over, said not to be there to be checked
#   NOTPASSED  the same said of a type that the run does not pass over
#   MISSING  a file that is not there
invocations() {
	cat <<'LIST'
1 . ./example
1 example
0 . -allow OWN ./example
0 . -allow RELEASE ./example
1 . -allow EMPTY ./example
2 . -allow STALE ./example
0 . -allow SKIPPED ./example
2 . -allow MISSING ./example
2 . -circuit SliceOfInputs ./example
1 . -circuit OneInputUnused -circuit &SliceOfInputs{Terms:make([]frontend.Variable,2)} ./example
1 . -import fe=github.com/consensys/gnark/frontend -circuit OneInputUnused -circuit &SliceOfInputs{Terms:make([]fe.Variable,2)} ./example
2 . -circuit NotDeclared ./example
1 . -curve bls12-381 ./example
1 . -mutate ./example
1 . -mutate -output Quotient ./example
0 . -mutate -output Quotient -allow OWN ./example
1 . -mutate -output Quotient -circuit RemainderNotBounded ./example
0 . -mutate -circuit OneHintOutputUnused ./example
2 . -mutate -output Quotent ./example
1 . -mutate -mutate-runs 5 ./example
1 . ./circuits
1 . -each ./circuits
1 . -gnark-hints ./circuits
1 . -builder scs ./circuits
0 . -allow RELEASE -each ./circuits
1 . -mutate ./circuits
1 . -mutate -output Quotient -output Score -output Blocked ./circuits
0 . -mutate -output Quotient -output Score -output Blocked -allow RELEASE ./circuits
1 . -mutate -gnark-hints ./circuits
1 . ./nohint
1 . -each ./nohint
0 . -allow OWN ./nohint
2 . -mutate ./nohint
1 . ./twohints
1 . -mutate ./twohints
0 . -mutate -allow OWN ./twohints
1 . ./nohint ./twohints
1 . -x ./nohint
0 . ./passedover
0 . -allow PASSED ./passedover
2 . -allow NOTPASSED ./passedover
1 . ./passedover ./nohint
2 . ./slices
2 . ./slices ./twohints
2 . ./nohint ./slices
2 . ./empty
2 . ./broken
2 . ./_noload
2 . ./nohint ./_noload
2 . ./...
2 . ./notthere
2 . -notaflag
LIST
}

# normalise <build> <directory of the run> rewrites what a run printed, read
# from standard input, as "What counts as the same line" above says.
quote() { printf '%s' "$1" | sed 's/[][\\.*^$|(){}+?#]/\\&/g'; }
source_release="($(quote "$tmp/release"))"
source_tree="($(quote "$root")|$(quote "$(cd "$root" && pwd -P)"))"
compare=$(quote "$tmp")
runs_tmp=$(quote "$tmp/t")
tab=$(printf '\t')
normalise() {
	local run source=$source_tree
	run=$(quote "$2")
	[ "$1" != release ] || source=$source_release
	# The directory this script works in is taken out before the source of
	# the tree and after the source of the release: it may be inside the
	# first, and the second is inside it.
	local first=() last=()
	local own=(
		-e "s#${source}(/[^ :\"]*\.go):[0-9]+#<gnarkspect>\2:<line>#g"
		-e "s#${source}#<gnarkspect>#g"
	)
	if [ "$1" = release ]; then first=("${own[@]}"); else last=("${own[@]}"); fi
	sed -E \
		-e "s#${run}/#<run>/#g" \
		-e "s#${runs_tmp}/gnarkspect-[0-9]+#<tmp>#g" \
		-e 's#(\.\./)+t/gnarkspect-[0-9]+#<tmp>#g' \
		${first[@]+"${first[@]}"} \
		-e "s#${compare}/#<compare>/#g" \
		${last[@]+"${last[@]}"} \
		-e 's#(gnarkspect_generated_test\.go):[0-9]+(:[0-9]+)?#\1:<line>#g' \
		-e "s#^(std(out|err): (ok  |FAIL)${tab}[^${tab}]+${tab})[0-9.]+s\$#\1<time>#" \
		-e 's#((ok  |FAIL)\\t[^\\]+\\t)[0-9.]+s\\n#\1<time>\\n#g'
}

# run_once <build> <directory to run in> <name of the files> <arguments> runs
# the command and leaves its exit status and what it printed.
run_once() {
	local build=$1 cwd=$2 name=$3 status
	shift 3
	(cd "$cwd" && "$tmp/bin/$build" "$@" >"$name.stdout" 2>"$name.stderr" </dev/null) && status=0 || status=$?
	echo "$status" >"$name.status"
}

# run_build <build> <directory of the run> <directory to run in> <arguments>
# runs one entry with one build: as it is, and with -json in front. An OWN
# allow file is made first.
run_build() {
	local build=$1 run=$2 cwd=$3 own="$2/$1/own.allow" arg previous="" strip
	shift 3
	mkdir -p "$run/$build"
	local args=() report=()
	for arg in "$@"; do
		if [ "$previous" = -allow ]; then
			case $arg in
			OWN) arg=$own ;;
			RELEASE) arg="$run/release.allow" ;;
			EMPTY) arg="$tmp/allow/empty" ;;
			STALE) arg="$tmp/allow/stale" ;;
			SKIPPED) arg="$tmp/allow/skipped" ;;
			PASSED) arg="$tmp/allow/passed" ;;
			NOTPASSED) arg="$tmp/allow/passed-stale" ;;
			MISSING) arg="$tmp/allow/missing" ;;
			esac
		elif [ "$arg" != -allow ]; then
			report+=("$arg")
		fi
		args+=("$arg")
		previous=$arg
	done
	case " $* " in
	*" -allow OWN "*)
		run_once "$build" "$cwd" "$run/$build/report" ${report[@]+"${report[@]}"}
		cp "$run/$build/report.stdout" "$own"
		;;
	esac
	run_once "$build" "$cwd" "$run/$build/text" ${args[@]+"${args[@]}"} &
	run_once "$build" "$cwd" "$run/$build/json" -json ${args[@]+"${args[@]}"} &
	wait
	for arg in text json; do
		strip='s/^//'
		[ "$arg" = text ] || strip='s/,$//'
		{
			sed 's/^/stdout: /' "$run/$build/$arg.stdout"
			sed 's/^/stderr: /' "$run/$build/$arg.stderr"
		} | normalise "$build" "$run/$build" | sed "$strip" >"$run/$build/$arg.lines"
	done
	"$tmp/bin/keys" "$run/$build/json.stdout" | LC_ALL=C sort >"$run/$build/keys"
}

# listed <mark> <file> prints the lines of a file under an entry.
listed() {
	sed "s/^/        $1 /" "$2"
}

# compare_entry <gnark> <number> <exit status> <directory> <arguments> runs
# one entry with both builds and leaves, in the directory of the run, the
# lines to print about it and its verdict.
compare_entry() {
	local v=$1 n=$2 want=$3 cwd=$4
	shift 4
	local module="$tmp/module-$v" run="$tmp/runs-$v/$n" arguments="$*"
	local arg previous="" build kind old new old_json new_json verdict exits keys count lines gone fresh label differ
	local command="gnarkspect${arguments:+ $arguments}"
	[ "$cwd" = . ] || command="$command (run in $cwd/)"
	mkdir "$run"
	case " $arguments " in
	*" -allow RELEASE "*)
		local report=()
		for arg in "$@"; do
			[ "$arg" = -allow ] || [ "$previous" = -allow ] || report+=("$arg")
			previous=$arg
		done
		run_once release "$module/$cwd" "$run/release-report" ${report[@]+"${report[@]}"}
		cp "$run/release-report.stdout" "$run/release.allow"
		;;
	esac
	run_build release "$run" "$module/$cwd" "$@" &
	run_build tree "$run" "$module/$cwd" "$@" &
	wait

	for build in release tree; do
		[ -s "$run/$build/text.status" ] && [ -s "$run/$build/json.status" ] && [ -e "$run/$build/keys" ] || return 1
	done
	old=$(cat "$run/release/text.status")
	new=$(cat "$run/tree/text.status")
	old_json=$(cat "$run/release/json.status")
	new_json=$(cat "$run/tree/json.status")

	verdict=same
	if [ "$old" = "$new" ]; then exits="exit $old = $new"; else
		exits="exit $old -> $new"
		verdict=DIFFERS
	fi
	[ "$old_json" = "$new_json" ] || verdict=DIFFERS
	if [ "$old_json" != "$old" ] || [ "$new_json" != "$new" ]; then
		if [ "$old_json" = "$new_json" ]; then exits="$exits, with -json $old_json = $new_json"; else
			exits="$exits, with -json $old_json -> $new_json"
		fi
	fi

	LC_ALL=C comm -23 "$run/release/keys" "$run/tree/keys" >"$run/keys.removed"
	LC_ALL=C comm -13 "$run/release/keys" "$run/tree/keys" >"$run/keys.added"
	count=$(wc -l <"$run/release/keys" | tr -d ' ')
	if [ -s "$run/keys.removed" ] || [ -s "$run/keys.added" ]; then
		keys="$count keys, $(wc -l <"$run/keys.removed" | tr -d ' ') removed, $(wc -l <"$run/keys.added" | tr -d ' ') added"
		verdict=DIFFERS
	else
		keys="$count keys, the same"
	fi

	lines=""
	for kind in text json; do
		# diff exits with 1 when the two differ, and with 2 when it could not
		# read them. -a: as text whatever is in them. Without it a NUL byte
		# makes diff say that binary files differ, and list no line.
		differ=0
		diff -a -d "$run/release/$kind.lines" "$run/tree/$kind.lines" >"$run/$kind.diff" || differ=$?
		[ "$differ" -le 1 ] || exit "$differ"
		LC_ALL=C sed -n 's/^< //p' "$run/$kind.diff" >"$run/$kind.gone"
		LC_ALL=C sed -n 's/^> //p' "$run/$kind.diff" >"$run/$kind.new"
		gone=$(wc -l <"$run/$kind.gone" | tr -d ' ')
		fresh=$(wc -l <"$run/$kind.new" | tr -d ' ')
		label="lines: $gone gone, $fresh new"
		[ "$kind" = text ] || label="-json: $gone gone, $fresh new"
		if [ "$gone" -ne 0 ]; then
			verdict=DIFFERS
		elif [ "$fresh" -ne 0 ] && [ "$verdict" = same ]; then
			verdict=added
		elif [ "$differ" -ne 0 ] && [ "$fresh" -eq 0 ]; then
			# They differ and no line says how: never "same".
			verdict=DIFFERS
			label="$label, and they differ in what is not a line"
		fi
		lines="$lines | $label"
	done
	if { [ "$old" = "$new" ] && [ "$old" != "$want" ]; } ||
		{ [ "$old_json" = "$new_json" ] && [ "$old_json" != "$want" ]; }; then
		verdict=UNFIT
		exits="$exits, and the list has $want"
	fi

	{
		printf '%-8s %s | %s | %s%s\n' "$verdict" "$command" "$exits" "$keys" "$lines"
		if [ "$verdict" != same ]; then
			listed "- key:" "$run/keys.removed"
			listed "+ key:" "$run/keys.added"
			listed "-" "$run/text.gone"
			listed "+" "$run/text.new"
			listed "- with -json:" "$run/json.gone"
			listed "+ with -json:" "$run/json.new"
		fi
	} >"$run/printed"
	echo "$verdict" >"$run/verdict"
}

for v in "${gnarks[@]}"; do
	module="$tmp/module-$v"
	mkdir "$module" "$tmp/runs-$v"
	printf 'module gnarkspect.invalid/compare\n\ngo 1.19\n' >"$module/go.mod"
	write_packages "$module"
	(
		cd "$module" &&
			go get "$gnark@$v" >"$tmp/get.txt" 2>&1 &&
			go mod tidy >>"$tmp/get.txt" 2>&1 &&
			got=$(go list -m -f '{{.Version}}' "$gnark") &&
			{ [ "$got" = "$v" ] || { echo "gnark resolved to $got, want $v" >>"$tmp/get.txt"; false; }; }
	) || {
		cat "$tmp/get.txt" >&2
		fail "no module on gnark $v could be made"
	}
	# Compiled with their tests, and no test is run. broken/ is left out, and
	# ./... passes _noload/ by.
	(
		cd "$module" &&
			go test -count=1 -run '^$' $(go list ./... | grep -v '/broken$') >"$tmp/compile.txt" 2>&1
	) || {
		cat "$tmp/compile.txt" >&2
		fail "on gnark $v the packages this script runs the command on do not compile: the copies of example/ and internal/circuits/ and what this script writes next to them no longer fit"
	}
	n=0
	while read -r want cwd arguments; do
		n=$((n + 1))
		echo "$v $n $want $cwd $arguments"
	done < <(invocations) >>"$tmp/entries"
done

# Entries are run several at a time, and printed in the order of the list.
# An entry runs up to four commands at once, each a `go test` of its own.
at_once=$(($(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 4) / 2))
[ "$at_once" -ge 1 ] || at_once=1

differs=0
added=0
same=0
unfit=0
shown=""
started=()
print_started() {
	local entry v n run
	for entry in ${started[@]+"${started[@]}"}; do
		v=${entry%% *}
		n=${entry##* }
		run="$tmp/runs-$v/$n"
		[ -s "$run/verdict" ] || fail "gnark $v: entry $n of the list did not run"
		[ "$shown" = "$v" ] || echo "=== gnark $v"
		shown=$v
		cat "$run/printed"
		case $(cat "$run/verdict") in
		same) same=$((same + 1)) ;;
		added) added=$((added + 1)) ;;
		UNFIT) unfit=$((unfit + 1)) ;;
		*) differs=$((differs + 1)) ;;
		esac
	done
	started=()
}
while read -r v n want cwd arguments <&3; do
	# Split at spaces, and nothing else: no file name is made of a * here.
	set -f
	# shellcheck disable=SC2086
	compare_entry "$v" "$n" "$want" "$cwd" $arguments &
	set +f
	started+=("$v $n")
	if [ ${#started[@]} -ge "$at_once" ]; then
		wait
		print_started
	fi
done 3<"$tmp/entries"
wait
print_started

total=$((same + added + differs + unfit))
if [ "$unfit" -ne 0 ]; then
	fail "$unfit of $total invocations did not get the exit status the list has for them, from either build ($differs more differ): the packages or the list of this script no longer fit the working tree"
fi
# The comparison is made once its last line is printed: a reader that left
# before it did not get what the exit status is about.
if [ "$differs" -ne 0 ]; then
	echo "DIFFERS from $release: $differs of $total invocations ($added more only added lines), on gnark ${gnarks[*]}"
	compared=1
	exit 1
fi
echo "nothing $release did has changed: $same of $total invocations the same, $added only added lines, on gnark ${gnarks[*]}"
compared=1
