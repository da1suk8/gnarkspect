#!/usr/bin/env bash
#
# Runs the whole test suite against gnark releases other than the one go.mod
# pins, then runs the example module.
#
#   scripts/test-gnark-versions.sh                  # every release in the list below
#   scripts/test-gnark-versions.sh v0.14.0 v0.16.3  # only these
#   scripts/test-gnark-versions.sh master           # a branch or a commit of gnark
#
# go.mod pins the oldest supported gnark on purpose (see docs/gnark-versions.md),
# so `go test ./...` alone says nothing about newer ones. For each version this
# script makes a throwaway module that pins that gnark and depends on this
# checkout, and runs gnarkspect's tests from there. That is the situation
# gnarkspect is in when it is added to somebody else's module, so the run also
# checks that depending on gnarkspect does not move the gnark version. The
# files of example/ are copied into the throwaway module and run there too,
# because they are what people copy into modules on other gnark versions.
# Last, cmd/gnarkspect is run on the throwaway module, whose circuits are now
# the ones of example/: once as it is first tried, once with -each, once with
# its own report as the list of findings to accept, and once with -json. One of
# the circuits has a slice to size, so the run gets through only if the command
# takes that circuit from the GnarkspectCircuits function of example/. A run
# that names that circuit by its type has to end with the slice reported as
# empty. Then come the runs with -mutate, which solve the circuits example/
# gives a witness for in its GnarkspectWitnesses function: this gnark has to
# make the witness, call the hint example/ registers, and accept and reject the
# same replacements as every other release.
#
# Then the same gnark is asked what PLONK does with a public input that no
# constraint mentions. The test for that is internal/evidence/testdata/plonk.
# It runs in a second throwaway module, which pins the gnark and nothing else,
# with the one of its two setup files that this gnark compiles.
#
# After the versions that are supported comes one that is not: on a module
# pinning gnark v0.8.1 the command has to refuse, because adding gnarkspect
# there would move the module to v0.9.0. The module imports a package that
# v0.9.0 no longer has, so the command has to say so before it asks the go
# command to load the packages with gnarkspect added, which would fail first.
#
# Nothing in this repository is written to. A release may need a newer Go than
# the one installed; the go command fetches it (GOTOOLCHAIN=auto). The first run
# downloads every gnark listed.

set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
module=github.com/da1suk8/gnarkspect

versions=("$@")
if [ ${#versions[@]} -eq 0 ]; then
	versions=(v0.9.0 v0.9.1 v0.10.0 v0.11.0 v0.12.0 v0.13.0 v0.14.0 v0.15.0
		v0.16.0 v0.16.1 v0.16.2 v0.16.3 v0.16.4 v0.16.5)
fi

# A branch or a commit is turned into the pseudo-version it stands for. The run
# below then checks, as it does for a release, that go get settled on exactly
# that version.
for i in "${!versions[@]}"; do
	case ${versions[$i]} in
	v[0-9]*) ;;
	*)
		resolved=$(cd "$root" && go list -m -f '{{.Version}}' "github.com/consensys/gnark@${versions[$i]}")
		echo "gnark ${versions[$i]} is $resolved"
		versions[$i]=$resolved
		;;
	esac
done

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# The command is built once, from this checkout. What changes from one run to
# the next is the module it is pointed at.
cli="$tmp/gnarkspect"
(cd "$root" && go build -o "$cli" ./cmd/gnarkspect)

# check_cli <gnark version> runs the command in the current directory, whose
# package has to hold the circuits of example/. It is given no arguments, the
# way it is first tried. Checked are the exit status, the lines that depend on
# the circuits, the line that counts them, and that the command left go.mod and
# go.sum alone and no file of its own behind. SliceOfInputs has one public and
# three secret inputs when it is the circuit GnarkspectCircuits returns;
# compiled from its zero value it would be an error, and the exit status 2.
# The line of the unconstrained input has to start with where Nonce is declared
# in OneInputUnused, which the command finds by walking the circuit the way
# this gnark names its inputs.
#
# A run with -each has to print the same report. No circuit of example/ has
# two findings that share a line, so a line for each finding is the same
# lines; what the run shows is that this gnark compiles that way of listing
# them too.
#
# The report is then handed back with -allow, as the list of findings to
# accept. That run has to count them, list none and exit with 0.
#
# Then comes a run with -json. What it prints has to be the document alone,
# with the same finding at the same place and the exit status in it.
#
# The hint of example/ is called in two places. The report has to list both
# on one line under the finding about the hint, and the document has to have
# them with that finding.
#
# Then SliceOfInputs is named by its type, to be compiled from its zero
# value. The command tells a slice nobody sized by its being nil, so this
# gnark has to have left the slice nil when it compiled the circuit.
#
# Last come the runs with -mutate. OneHintOutputUnused and RemainderNotBounded
# have a witness. The first drops the remainder its hint returns, which can
# then be anything. In the second nothing moves while the witness is kept,
# and a run with -output Quotient has to find the quotient the circuit accepts
# in place of the right one. How many hints of its own a release calls for
# api.ToBinary is its business, so the lines are checked from the count of the
# mutations on. The report of that run, handed back with -allow, has to be
# accepted whole, and -json has to have the finding under its key.
#
# Each of these reports has to say what was not checked for: once for the run
# what -mutate or -output would have looked for, and under a circuit what a
# reason of its own kept from it. Three circuits of example/ have no witness,
# and OneHintOutputUnused has no public input Quotient.
check_cli() {
	local want=$1 before after out each status nonce first second calls allow="$tmp/allow.txt" errors="$tmp/stderr.txt"
	local counted='gnarkspect: 5 circuits in 1 package: 1 with unconstrained inputs, 1 with unused hint outputs, 0 could not be checked'
	local dropped='free-hint-output: output 1 of hint ".*\.divMod" can be 1 in place of 0 with every constraint still satisfied (inputs 15, 5)'
	local quotient='free-public-output: public input "Quotient" can be 2 in place of 3 for the same secret inputs, with outputs 0, 1 of hint ".*\.divMod" 2, 7 in place of 3, 2 (inputs 17, 5)'
	nonce=$(awk '/^type OneInputUnused /{found=1} found && /Nonce /{print NR; exit}' circuit.go)
	# The two lines the circuits pass divMod to NewHint at, and how the line
	# under a finding about the hint lists them.
	read -r first second < <(awk '/NewHint\(divMod, /{printf "%d ", NR}' circuit.go)
	calls="circuit.go:$first and circuit.go:$second"
	before=$(cat go.mod go.sum | cksum)
	out=$("$cli" 2>&1) && status=0 || status=$?
	after=$(cat go.mod go.sum | cksum)
	if [ "$status" -ne 1 ] ||
		[ "$before" != "$after" ] ||
		[ -e gnarkspect_generated_test.go ] ||
		! grep -q "^# $(go list .)\$" <<<"$out" ||
		! grep -q "^gnarkspect: gnark $want, R1CS, " <<<"$out" ||
		! grep -q "^circuit.go:$nonce: unconstrained-input: public input \"Nonce\" (wire 2) appears in no constraint\$" <<<"$out" ||
		! grep -q '^== SliceOfInputs$' <<<"$out" ||
		! grep -q ', 1 public and 3 secret inputs: 0 unconstrained; no hints$' <<<"$out" ||
		grep -q '^error: ' <<<"$out" ||
		! grep -q '^unused-hint-output: output 1 of hint ".*\.divMod" is read by no constraint and no other hint' <<<"$out" ||
		[ "$(grep -c "^note: hint \".*\.divMod\" is passed to NewHint at $calls; " <<<"$out")" -ne 1 ] ||
		! grep -q '^gnarkspect: no circuit was checked for free hint outputs or free public outputs: no-mutate (the run has no -mutate)$' <<<"$out" ||
		[ "$(grep -c '^gnarkspect: a circuit without a finding is not shown to be sound; ' <<<"$out")" -ne 1 ] ||
		grep -q -e '^gnarkspect: not checked for ' -e '^gnarkspect: checked in part for ' <<<"$out" ||
		! grep -q "^$counted\$" <<<"$out"; then
		echo "cmd/gnarkspect: exit status $status (want 1), or its output or the module is not as expected:" >&2
		echo "$out" >&2
		return 1
	fi

	each=$("$cli" -each 2>&1) && status=0 || status=$?
	after=$(cat go.mod go.sum | cksum)
	if [ "$status" -ne 1 ] ||
		[ "$before" != "$after" ] ||
		[ "$each" != "$out" ]; then
		echo "cmd/gnarkspect -each: exit status $status (want 1), or its report is not the one without -each, or the module is not as expected:" >&2
		echo "$each" >&2
		return 1
	fi

	printf '%s\n' "$out" >"$allow"
	out=$("$cli" -allow "$allow" 2>&1) && status=0 || status=$?
	after=$(cat go.mod go.sum | cksum)
	if [ "$status" -ne 0 ] ||
		[ "$before" != "$after" ] ||
		! grep -q ': 0 unconstrained, 1 allowed; ' <<<"$out" ||
		! grep -q ' hint outputs: 0 unused, 1 allowed$' <<<"$out" ||
		! grep -q '^gnarkspect: 5 circuits in 1 package: 0 with unconstrained inputs, 0 with unused hint outputs, 0 could not be checked$' <<<"$out" ||
		grep -q -e 'unconstrained-input: ' -e 'unused-hint-output: ' <<<"$out"; then
		echo "cmd/gnarkspect -allow: exit status $status (want 0), or its output or the module is not as expected:" >&2
		echo "$out" >&2
		return 1
	fi

	out=$("$cli" -json 2>"$errors") && status=0 || status=$?
	after=$(cat go.mod go.sum | cksum)
	if [ "$status" -ne 1 ] ||
		[ "$before" != "$after" ] ||
		[ -s "$errors" ] ||
		[ "$(head -c 1 <<<"$out")" != "{" ] ||
		[ "$(tail -n 1 <<<"$out")" != "}" ] ||
		! grep -q '^	"exit_status": 1,$' <<<"$out" ||
		! grep -q "\"package\": \"$(go list .)\"," <<<"$out" ||
		[ "$(grep -c "\"gnark\": \"$want\"," <<<"$out")" -ne 5 ] ||
		grep -q '"mutation' <<<"$out" ||
		! grep -q '"key": "unconstrained-input:Nonce",$' <<<"$out" ||
		! grep -q '"file": "circuit.go",$' <<<"$out" ||
		! grep -q "\"line\": $nonce,\$" <<<"$out" ||
		! grep -q '"key": "unused-hint-output:.*\.divMod#1",$' <<<"$out" ||
		! grep -q '"output": 1,$' <<<"$out" ||
		[ "$(grep -c '"call_sites": \[$' <<<"$out")" -ne 1 ] ||
		[ "$(grep -c "\"line\": $first,\$" <<<"$out")" -ne 1 ] ||
		[ "$(grep -c "\"line\": $second,\$" <<<"$out")" -ne 1 ] ||
		grep -q -e 'note: ' -e '"errors": ' <<<"$out"; then
		echo "cmd/gnarkspect -json: exit status $status (want 1), or its output or the module is not as expected:" >&2
		echo "$out" >&2
		cat "$errors" >&2
		return 1
	fi

	out=$("$cli" -circuit SliceOfInputs 2>&1) && status=0 || status=$?
	after=$(cat go.mod go.sum | cksum)
	if [ "$status" -ne 2 ] ||
		[ "$before" != "$after" ] ||
		! grep -q '^error: Terms: empty \[\]frontend\.Variable\. gnark leaves an empty slice out of the circuit, ' <<<"$out" ||
		grep -q '^gnarkspect: ' <<<"$out"; then
		echo "cmd/gnarkspect -circuit SliceOfInputs: exit status $status (want 2), or its output or the module is not as expected:" >&2
		echo "$out" >&2
		return 1
	fi

	# The unconstrained input is still there, hence the 1.
	out=$("$cli" -mutate 2>&1) && status=0 || status=$?
	after=$(cat go.mod go.sum | cksum)
	if [ "$status" -ne 1 ] ||
		[ "$before" != "$after" ] ||
		[ -e gnarkspect_generated_test.go ] ||
		grep -q '^error: ' <<<"$out" ||
		[ "$(grep -c '^gnarkspect: witness 1 of 1: ' <<<"$out")" -ne 2 ] ||
		! grep -q '^gnarkspect: witness 1 of 1: 1 hint call; 15 of 15 mutations tried: 2 accepted$' <<<"$out" ||
		! grep -q "^$dropped\$" <<<"$out" ||
		[ "$(grep -c "^note: hint \".*\.divMod\" is passed to NewHint at $calls; " <<<"$out")" -ne 1 ] ||
		! grep -q '^gnarkspect: witness 1 of 1: .* left as they are; 17 of 17 mutations tried: 0 accepted$' <<<"$out" ||
		grep -q 'free-public-output' <<<"$out" ||
		! grep -q '^gnarkspect: no circuit was checked for free public outputs: no-output (the run has no -output)$' <<<"$out" ||
		[ "$(grep -c '^gnarkspect: not checked for free hint outputs or free public outputs: no-witness (' <<<"$out")" -ne 3 ] ||
		[ "$(grep -c -e '^gnarkspect: not checked for ' -e '^gnarkspect: checked in part for ' <<<"$out")" -ne 3 ] ||
		[ "$(grep -c '^gnarkspect: a circuit without a finding is not shown to be sound; ' <<<"$out")" -ne 1 ] ||
		! grep -q "^$counted; 2 mutated: 1 with free hint outputs, 0 with free public outputs\$" <<<"$out"; then
		echo "cmd/gnarkspect -mutate: exit status $status (want 1), or its output or the module is not as expected:" >&2
		echo "$out" >&2
		return 1
	fi

	out=$("$cli" -mutate -output Quotient 2>&1) && status=0 || status=$?
	after=$(cat go.mod go.sum | cksum)
	if [ "$status" -ne 1 ] ||
		[ "$before" != "$after" ] ||
		grep -q '^error: ' <<<"$out" ||
		! grep -q "^$dropped\$" <<<"$out" ||
		! grep -q '^gnarkspect: witness 1 of 1: .* left as they are, "Quotient" named as an output; 71 of 71 mutations tried: 1 accepted$' <<<"$out" ||
		! grep -q "^$quotient\$" <<<"$out" ||
		grep -q '^gnarkspect: no circuit was checked for ' <<<"$out" ||
		[ "$(grep -c '^gnarkspect: not checked for free hint outputs or free public outputs: no-witness (' <<<"$out")" -ne 3 ] ||
		[ "$(grep -c '^gnarkspect: not checked for free public outputs: no-output (' <<<"$out")" -ne 1 ] ||
		[ "$(grep -c -e '^gnarkspect: not checked for ' -e '^gnarkspect: checked in part for ' <<<"$out")" -ne 4 ] ||
		[ "$(grep -c '^gnarkspect: a circuit without a finding is not shown to be sound; ' <<<"$out")" -ne 1 ] ||
		! grep -q "^$counted; 2 mutated: 1 with free hint outputs, 1 with free public outputs\$" <<<"$out"; then
		echo "cmd/gnarkspect -mutate -output Quotient: exit status $status (want 1), or its output or the module is not as expected:" >&2
		echo "$out" >&2
		return 1
	fi

	printf '%s\n' "$out" >"$allow"
	out=$("$cli" -mutate -output Quotient -allow "$allow" 2>&1) && status=0 || status=$?
	after=$(cat go.mod go.sum | cksum)
	if [ "$status" -ne 0 ] ||
		[ "$before" != "$after" ] ||
		! grep -q ': 0 unconstrained, 1 allowed; ' <<<"$out" ||
		! grep -q ' mutations tried: 2 accepted; 1 finding allowed$' <<<"$out" ||
		! grep -q ' mutations tried: 1 accepted; 1 finding allowed$' <<<"$out" ||
		! grep -q '; 2 mutated: 0 with free hint outputs, 0 with free public outputs$' <<<"$out" ||
		grep -q -e 'unconstrained-input: ' -e 'unused-hint-output: ' -e 'free-hint-output: ' -e 'free-public-output: ' <<<"$out"; then
		echo "cmd/gnarkspect -mutate -output Quotient -allow: exit status $status (want 0), or its output or the module is not as expected:" >&2
		echo "$out" >&2
		return 1
	fi

	# A name no circuit with a witness has is a mistake in the command line.
	out=$("$cli" -mutate -output Quotent 2>&1) && status=0 || status=$?
	if [ "$status" -ne 2 ] ||
		! grep -q '^gnarkspect: -output Quotent: no circuit that has a witness has a public input of that name$' <<<"$out"; then
		echo "cmd/gnarkspect -mutate -output Quotent: exit status $status (want 2), or its output is not as expected:" >&2
		echo "$out" >&2
		return 1
	fi

	out=$("$cli" -json -mutate -output Quotient 2>"$errors") && status=0 || status=$?
	after=$(cat go.mod go.sum | cksum)
	if [ "$status" -ne 1 ] ||
		[ "$before" != "$after" ] ||
		[ -s "$errors" ] ||
		[ "$(head -c 1 <<<"$out")" != "{" ] ||
		[ "$(tail -n 1 <<<"$out")" != "}" ] ||
		! grep -q '^	"exit_status": 1,$' <<<"$out" ||
		! grep -q '"with_free_hint_outputs": 1,$' <<<"$out" ||
		! grep -q '"with_free_public_outputs": 1$' <<<"$out" ||
		[ "$(grep -c '"witness": 1,$' <<<"$out")" -ne 2 ] ||
		! grep -q '"key": "free-hint-output:.*\.divMod#1",$' <<<"$out" ||
		! grep -q '"key": "free-public-output:Quotient@.*\.divMod#0,1",$' <<<"$out" ||
		! grep -q '"public_to": "2",$' <<<"$out" ||
		grep -q -e '"errors": ' -e '"error": ' <<<"$out"; then
		echo "cmd/gnarkspect -json -mutate -output Quotient: exit status $status (want 1), or its output or the module is not as expected:" >&2
		echo "$out" >&2
		cat "$errors" >&2
		return 1
	fi
	printf 'ok  \tcmd/gnarkspect on a module pinning gnark %s\n' "$want"
}

# check_plonk <gnark version> runs the test of internal/evidence/testdata/plonk
# against that gnark, in a throwaway module of its own. A PLONK setup is
# written one way up to gnark v0.9.1 and another way from v0.10.0 on, and the
# test has a setup file for each. Which one fits is read off the gnark that was
# fetched, by whether it has the package the newer way takes its SRS from, so
# that a commit between two releases gets the right one as well.
#
# Every step is joined with &&, for the reason given at the loop below.
check_plonk() {
	local want=$1 src="$root/internal/evidence/testdata/plonk" dir="$tmp/plonk-$1" gnark got setup
	mkdir -p "$dir" &&
		printf 'module gnarkspect.invalid/plonk\n\ngo 1.19\n' >"$dir/go.mod" &&
		(
			cd "$dir" &&
				go get "github.com/consensys/gnark@$want" &&
				gnark=$(go list -m -f '{{.Dir}}' github.com/consensys/gnark) &&
				if [ -d "$gnark/test/unsafekzg" ]; then setup=v0.10; else setup=v0.9; fi &&
				cp "$src/plonk_test.go" "$src/$setup/setup.go" . &&
				go mod tidy &&
				got=$(go list -m -f '{{.Version}}' github.com/consensys/gnark) &&
				{ [ "$got" = "$want" ] || { echo "gnark resolved to $got, want $want" >&2; false; }; } &&
				go test -count=1 .
		)
}

failed=()
for v in "${versions[@]}"; do
	echo "=== gnark $v"
	dir="$tmp/$v"
	mkdir -p "$dir"
	cat >"$dir/go.mod" <<MOD
module gnarkspect.invalid/compat

go 1.19

require $module v0.0.0

replace $module => $root
MOD
	# Every step is joined with &&. This subshell is the condition of an if, and
	# bash ignores `set -e` there, inside the subshell too. Without the &&, a
	# failed `go get` or version check would be skipped over and the exit
	# status of the last command alone would decide the result.
	if (
		cd "$dir" &&
			go get -t "github.com/consensys/gnark@$v" "$module/..." &&
			# go get must have settled on exactly the gnark that was asked for.
			got=$(go list -m -f '{{.Version}}' github.com/consensys/gnark) &&
			{ [ "$got" = "$v" ] || { echo "gnark resolved to $got, want $v" >&2; false; }; } &&
			cp "$root"/example/*.go . &&
			sed -i.bak "s/pinnedGnark = \"[^\"]*\"/pinnedGnark = \"$v\"/" gnarkspect_test.go &&
			rm gnarkspect_test.go.bak &&
			GNARKSPECT_WANT_GNARK="$v" go test -count=1 . "$module/..." &&
			check_cli "$v" &&
			check_plonk "$v"
	); then
		:
	else
		failed+=("$v")
	fi
done

echo "=== example module (pins its own gnark)"
if ! (
	cd "$root/example" &&
		go test -count=1 ./... &&
		check_cli "$(go list -m -f '{{.Version}}' github.com/consensys/gnark)"
); then
	failed+=("example")
fi

echo "=== gnark v0.8.1 (not supported: the command has to refuse)"
dir="$tmp/unsupported"
mkdir -p "$dir"
cat >"$dir/go.mod" <<MOD
module gnarkspect.invalid/unsupported

go 1.19
MOD
cat >"$dir/circuit.go" <<GO
package unsupported

import (
	"github.com/consensys/gnark/backend/hint"
	"github.com/consensys/gnark/frontend"
)

// Gone from gnark v0.9.0.
var _ hint.Function

type Square struct {
	X frontend.Variable \`gnark:",public"\`
	Y frontend.Variable
}

func (c *Square) Define(api frontend.API) error {
	api.AssertIsEqual(api.Mul(c.Y, c.Y), c.X)
	return nil
}
GO
if ! (
	cd "$dir" &&
		go get github.com/consensys/gnark@v0.8.1 &&
		go mod tidy &&
		before=$(cat go.mod go.sum | cksum) &&
		{ out=$("$cli" . 2>&1) && status=0 || status=$?; } &&
		after=$(cat go.mod go.sum | cksum) &&
		if [ "$status" -ne 2 ] || [ "$before" != "$after" ] ||
			! grep -q 'uses gnark v0.8.1, and adding gnarkspect would move it to v0.9.0' <<<"$out"; then
			echo "cmd/gnarkspect: exit status $status (want 2), or its output or the module is not as expected:" >&2
			echo "$out" >&2
			false
		else
			printf 'ok  \tcmd/gnarkspect refuses a module pinning gnark v0.8.1\n'
		fi
); then
	failed+=("unsupported")
fi

if [ ${#failed[@]} -ne 0 ]; then
	echo "FAILED: ${failed[*]}"
	exit 1
fi
echo "all passed: ${versions[*]} example unsupported"
