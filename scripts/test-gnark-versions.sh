#!/usr/bin/env bash
#
# Runs the whole test suite against gnark releases other than the one go.mod
# pins, then runs the example module.
#
#   scripts/test-gnark-versions.sh                  # every release in the list below
#   scripts/test-gnark-versions.sh v0.14.0 v0.16.3  # only these
#
# go.mod pins the oldest supported gnark on purpose (see docs/gnark-versions.md),
# so `go test ./...` alone says nothing about newer ones. For each version this
# script makes a throwaway module that pins that gnark and depends on this
# checkout, and runs gnarkspect's tests from there. That is the situation
# gnarkspect is in when it is added to somebody else's module, so the run also
# checks that depending on gnarkspect does not move the gnark version. The
# files of example/ are copied into the throwaway module and run there too,
# because they are what people copy into modules on other gnark versions.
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

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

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
			GNARKSPECT_WANT_GNARK="$v" go test -count=1 . "$module/..."
	); then
		:
	else
		failed+=("$v")
	fi
done

echo "=== example module (pins its own gnark)"
if ! (cd "$root/example" && go test -count=1 ./...); then
	failed+=("example")
fi

if [ ${#failed[@]} -ne 0 ]; then
	echo "FAILED: ${failed[*]}"
	exit 1
fi
echo "all passed: ${versions[*]} example"
