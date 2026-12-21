#!/bin/sh
#
# Runs a check when the other checks running on this machine leave room for
# it:
#
#   scripts/in-turn.sh go test ./...
#   scripts/in-turn.sh scripts/test-gnark-versions.sh v0.16.0
#   scripts/in-turn.sh -heavy <a command that starts dozens of go commands at once>
#
# What decides when is the program in internal/inturn; its package comment
# says how. This script builds it once for each version of its source, keeps
# it in gnarkspect-in-turn under $XDG_CACHE_HOME when that is an absolute
# path or under $HOME/.cache, and becomes it (exec), as the program becomes
# the command: the process, the exit status, the signals and standard input,
# output and error are the command's own. A version that is not used any
# more stays there; removing the directory is safe when no check is starting.
#
# It is built for this machine, whatever the caller's go settings say, in the
# environment or in the go env file. A program is kept only once it has run
# here and answered as this one does when it is given nothing to run. When
# it cannot be built, or does not answer so, the go command's errors are
# printed, then a line that says so, and the command runs at once, without
# waiting, as the program itself does when it cannot keep the turns.

usage='usage: scripts/in-turn.sh [-heavy] <command> [<argument>...]'

# without says that the turns cannot be kept and becomes the command.
without() {
	echo "in-turn: $1; running without waiting" >&2
	shift
	while [ $# -gt 0 ]; do
		case $1 in
		--) shift && break ;;
		-heavy | --heavy) shift ;;
		-*) printf 'in-turn: unknown option %s\n%s\n' "$1" "$usage" >&2 && exit 2 ;;
		*) break ;;
		esac
	done
	[ $# -gt 0 ] || { echo "$usage" >&2 && exit 2; }
	exec "$@"
}

root=$(cd "$(dirname "$0")/.." && pwd) || without "cannot find the checkout of $0" "$@"

case ${XDG_CACHE_HOME:-} in
/*) cache=$XDG_CACHE_HOME/gnarkspect-in-turn ;;
*) [ -n "${HOME:-}" ] || without "no home directory to keep the program in" "$@"
	cache=$HOME/.cache/gnarkspect-in-turn ;;
esac

# The program is named after the SHA-256 of its Go files and after the system
# it runs on. Some systems have shasum and no sha256sum.
if command -v sha256sum >/dev/null; then sum=sha256sum; else sum='shasum -a 256'; fi
key=$(cat "$root"/internal/inturn/*.go | $sum) && key=${key%% *} && [ -n "$key" ] ||
	without "cannot read internal/inturn" "$@"
program=$cache/$key-$(uname -s)-$(uname -m)

if [ ! -x "$program" ]; then
	# Under a name of its own until it is whole and has answered with its
	# usage and exit status 2.
	mkdir -p "$cache" &&
		(cd "$root" && GOENV=off GOOS= GOARCH= GOFLAGS= GOWORK=off go build -o "$program.$$" ./internal/inturn) &&
		{ "$program.$$" 2>/dev/null; [ $? -eq 2 ]; } &&
		mv -f "$program.$$" "$program" ||
		{ rm -f "$program.$$"; without "cannot build internal/inturn into a program that runs here" "$@"; }
fi
exec "$program" "$@"
