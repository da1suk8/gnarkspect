//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd

// Command inturn runs a check when the other checks running on this machine
// leave room for it. scripts/in-turn.sh builds it and starts it:
//
//	scripts/in-turn.sh go test ./...
//	scripts/in-turn.sh scripts/test-gnark-versions.sh v0.16.0
//	scripts/in-turn.sh -heavy <a command that starts dozens of go commands at once>
//
// Sessions that work on the same machine, each in its own checkout, run the
// same checks. Several `go test ./...` side by side do not slow each other
// down: most of a run is the tests of cmd/gnarkspect, which start the go
// command on one throwaway module after another. Next to a command that
// starts dozens of those at once, as the comparison with the last release
// does, they hardly move, and when such commands keep coming they reach the
// ten minutes the go command gives a package, which fails a run that has
// nothing wrong with it. Two such commands at once each take a quarter
// longer than one.
//
// So there are two kinds of run, and the two never run next to each other.
// Without -heavy, a command runs next to any number of others started
// without it. With -heavy, a command runs next to at most one other started
// with it. They are served in the order they asked: a command does not start
// while one of the other kind that asked before it is still waiting, and a
// heavy one not while any heavy one that asked before it is.
//
// The command is not changed. Once it may run, this program becomes the
// command (exec): same process, same arguments, same environment but for
// the one variable below, same standard input, output and error, and the
// exit status is the command's own. One thing of the Go runtime shows
// through: a signal that was ignored when the program started, other than
// SIGHUP and SIGINT, is back to its default action in the command
// (os/signal says why). Nothing is printed when there is nothing to wait
// for. While it waits, it says so on standard error, with the commands it
// waits for, and again every minute, or every GNARKSPECT_TURN_SAY_AGAIN
// seconds; every line of its own starts with "in-turn:".
//
// Every run has a file of its own, with one line about it, in a directory
// that every checkout of this user shares: $GNARKSPECT_TURN_DIR, or
// gnarkspect-turns under $XDG_CACHE_HOME when that is an absolute path, or
// under $HOME/.cache; a relative $GNARKSPECT_TURN_DIR is taken from the
// directory the run is started in. The run holds a lock (flock) on its file
// from when it asks until it has ended. The command and what it starts
// inherit the lock, on a descriptor numbered 197 or more, or the first free
// one from 10 when the hard limit of open files is below 198 (the Go runtime
// raises the soft limit to the hard one, and the command gets the limits it
// was started with): shell scripts open files of their own on 3 to 9. A
// command that closes that descriptor gives up its turn. The system gives the lock up when the last of them is gone,
// however they ended. A run that was killed therefore blocks nobody,
// waiting or running, and a process it left behind still counts as running.
// A file nobody holds is removed by the next run.
//
// A command started inside a run does not wait: the variable GNARKSPECT_TURN
// names the file of the run it is part of, and a run started with it, while
// that file is held, runs its command at once, with -heavy or without.
//
// This never keeps a check from running. If the directory cannot be made or
// written to, or there is no $HOME to put it in, the command runs at once,
// and so it does after 30 minutes of waiting, next to whatever is running;
// both are said on standard error. A run that waits because another one was
// stopped in the moment it read the files says that too, and runs after the
// same time. GNARKSPECT_TURN_WAIT=<seconds> sets another time than 30
// minutes.
//
// A command that is a file without "#!" and that the system cannot run is
// run by /bin/sh, as a shell runs it.
//
// Exit status: the command's. 2 when no command is given or an option is
// not known, 127 when the command is not found, 126 when it cannot be run.
package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const usage = "usage: scripts/in-turn.sh [-heavy] <command> [<argument>...]\n"

// heavyAtOnce is how many heavy commands may run next to each other.
const heavyAtOnce = 2

var (
	command []string // the command and its arguments
	heavy   bool     // started with -heavy
	kind    = "light"
	start   = time.Now()
	limit   = int64(30 * 60) // seconds to wait before running anyway
	again   = int64(60)      // seconds between two lines that say it still waits
	cwd     string           // the directory the run was started in
	dir     string           // where the runs have their files
	stamp   string           // <when it asked>-<pid>, the start of the name of this run's file

	// The file of this run and the lock on it, once it has one. A run that
	// goes on without a turn takes its file away first: it must not stay
	// behind as a run that waits.
	mine     string
	mineFile *os.File
)

func main() {
	args := os.Args[1:]
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		option := args[0]
		args = args[1:]
		if option == "--" {
			break
		}
		if option != "-heavy" && option != "--heavy" {
			fmt.Fprintf(os.Stderr, "in-turn: unknown option %s\n%s", option, usage)
			os.Exit(2)
		}
		heavy, kind = true, "heavy"
	}
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	command = args

	secondsFromEnv("GNARKSPECT_TURN_WAIT", &limit, "waiting up to %d s")
	secondsFromEnv("GNARKSPECT_TURN_SAY_AGAIN", &again, "saying it again every %d s")

	cwd, _ = os.Getwd()
	if cwd == "" {
		cwd = "?"
	}
	dir = os.Getenv("GNARKSPECT_TURN_DIR")
	if dir == "" {
		cache := os.Getenv("XDG_CACHE_HOME")
		if !strings.HasPrefix(cache, "/") {
			home := os.Getenv("HOME")
			if home == "" {
				withoutTurn("no home directory to keep the turns in")
			}
			cache = home + "/.cache"
		}
		dir = cache + "/gnarkspect-turns"
	}
	if !strings.HasPrefix(dir, "/") {
		dir = cwd + "/" + dir
	}
	// The directory and the one it is in, and no more: a $HOME that is not
	// there is not made.
	if !isDir(dir) {
		why := ""
		for _, d := range []string{filepath.Dir(dir), dir} {
			if isDir(d) {
				continue
			}
			if err := syscall.Mkdir(d, 0o777); err != nil {
				why = d + ": " + err.Error()
			}
		}
		if !isDir(dir) {
			withoutTurn("cannot make " + why)
		}
	}

	// Inside a run that is still there, the command runs at once. The
	// variable alone does not say so: a run that is over may have left it
	// behind.
	if inside := os.Getenv("GNARKSPECT_TURN"); isRunningFileOfDir(inside) && held(inside) {
		run()
	}

	// The files are <when it asked>-<pid>.<heavy or light>.<waiting or
	// running>.
	stamp = fmt.Sprintf("%015d-%07d", time.Now().UnixMilli(), os.Getpid())
	withList(func() {
		path := fmt.Sprintf("%s/%s.%s.waiting", dir, stamp, kind)
		line := fmt.Sprintf("pid %d, asked at %s, in %s: %s\n",
			os.Getpid(), time.Now().Format("15:04:05"), flat(cwd), flat(strings.Join(command, " ")))
		f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0o666)
		if err == nil {
			err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
			if err == nil {
				_, err = f.WriteString(line)
			}
			if err != nil {
				f.Close()
			}
		}
		if err != nil {
			os.Remove(path)
			withoutTurn("cannot make a file in " + dir + ": " + reason(err))
		}
		mine, mineFile = path, f
	})

	var said time.Time // when it last said that it waits
	for {
		way := inTheWay(false)
		if len(way) == 0 {
			break
		}
		waited := seconds(time.Since(start))
		if waited >= limit {
			inTheWay(true)
			say("waited %d s and runs now, next to: %s", waited, shown(way))
			said = time.Time{}
			break
		}
		if said.IsZero() {
			say("waiting for: %s", shown(way))
			said = time.Now()
		} else if seconds(time.Since(said)) >= again {
			say("still waiting after %d s for: %s", waited, shown(way))
			said = time.Now()
		}
		time.Sleep(500 * time.Millisecond)
	}
	if !said.IsZero() {
		say("running after %d s", seconds(time.Since(start)))
	}

	keepLock()
	os.Setenv("GNARKSPECT_TURN", mine)
	run()
}

func say(format string, a ...interface{}) {
	fmt.Fprintf(os.Stderr, "in-turn: "+format+"\n", a...)
}

func seconds(d time.Duration) int64 { return int64(d / time.Second) }

// secondsFromEnv sets n to the number of seconds in the variable, when it
// holds one. When it holds something else, that is said, with what goes on
// instead.
func secondsFromEnv(variable string, n *int64, instead string) {
	v := os.Getenv(variable)
	if v == "" {
		return
	}
	m, err := strconv.ParseInt(v, 10, 64)
	if err != nil || strings.Trim(v, "0123456789") != "" {
		say("%s is not a number of seconds; "+instead, variable, *n)
		return
	}
	*n = m
}

// flat is s on one line of text, whatever it holds.
func flat(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c < 0x20 || c > 0x7e {
			b[i] = '?'
		}
	}
	if len(b) > 160 {
		return string(b[:160]) + "..."
	}
	return string(b)
}

// reason is what the system says went wrong, without the call it said it of.
func reason(err error) string {
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return errno.Error()
	}
	var e *exec.Error
	if errors.As(err, &e) {
		return e.Err.Error()
	}
	return err.Error()
}

func isDir(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

// run becomes the command. It returns only if the command cannot be
// started, and then it exits.
func run() {
	path, err := exec.LookPath(command[0])
	if errors.Is(err, exec.ErrDot) {
		err = nil // found in the current directory through $PATH, as a shell finds it
	}
	if err == nil {
		err = syscall.Exec(path, command, os.Environ())
	}
	if errors.Is(err, syscall.ENOEXEC) {
		err = syscall.Exec("/bin/sh", append([]string{"sh", path}, command[1:]...), os.Environ())
	}
	status := 126
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, exec.ErrNotFound) {
		status = 127
	}
	say("cannot run %s: %s", flat(command[0]), reason(err))
	os.Exit(status)
}

func withoutTurn(why string) {
	say("%s; running without waiting", why)
	if mineFile != nil {
		os.Remove(mine)
		mineFile.Close()
	}
	run()
}

// held tells whether some process has the lock on the file. Asking for the
// lock on a descriptor of our own tells: we get it only when nobody has it.
func held(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	return syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil
}

// isRunningFileOfDir tells whether path names the file of a run of dir
// that is running.
func isRunningFileOfDir(path string) bool {
	m := runFile.FindStringSubmatch(strings.TrimPrefix(path, dir+"/"))
	return strings.HasPrefix(path, dir+"/") && m != nil && m[3] == "running"
}

// withList runs do while this run holds the lock on the file "list". The
// files of the runs are read, made, renamed and removed only so, and for a
// moment at a time. The lock is asked for again and again and never waited
// in: a run that was stopped while it held it must not stop this one for
// good, or without a word.
func withList(do func()) {
	list, err := os.OpenFile(dir+"/list", os.O_RDWR|os.O_CREATE|os.O_APPEND, 0o666)
	if err != nil {
		withoutTurn("cannot open " + dir + "/list: " + reason(err))
	}
	defer list.Close()
	asked, told := time.Now(), false
	for syscall.Flock(int(list.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		waited := seconds(time.Since(asked))
		if waited >= 5 && seconds(time.Since(start)) >= limit {
			withoutTurn(fmt.Sprintf("%s/list has been held for %d s by another run", dir, waited))
		}
		if waited >= 5 && !told {
			say("waiting for %s/list, which another run holds", dir)
			told = true
		}
		time.Sleep(50 * time.Millisecond)
	}
	do()
}

var runFile = regexp.MustCompile(`^([0-9]+-[0-9]+)\.(heavy|light)\.(waiting|running)$`)

// inTheWay returns the runs that are in the way of this one, as texts.
// With none, or when told to start anyway, this run becomes a running one
// before the list is let go of.
func inTheWay(startAnyway bool) []string {
	var way []string
	withList(func() {
		entries, err := os.ReadDir(dir)
		if err != nil {
			withoutTurn("cannot read " + dir + ": " + reason(err))
		}
		var heavyRunning []string
		for _, e := range entries {
			m := runFile.FindStringSubmatch(e.Name())
			if m == nil {
				continue
			}
			asked, itsKind, state := m[1], m[2], m[3]
			if asked == stamp {
				continue
			}
			path := dir + "/" + e.Name()
			if !held(path) {
				os.Remove(path)
				continue
			}
			if state == "waiting" && asked > stamp {
				continue
			}
			if !heavy && itsKind == "light" {
				continue
			}
			text := e.Name()
			if b, err := os.ReadFile(path); err == nil {
				if line := strings.SplitN(string(b), "\n", 2)[0]; line != "" {
					text = flat(line)
				}
			}
			if itsKind == "heavy" {
				text = "heavy, " + text
			}
			if state == "waiting" {
				text = "waiting before this one: " + text
			}
			if heavy && itsKind == "heavy" && state == "running" {
				heavyRunning = append(heavyRunning, text)
			} else {
				way = append(way, text)
			}
		}
		// Heavy ones that run are in the way of a heavy one only when there
		// are as many as may run at once.
		if len(heavyRunning) >= heavyAtOnce {
			way = append(way, heavyRunning...)
		}
		if len(way) == 0 || startAnyway {
			running := fmt.Sprintf("%s/%s.%s.running", dir, stamp, kind)
			if err := os.Rename(mine, running); err != nil {
				withoutTurn("cannot rename " + mine + ": " + reason(err))
			}
			mine = running
		}
	})
	return way
}

func shown(way []string) string {
	if len(way) > 3 {
		return strings.Join(way[:3], "; ") + fmt.Sprintf(" and %d more", len(way)-3)
	}
	return strings.Join(way, "; ")
}

// keepLock puts a copy of the descriptor that holds the lock where the
// command inherits it. The descriptor of mineFile is closed by exec, as
// every descriptor that Go opens is; dup2 makes a copy that stays open. It
// goes out of the way of the low numbers that shell scripts open files on (a
// command that opens a file on the descriptor the lock is on closes it, and
// the lock is gone with it): on the first free one from 197, or from 10
// when the limit of open files is lower. That limit is the hard one: the Go
// runtime has raised the soft limit to it, and exec gives the command its
// own back. Where not even 10 can be had, the copy goes on the first free
// descriptor, and that is said.
func keepLock() {
	fd := int(mineFile.Fd())
	var lim syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &lim); err != nil {
		withoutTurn("cannot keep the lock: " + reason(err))
	}
	for _, from := range []int{197, 10} {
		for n := from; uint64(n) < uint64(lim.Cur); n++ {
			var st syscall.Stat_t
			if syscall.Fstat(n, &st) != syscall.EBADF {
				continue // taken
			}
			if dup2(fd, n) == nil {
				return
			}
			break
		}
	}
	n, err := syscall.Dup(fd)
	if err != nil {
		withoutTurn("cannot keep the lock: " + reason(err))
	}
	say("no descriptor from 10 up is free; the lock stays on %d, and a command that opens a file on it gives up its turn", n)
}
