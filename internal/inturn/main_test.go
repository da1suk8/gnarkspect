//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd

// Tests of the program that scripts/in-turn.sh builds and starts, and of
// the script. They run the program on commands that do nothing but wait for
// a file, so what is tested is when a command starts, and each test keeps
// its runs in a directory of its own.
package main_test

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// patience is how long a test waits for something that has to happen. The
// tests run next to the rest of the suite, on a machine that may be busy.
const patience = 2 * time.Minute

// program is the program built from this directory, for the tests.
var program string

func TestMain(m *testing.M) {
	// The test binary is also a command that the tests run through the
	// program: one that closes every descriptor from 3 to 196.
	if name := os.Getenv("IN_TURN_TEST_CLOSER"); name != "" {
		closer(name)
	}
	tmp, err := os.MkdirTemp("", "in-turn-test")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	program = filepath.Join(tmp, "in-turn")
	if out, err := exec.Command("go", "build", "-o", program, ".").CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "go build: %v\n%s", err, out)
		os.RemoveAll(tmp)
		os.Exit(2)
	}
	status := m.Run()
	os.RemoveAll(tmp)
	os.Exit(status)
}

// turns is one directory of runs and the commands a test started in it.
type turns struct {
	t   *testing.T
	dir string // GNARKSPECT_TURN_DIR
	tmp string // where the commands leave and look for their files
	all []*run
}

func newTurns(t *testing.T) *turns {
	t.Helper()
	t.Parallel()
	u := &turns{t: t, dir: filepath.Join(t.TempDir(), "turns"), tmp: t.TempDir()}
	// At the end every command is let go, the ones that still wait for
	// another one included, and then every run has to end.
	t.Cleanup(func() {
		for _, r := range u.all {
			u.release(r.name)
		}
		for _, r := range u.all {
			select {
			case <-r.done:
			case <-time.After(patience):
				r.cmd.Process.Kill()
				t.Errorf("%s did not end; standard error:\n%s", r.name, r.stderr.String())
			}
		}
	})
	return u
}

// lockedBuffer is what a run wrote so far, readable while it still runs.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// run is one program that was started.
type run struct {
	t      *testing.T
	name   string
	cmd    *exec.Cmd
	stdout lockedBuffer
	stderr lockedBuffer
	done   chan struct{}
	err    error
}

// environ is the environment of the tests without the variables of the
// program, whatever the tests themselves were started through.
func environ() []string {
	var env []string
	for _, v := range os.Environ() {
		if !strings.HasPrefix(v, "GNARKSPECT_TURN") {
			env = append(env, v)
		}
	}
	return env
}

// command returns the program with these arguments, not started. The
// environment has the directory of the test, then the variables of env.
func (u *turns) command(env []string, args ...string) *exec.Cmd {
	u.t.Helper()
	cmd := exec.Command(program, args...)
	cmd.Env = append(environ(), "GNARKSPECT_TURN_DIR="+u.dir)
	cmd.Env = append(cmd.Env, env...)
	cmd.Dir = u.tmp
	return cmd
}

func (u *turns) start(name string, env []string, args ...string) *run {
	u.t.Helper()
	return u.launch(name, u.command(env, args...))
}

// startUnderLimit is start, with the program and its command under the
// limit of open files that `ulimit <limit>` sets in a shell: "-n 20" sets
// both the soft and the hard one, "-S -n 100" the soft one.
func (u *turns) startUnderLimit(name string, limit string, args ...string) *run {
	u.t.Helper()
	cmd := u.command(nil, args...)
	sh, err := exec.LookPath("sh")
	if err != nil {
		u.t.Fatal(err)
	}
	cmd.Path = sh
	cmd.Args = append([]string{"sh", "-c", `ulimit $0 && exec "$@"`, limit}, cmd.Args...)
	return u.launch(name, cmd)
}

func (u *turns) launch(name string, cmd *exec.Cmd) *run {
	u.t.Helper()
	r := &run{t: u.t, name: name, cmd: cmd, done: make(chan struct{})}
	r.cmd.Stdout = &r.stdout
	r.cmd.Stderr = &r.stderr
	if err := r.cmd.Start(); err != nil {
		u.t.Fatal(err)
	}
	go func() {
		r.err = r.cmd.Wait()
		close(r.done)
	}()
	u.all = append(u.all, r)
	return r
}

// untilFile is a shell loop that ends when the file $1.go is there. It ends
// by itself as well, after some minutes: a test binary that is stopped
// before its cleanup leaves its commands behind, and they hold the run of
// whatever the tests were started through.
const untilFile = `i=0; while [ ! -e "$1.go" ] && [ "$i" -lt 4800 ]; do sleep 0.05; i=$((i + 1)); done`

// hold starts a command through the program that writes <name>.started
// when it runs, then waits until release(name), then ends. With heavy it is
// started with -heavy.
func (u *turns) hold(name string, heavy bool, env ...string) *run {
	u.t.Helper()
	args := []string{"sh", "-c", `: > "$1.started"; ` + untilFile, "sh", name}
	if heavy {
		args = append([]string{"-heavy"}, args...)
	}
	return u.start(name, env, args...)
}

func (u *turns) release(name string) {
	if err := os.WriteFile(filepath.Join(u.tmp, name+".go"), nil, 0o644); err != nil {
		u.t.Error(err)
	}
}

func (u *turns) started(name string) bool {
	_, err := os.Stat(filepath.Join(u.tmp, name+".started"))
	return err == nil
}

// until waits for what has to happen and fails the test when it does not.
func until(t *testing.T, what string, happened func() bool, runs ...*run) {
	t.Helper()
	deadline := time.Now().Add(patience)
	for !happened() {
		if time.Now().After(deadline) {
			for _, r := range runs {
				t.Logf("%s wrote on standard error:\n%s", r.name, r.stderr.String())
			}
			t.Fatalf("after %v: not yet %s", patience, what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func (u *turns) untilStarted(r *run) {
	u.t.Helper()
	until(u.t, r.name+" running", func() bool { return u.started(r.name) }, r)
}

// untilWaiting waits until the run said that it waits, with this text in
// what it waits for, and checks that its command has not started.
func (u *turns) untilWaiting(r *run, forWhat string) {
	u.t.Helper()
	until(u.t, r.name+` saying "waiting for: ...`+forWhat+`"`, func() bool {
		if u.started(r.name) {
			u.t.Fatalf("%s started where it had to wait for %q; standard error:\n%s", r.name, forWhat, r.stderr.String())
		}
		for _, line := range strings.Split(r.stderr.String(), "\n") {
			if strings.HasPrefix(line, "in-turn: waiting for: ") && strings.Contains(line, forWhat) {
				return true
			}
		}
		return false
	}, r)
	if u.started(r.name) {
		u.t.Fatalf("%s says that it waits and its command has started", r.name)
	}
}

func (r *run) untilEnded() {
	r.t.Helper()
	select {
	case <-r.done:
	case <-time.After(patience):
		r.t.Fatalf("after %v: %s has not ended; standard error:\n%s", patience, r.name, r.stderr.String())
	}
}

func (r *run) status() int {
	r.t.Helper()
	r.untilEnded()
	var exit *exec.ExitError
	if errors.As(r.err, &exit) {
		return exit.ExitCode()
	}
	if r.err != nil {
		r.t.Fatalf("%s: %v", r.name, r.err)
	}
	return 0
}

// silent fails the test when the run wrote a line of its own.
func (r *run) silent() {
	r.t.Helper()
	if s := r.stderr.String(); strings.Contains(s, "in-turn:") {
		r.t.Errorf("%s had nothing to wait for and wrote:\n%s", r.name, s)
	}
}

// lock takes the lock on the file at path, made if it is not there, the
// way a run holds its files, until the function it returns is called or
// the test ends.
func lock(t *testing.T, path string) (unlock func()) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatalf("flock %s: %v", path, err)
	}
	return func() { f.Close() }
}

func TestInTurnIsTheCommand(t *testing.T) {
	u := newTurns(t)
	cmd := u.command(nil, "sh", "-c", `cat; echo "to standard error" >&2; echo "$GNARKSPECT_TURN" > turn; echo "$$" > pid; exit 7`)
	cmd.Stdin = strings.NewReader("from standard input\n")
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 7 {
		t.Errorf("the command exits with 7; got %v", err)
	}
	if got := stdout.String(); got != "from standard input\n" {
		t.Errorf("standard output: %q", got)
	}
	if got := stderr.String(); got != "to standard error\n" {
		t.Errorf("standard error: %q", got)
	}
	// The command is the process that was started.
	pid, err := os.ReadFile(filepath.Join(u.tmp, "pid"))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := strings.TrimSpace(string(pid)), strconv.Itoa(cmd.Process.Pid); got != want {
		t.Errorf("the command ran as process %s, want %s, the one that was started", got, want)
	}
	// The command is told which run it is part of, and that run is a file of
	// the directory, a light and a running one.
	turn, err := os.ReadFile(filepath.Join(u.tmp, "turn"))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(string(turn)); filepath.Dir(got) != u.dir || !strings.HasSuffix(got, ".light.running") {
		t.Errorf("GNARKSPECT_TURN in the command: %q, want a file <...>.light.running of %s", got, u.dir)
	}
}

func TestInTurnOwnExitStatus(t *testing.T) {
	u := newTurns(t)
	notRunnable := filepath.Join(u.tmp, "not-runnable")
	if err := os.WriteFile(notRunnable, []byte("text\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	notThere := filepath.Join(u.tmp, "not-there")
	for _, c := range []struct {
		name   string
		args   []string
		status int
		stderr string
	}{
		{"no command", nil, 2, "usage: scripts/in-turn.sh [-heavy] <command> [<argument>...]\n"},
		{"only the option", []string{"-heavy"}, 2, "usage: scripts/in-turn.sh [-heavy] <command> [<argument>...]\n"},
		{"unknown option", []string{"-alone", "true"}, 2, "in-turn: unknown option -alone\nusage: scripts/in-turn.sh [-heavy] <command> [<argument>...]\n"},
		{"command not found", []string{"no-such-command-of-in-turn-test"}, 127, "in-turn: cannot run no-such-command-of-in-turn-test: executable file not found in $PATH\n"},
		{"path not there", []string{notThere}, 127, "in-turn: cannot run " + notThere + ": no such file or directory\n"},
		{"command not runnable", []string{"-heavy", notRunnable}, 126, "in-turn: cannot run " + notRunnable + ": permission denied\n"},
		{"command after two dashes", []string{"--", "sh", "-c", "exit 3"}, 3, ""},
	} {
		r := u.start(c.name, nil, c.args...)
		if got := r.status(); got != c.status {
			t.Errorf("%s: exit status %d, want %d", c.name, got, c.status)
		}
		if got := r.stderr.String(); got != c.stderr {
			t.Errorf("%s: standard error %q, want %q", c.name, got, c.stderr)
		}
	}
}

func TestInTurnFileWithoutAFirstLine(t *testing.T) {
	u := newTurns(t)
	file := filepath.Join(u.tmp, "no-first-line")
	if err := os.WriteFile(file, []byte("echo \"ran as $0 with $1\"; exit 4\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	r := u.start("r", nil, file, "an argument")
	if got := r.status(); got != 4 {
		t.Errorf("exit status %d, want the file's 4", got)
	}
	if got, want := r.stdout.String(), "ran as "+file+" with an argument\n"; got != want {
		t.Errorf("standard output %q, want %q: a shell runs such a file with sh", got, want)
	}
	if got := r.stderr.String(); got != "" {
		t.Errorf("standard error %q", got)
	}
}

func TestInTurnLightRunsNextToLight(t *testing.T) {
	u := newTurns(t)
	a := u.hold("a", false)
	u.untilStarted(a)
	b := u.hold("b", false)
	u.untilStarted(b)
	c := u.hold("c", false)
	u.untilStarted(c)
	for _, r := range []*run{a, b, c} {
		u.release(r.name)
		if got := r.status(); got != 0 {
			t.Errorf("%s: exit status %d", r.name, got)
		}
		r.silent()
	}
}

func TestInTurnTwoHeavyAtOnce(t *testing.T) {
	u := newTurns(t)
	a := u.hold("a", true)
	u.untilStarted(a)
	b := u.hold("b", true)
	u.untilStarted(b)
	c := u.hold("c", true)
	u.untilWaiting(c, "heavy, pid ")

	// One of the two ends: the third runs next to the other.
	u.release("a")
	a.untilEnded()
	u.untilStarted(c)
	a.silent()
	b.silent()
	if s := c.stderr.String(); !strings.Contains(s, "in-turn: running after ") {
		t.Errorf("c waited and did not say when it ran:\n%s", s)
	}
}

func TestInTurnHeavyBehindEarlierHeavy(t *testing.T) {
	u := newTurns(t)
	a := u.hold("a", true)
	u.untilStarted(a)
	b := u.hold("b", true)
	u.untilStarted(b)
	third := u.hold("third", true)
	u.untilWaiting(third, "heavy, pid ")
	fourth := u.hold("fourth", true)
	u.untilWaiting(fourth, "waiting before this one: heavy, pid ")

	// One place comes free. It is the third's, however often the fourth
	// asks: the fourth is still waiting when the third has it.
	u.release("a")
	u.untilStarted(third)
	if u.started("fourth") {
		t.Fatal("the fourth heavy run started next to two others")
	}
	u.release("b")
	u.untilStarted(fourth)
}

func TestInTurnSaysAgain(t *testing.T) {
	u := newTurns(t)
	holder := u.hold("holder", true)
	u.untilStarted(holder)
	waiting := u.hold("waiting", false, "GNARKSPECT_TURN_SAY_AGAIN=2")
	u.untilWaiting(waiting, "heavy, pid ")
	until(t, `waiting saying "still waiting after" twice`, func() bool {
		return strings.Count(waiting.stderr.String(), "\nin-turn: still waiting after ") >= 2
	}, waiting)
	// The first line says that it waits. Each one after it says for how
	// long, 2 s or more after the one before.
	lines := strings.Split(strings.TrimSuffix(waiting.stderr.String(), "\n"), "\n")
	before := int64(0)
	for _, line := range lines[1:] {
		var n int64
		if _, err := fmt.Sscanf(line, "in-turn: still waiting after %d s for: ", &n); err != nil || !strings.Contains(line, " s for: heavy, pid ") {
			t.Fatalf("line %q is not one that says it still waits for the heavy run:\n%s", line, waiting.stderr.String())
		}
		if n-before < 2 {
			t.Errorf("said it still waits after %d s, and before that after %d s: less than GNARKSPECT_TURN_SAY_AGAIN=2 apart:\n%s", n, before, waiting.stderr.String())
		}
		before = n
	}

	// A time that is not a number is said, and is not the time.
	patient := u.hold("patient", false, "GNARKSPECT_TURN_SAY_AGAIN=soon")
	u.untilWaiting(patient, "heavy, pid ")
	if s := patient.stderr.String(); !strings.Contains(s, "in-turn: GNARKSPECT_TURN_SAY_AGAIN is not a number of seconds; saying it again every 60 s\n") {
		t.Errorf("patient did not say what it made of GNARKSPECT_TURN_SAY_AGAIN=soon:\n%s", s)
	}
	u.release("holder")
	u.untilStarted(waiting)
	u.untilStarted(patient)
}

// runFiles are the files of runs in the directory of the test.
func (u *turns) runFiles() []string {
	u.t.Helper()
	entries, err := os.ReadDir(u.dir)
	if err != nil {
		u.t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		if e.Name() != "list" {
			names = append(names, e.Name())
		}
	}
	return names
}

func TestInTurnFileOfARunThatIsOverIsRemoved(t *testing.T) {
	u := newTurns(t)
	if got := u.start("one", nil, "true").status(); got != 0 {
		t.Fatalf("one: exit status %d", got)
	}
	// Nothing runs after the command to take its file away.
	one := u.runFiles()
	if len(one) != 1 || !strings.HasSuffix(one[0], ".light.running") {
		t.Fatalf("after one run the directory has %q, want the file of that run", one)
	}
	// The next run does, also for a run that was killed while it waited.
	killed := filepath.Join(u.dir, "000000000000001-0000001.heavy.waiting")
	if err := os.WriteFile(killed, []byte("pid 1, a run that was killed\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	two := u.start("two", nil, "-heavy", "true")
	if got := two.status(); got != 0 {
		t.Fatalf("two: exit status %d", got)
	}
	two.silent()
	got := u.runFiles()
	if len(got) != 1 || got[0] == one[0] || !strings.HasSuffix(got[0], ".heavy.running") {
		t.Errorf("after the second run the directory has %q, want only the file of the second run", got)
	}
}

func TestInTurnListHeldByAnotherRun(t *testing.T) {
	u := newTurns(t)
	// What a run does for a moment, held for as long as the test wants: the
	// state of a run that was stopped in that moment.
	unlock := lock(t, filepath.Join(u.dir, "list"))

	// With the usual limit a run says what it waits for and goes on waiting.
	patient := u.hold("patient", false)
	listHeld := "in-turn: waiting for " + filepath.Join(u.dir, "list") + ", which another run holds\n"
	until(t, "patient saying that the list is held", func() bool {
		return strings.Contains(patient.stderr.String(), listHeld)
	}, patient)
	// With a limit that is over by then, it runs.
	impatient := u.hold("impatient", false, "GNARKSPECT_TURN_WAIT=1")
	u.untilStarted(impatient)
	if s := impatient.stderr.String(); !strings.Contains(s, "/list has been held for ") || !strings.HasSuffix(s, " s by another run; running without waiting\n") {
		t.Errorf("impatient ran while the list was held without saying so:\n%s", s)
	}
	if u.started("patient") {
		t.Fatal("patient ran while the list was held, long before its limit")
	}
	if files := u.runFiles(); len(files) != 0 {
		t.Errorf("impatient left %q behind", files)
	}
	unlock()
	u.untilStarted(patient)
}

func TestInTurnHeavyAndLightNotAtOnce(t *testing.T) {
	u := newTurns(t)
	light := u.hold("light", false)
	u.untilStarted(light)
	heavy := u.hold("heavy", true)
	u.untilWaiting(heavy, "sh -c")
	u.release("light")
	u.untilStarted(heavy)

	late := u.hold("late", false)
	u.untilWaiting(late, "heavy, pid ")
	u.release("heavy")
	u.untilStarted(late)
}

func TestInTurnServedInTheOrderAsked(t *testing.T) {
	u := newTurns(t)
	first := u.hold("first", false)
	u.untilStarted(first)
	heavy := u.hold("heavy", true)
	u.untilWaiting(heavy, "sh -c")

	// A light one could run next to the first. It asked after the heavy
	// one, which would then wait for it too, so it waits behind it.
	second := u.hold("second", false)
	u.untilWaiting(second, "waiting before this one: heavy, pid ")
	// And a heavy one that asks after that waits behind both.
	last := u.hold("last", true)
	u.untilWaiting(last, "waiting before this one: ")

	u.release("first")
	u.untilStarted(heavy)
	if u.started("second") || u.started("last") {
		t.Fatal("a run that asked later started with the heavy one")
	}
	u.release("heavy")
	u.untilStarted(second)
	if u.started("last") {
		t.Fatal("the last heavy one started next to a light one")
	}
	u.release("second")
	u.untilStarted(last)
}

func TestInTurnKilledRunBlocksNobody(t *testing.T) {
	u := newTurns(t)
	holder := u.hold("holder", true)
	u.untilStarted(holder)
	waiting := u.hold("waiting", false)
	u.untilWaiting(waiting, "heavy, pid ")
	behind := u.hold("behind", true)
	u.untilWaiting(behind, "waiting before this one: ")

	// The one that waits is killed: the heavy one behind it now has only
	// the holder next to it.
	if err := waiting.cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	waiting.untilEnded()
	u.untilStarted(behind)

	// Both that run are killed: the next one, of the other kind, runs.
	for _, r := range []*run{holder, behind} {
		if err := r.cmd.Process.Kill(); err != nil {
			t.Fatal(err)
		}
		r.untilEnded()
	}
	next := u.hold("next", false)
	u.untilStarted(next)
	if u.started("waiting") {
		t.Error("the run that was killed while it waited has run")
	}
}

func TestInTurnProcessLeftBehindCounts(t *testing.T) {
	u := newTurns(t)
	// The command ends at once and leaves a process that goes on.
	parent := u.start("parent", nil, "-heavy", "sh", "-c",
		`(`+untilFile+`) > /dev/null 2>&1 &`, "sh", "left")
	if got := parent.status(); got != 0 {
		t.Fatalf("parent: exit status %d", got)
	}
	after := u.hold("after", false)
	u.untilWaiting(after, "heavy, pid ")
	u.release("left")
	u.untilStarted(after)
}

func TestInTurnRunsAnywayAfterTheLimit(t *testing.T) {
	u := newTurns(t)
	holder := u.hold("holder", true)
	u.untilStarted(holder)
	impatient := u.hold("impatient", false, "GNARKSPECT_TURN_WAIT=2")
	u.untilStarted(impatient)
	s := impatient.stderr.String()
	if !strings.Contains(s, "in-turn: waiting for: heavy, pid ") || !strings.Contains(s, " s and runs now, next to: heavy, pid ") {
		t.Errorf("impatient ran next to a heavy run without saying both that it waited and that it runs:\n%s", s)
	}

	// It is a running one now: a heavy one waits for it.
	heavy := u.hold("heavy", true)
	u.untilWaiting(heavy, "sh -c")

	// A time that is not a number is said, and is not the limit.
	patient := u.hold("patient", false, "GNARKSPECT_TURN_WAIT=soon")
	u.untilWaiting(patient, "heavy, pid ")
	if s := patient.stderr.String(); !strings.Contains(s, "in-turn: GNARKSPECT_TURN_WAIT is not a number of seconds; waiting up to 1800 s\n") {
		t.Errorf("patient did not say what it made of GNARKSPECT_TURN_WAIT=soon:\n%s", s)
	}
}

func TestInTurnRunAfterTheLimitCountsAsRunning(t *testing.T) {
	u := newTurns(t)
	a := u.hold("a", true)
	u.untilStarted(a)
	b := u.hold("b", true)
	u.untilStarted(b)
	third := u.hold("third", true)
	u.untilWaiting(third, "heavy, pid ")
	impatient := u.hold("impatient", false, "GNARKSPECT_TURN_WAIT=1")
	u.untilStarted(impatient)
	if files := strings.Join(u.runFiles(), " "); strings.Count(files, ".light.running") != 1 {
		t.Errorf("the light run that started after its limit has no file of a running one: %s", files)
	}

	// A place for a heavy run comes free while the light one runs. The
	// third heavy one keeps waiting: the light one is running now.
	u.release("a")
	a.untilEnded()
	time.Sleep(2 * time.Second) // four times the pause between two looks
	if u.started("third") {
		t.Fatal("a heavy run started next to a light one that had started after its limit")
	}
	u.release("impatient")
	u.untilStarted(third)
}

func TestInTurnCommandThatOpensLowDescriptors(t *testing.T) {
	u := newTurns(t)
	opener := u.start("opener", nil, "-heavy", "sh", "-c", opensLow, "sh", "opener")
	u.untilStarted(opener)
	light := u.hold("light", false)
	u.untilWaiting(light, "heavy, pid ")
	u.release("opener")
	u.untilStarted(light)
}

// opensLow is a command that opens a file on every descriptor a shell can
// name with one digit, as a script that reads its input on 3 and writes a
// log on 4 does, and then waits for $1.go.
const opensLow = `exec 3</dev/null 4>/dev/null 5>/dev/null 6>/dev/null 7>/dev/null 8>/dev/null 9>/dev/null; : > "$1.started"; ` + untilFile

// closer is the command of TestInTurnLockIsOnADescriptorFrom197. It
// closes every descriptor from 3 to 196, then becomes a shell that writes
// name.started and waits for name.go. Nothing of the Go runtime is used
// between the two.
func closer(name string) {
	for fd := 3; fd <= 196; fd++ {
		syscall.Close(fd)
	}
	sh, err := exec.LookPath("sh")
	if err == nil {
		err = syscall.Exec(sh, []string{"sh", "-c", `: > "$1.started"; ` + untilFile, "sh", name}, os.Environ())
	}
	fmt.Fprintln(os.Stderr, err)
	os.Exit(2)
}

func TestInTurnLockIsOnADescriptorFrom197(t *testing.T) {
	u := newTurns(t)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// A command that closes every descriptor from 3 to 196 keeps its turn.
	closer := u.start("closer", []string{"IN_TURN_TEST_CLOSER=closer"}, "-heavy", self)
	u.untilStarted(closer)
	light := u.hold("light", false)
	u.untilWaiting(light, "heavy, pid ")
	u.release("closer")
	u.untilStarted(light)
}

func TestInTurnCommandThatOpensLowDescriptorsUnderALowLimit(t *testing.T) {
	// Not lower than 20: a shell under a lower limit cannot redirect a
	// command's output once 10 is taken, and the command fails on its own.
	for _, limit := range []string{"-n 100", "-n 20"} {
		limit := limit // the subtests run after the loop, in parallel
		t.Run(limit, func(t *testing.T) {
			u := newTurns(t)
			opener := u.startUnderLimit("opener", limit, "-heavy", "sh", "-c", opensLow, "sh", "opener")
			u.untilStarted(opener)
			light := u.hold("light", false)
			u.untilWaiting(light, "heavy, pid ")
			u.release("opener")
			u.untilStarted(light)
			opener.untilEnded()
			opener.silent()
		})
	}
}

func TestInTurnSaysWhereTheLockStaysUnderTheLowestLimit(t *testing.T) {
	u := newTurns(t)
	// Under a limit of 10 no descriptor from 10 up can be had, and the lock
	// stays where it is. The command keeps the turn all the same. It makes
	// its file with touch: a shell under that limit cannot redirect.
	holder := u.startUnderLimit("holder", "-n 10", "-heavy", "sh", "-c", `touch "$1.started"; `+untilFile, "sh", "holder")
	u.untilStarted(holder)
	light := u.hold("light", false)
	u.untilWaiting(light, "heavy, pid ")
	u.release("holder")
	u.untilStarted(light)
	if got := holder.status(); got != 0 {
		t.Errorf("holder: exit status %d", got)
	}
	if s := holder.stderr.String(); !strings.HasPrefix(s, "in-turn: no descriptor from 10 up is free; the lock stays on ") ||
		!strings.HasSuffix(s, ", and a command that opens a file on it gives up its turn\n") || strings.Count(s, "\n") != 1 {
		t.Errorf("holder did not say where the lock stays:\n%s", s)
	}
}

func TestInTurnUnderALowSoftLimit(t *testing.T) {
	u := newTurns(t)
	// Only the soft limit is low. The command has it as it was, and the
	// lock is on 197 wherever the hard limit allows that.
	holder := u.startUnderLimit("holder", "-S -n 100", "-heavy", "sh", "-c",
		`ulimit -n > "$1.limit"; ls /dev/fd > "$1.fds"; : > "$1.started"; `+untilFile, "sh", "holder")
	u.untilStarted(holder)
	light := u.hold("light", false)
	u.untilWaiting(light, "heavy, pid ")
	u.release("holder")
	u.untilStarted(light)
	holder.untilEnded()
	holder.silent()
	limit, err := os.ReadFile(filepath.Join(u.tmp, "holder.limit"))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(string(limit)); got != "100" {
		t.Errorf("the command's soft limit of open files is %s, want the 100 it was started with", got)
	}
	var lim syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &lim); err != nil {
		t.Fatal(err)
	}
	if uint64(lim.Max) < 198 {
		return
	}
	fds, err := os.ReadFile(filepath.Join(u.tmp, "holder.fds"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(" "+strings.Join(strings.Fields(string(fds)), " ")+" ", " 197 ") {
		t.Errorf("descriptors of the command: %s; want 197 among them", strings.Join(strings.Fields(string(fds)), " "))
	}
}

// shares starts a heavy run and a light one through the program, both
// with env and without GNARKSPECT_TURN_DIR, and checks that the light one
// waits for the heavy one and that the heavy one has its file in dir.
func (u *turns) shares(dir string, env ...string) {
	u.t.Helper()
	env = append([]string{"GNARKSPECT_TURN_DIR="}, env...)
	heavy := u.hold("heavy", true, env...)
	u.untilStarted(heavy)
	entries, err := os.ReadDir(dir)
	if err != nil {
		u.t.Fatalf("the directory of the turns: %v", err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if all := strings.Join(names, " "); !strings.Contains(all, ".heavy.running") {
		u.t.Errorf("%s has %q, want the file of the heavy run", dir, all)
	}
	light := u.hold("light", false, env...)
	u.untilWaiting(light, "heavy, pid ")
	u.release("heavy")
	u.untilStarted(light)
}

func TestInTurnDirectoryUnderXDGCacheHome(t *testing.T) {
	u := newTurns(t)
	cache := filepath.Join(u.tmp, "cache")
	u.shares(filepath.Join(cache, "gnarkspect-turns"), "XDG_CACHE_HOME="+cache, "HOME="+filepath.Join(u.tmp, "home"))
}

func TestInTurnDirectoryUnderHome(t *testing.T) {
	u := newTurns(t)
	home := filepath.Join(u.tmp, "home")
	if err := os.Mkdir(home, 0o755); err != nil {
		t.Fatal(err)
	}
	// A relative XDG_CACHE_HOME is not one.
	u.shares(filepath.Join(home, ".cache", "gnarkspect-turns"), "XDG_CACHE_HOME=cache", "HOME="+home)
}

func TestInTurnRelativeDirectory(t *testing.T) {
	u := newTurns(t)
	// Two runs started in the same directory share a relative one.
	u.shares(filepath.Join(u.tmp, "relative", "turns"), "GNARKSPECT_TURN_DIR=relative/turns")
}

func TestInTurnWithoutAHome(t *testing.T) {
	u := newTurns(t)
	r := u.start("r", []string{"GNARKSPECT_TURN_DIR=", "XDG_CACHE_HOME=", "HOME="}, "sh", "-c", "echo ran; exit 6")
	if got := r.status(); got != 6 {
		t.Errorf("exit status %d, want the command's 6", got)
	}
	if got := r.stdout.String(); got != "ran\n" {
		t.Errorf("standard output %q", got)
	}
	want := "in-turn: no home directory to keep the turns in; running without waiting\n"
	if got := r.stderr.String(); got != want {
		t.Errorf("standard error %q, want %q", got, want)
	}
}

func TestInTurnNestedRunsAtOnce(t *testing.T) {
	u := newTurns(t)
	// Three heavy runs inside each other and a light one inside them: two
	// heavy ones may run at once, and heavy and light never, so this ends
	// only if a run inside a run does not wait.
	nested := u.start("nested", []string{"GNARKSPECT_TURN_WAIT=600"},
		"-heavy", program, "-heavy", program, "-heavy", program, "sh", "-c", ": > nested.started")
	if got := nested.status(); got != 0 {
		t.Errorf("nested: exit status %d", got)
	}
	nested.silent()
	if !u.started("nested") {
		t.Error("the innermost command did not run")
	}

	// The variable of a run that is over does not say "inside": the run
	// waits like any other.
	holder := u.hold("holder", true)
	u.untilStarted(holder)
	over := filepath.Join(u.dir, "000000000000001-0000001.light.running")
	if err := os.WriteFile(over, []byte("pid 1, a run that is over\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	stale := u.hold("stale", false, "GNARKSPECT_TURN="+over)
	u.untilWaiting(stale, "heavy, pid ")

	// Nor does a file that is held in another directory: those runs do not
	// share the turns.
	other := filepath.Join(u.tmp, "other", "000000000000002-0000002.light.running")
	lock(t, other)
	elsewhere := u.hold("elsewhere", false, "GNARKSPECT_TURN="+other)
	u.untilWaiting(elsewhere, "heavy, pid ")
}

func TestInTurnWithoutADirectory(t *testing.T) {
	u := newTurns(t)
	file := filepath.Join(u.tmp, "a-file")
	if err := os.WriteFile(file, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	u.dir = filepath.Join(file, "turns")
	r := u.start("r", nil, "-heavy", "sh", "-c", "echo ran; exit 5")
	if got := r.status(); got != 5 {
		t.Errorf("exit status %d, want the command's 5", got)
	}
	if got := r.stdout.String(); got != "ran\n" {
		t.Errorf("standard output %q", got)
	}
	want := "in-turn: cannot make " + u.dir + ": not a directory; running without waiting\n"
	if got := r.stderr.String(); got != want {
		t.Errorf("standard error %q, want %q", got, want)
	}
}

func TestInTurnSignalReachesTheCommand(t *testing.T) {
	u := newTurns(t)
	r := u.start("r", nil, "sh", "-c", `trap 'exit 9' TERM; : > r.started; `+untilFile, "sh", "r")
	u.untilStarted(r)
	if err := r.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if got := r.status(); got != 9 {
		t.Errorf("exit status %d, want 9 from the command's own trap", got)
	}
}

// script returns scripts/in-turn.sh with these arguments, not started, with
// its programs kept under cache. The go command keeps using the build cache
// of the tests.
func script(t *testing.T, path, cache string, args ...string) *exec.Cmd {
	t.Helper()
	gocache, err := exec.Command("go", "env", "GOCACHE").Output()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(path, args...)
	cmd.Env = append(environ(),
		"GNARKSPECT_TURN_DIR="+filepath.Join(t.TempDir(), "turns"),
		"XDG_CACHE_HOME="+cache,
		"GOCACHE="+strings.TrimSpace(string(gocache)))
	return cmd
}

func TestScriptBuildsTheProgramOnceAndBecomesTheCommand(t *testing.T) {
	t.Parallel()
	path, err := filepath.Abs(filepath.Join("..", "..", "scripts", "in-turn.sh"))
	if err != nil {
		t.Fatal(err)
	}
	cache := t.TempDir()
	var programs []os.FileInfo
	for i := 0; i < 2; i++ {
		cmd := script(t, path, cache, "sh", "-c", `cat; echo "$$"; echo "to standard error" >&2; exit 4`)
		cmd.Stdin = strings.NewReader("from standard input\n")
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		err := cmd.Run()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 4 {
			t.Errorf("run %d: the command exits with 4; got %v", i+1, err)
		}
		if got, want := stdout.String(), fmt.Sprintf("from standard input\n%d\n", cmd.Process.Pid); got != want {
			t.Errorf("run %d: standard output %q, want %q: the command is the process that was started", i+1, got, want)
		}
		if got := stderr.String(); got != "to standard error\n" {
			t.Errorf("run %d: standard error %q", i+1, got)
		}
		entries, err := os.ReadDir(filepath.Join(cache, "gnarkspect-in-turn"))
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 1 {
			t.Fatalf("run %d: the cache has %d files, want the program alone", i+1, len(entries))
		}
		info, err := os.Stat(filepath.Join(cache, "gnarkspect-in-turn", entries[0].Name()))
		if err != nil {
			t.Fatal(err)
		}
		programs = append(programs, info)
	}
	if !os.SameFile(programs[0], programs[1]) || !programs[0].ModTime().Equal(programs[1].ModTime()) {
		t.Error("the second run built the program again")
	}
}

func TestScriptBuildsForThisMachineWhateverTheGoSettings(t *testing.T) {
	t.Parallel()
	path, err := filepath.Abs(filepath.Join("..", "..", "scripts", "in-turn.sh"))
	if err != nil {
		t.Fatal(err)
	}
	other := "linux"
	if runtime.GOOS == "linux" {
		other = "darwin"
	}
	goenv := filepath.Join(t.TempDir(), "goenv")
	settings := "GOOS=" + other + "\nGOFLAGS=-mod=vendor\nGOWORK=" + filepath.Join(t.TempDir(), "go.work") + "\n"
	if err := os.WriteFile(goenv, []byte(settings), 0o644); err != nil {
		t.Fatal(err)
	}
	// Each of these makes the go command build for another system, or not
	// build at all: in the environment, and in the go env file (what
	// `go env -w` writes).
	for _, env := range [][]string{
		{"GOOS=js", "GOARCH=wasm", "GOFLAGS=-mod=vendor", "GOWORK=" + filepath.Join(t.TempDir(), "go.work")},
		{"GOENV=" + goenv},
	} {
		cmd := script(t, path, t.TempDir(), "sh", "-c", "echo ran; exit 3")
		cmd.Env = append(cmd.Env, env...)
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		err = cmd.Run()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 3 {
			t.Errorf("%q: the command exits with 3; got %v", env, err)
		}
		if got := stdout.String(); got != "ran\n" {
			t.Errorf("%q: standard output %q", env, got)
		}
		if got := stderr.String(); got != "" {
			t.Errorf("%q: standard error %q, want nothing: the program builds for this machine", env, got)
		}
	}
}

func TestScriptWhenTheProgramDoesNotBuild(t *testing.T) {
	t.Parallel()
	body, err := os.ReadFile(filepath.Join("..", "..", "scripts", "in-turn.sh"))
	if err != nil {
		t.Fatal(err)
	}
	const usage = "usage: scripts/in-turn.sh [-heavy] <command> [<argument>...]\n"
	const without = "in-turn: cannot build internal/inturn into a program that runs here; running without waiting\n"
	// A copy of the script in a module whose program does not build, and in
	// one whose program builds and does not answer with its usage and exit
	// status 2 when it is given nothing to run.
	for _, m := range []struct {
		name     string
		main     string
		goErrors bool // whether the go command says something
	}{
		{"does not build", "package main\n\nfunc main() {\n", true},
		{"does not answer", "package main\n\nfunc main() {}\n", false},
	} {
		root := t.TempDir()
		for name, text := range map[string]string{
			"go.mod":                   "module example.invalid/broken\n\ngo 1.19\n",
			"internal/inturn/main.go":  m.main,
			"scripts/in-turn.sh":       string(body),
			"internal/inturn/notes.md": "not Go\n",
		} {
			path := filepath.Join(root, name)
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(text), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		path := filepath.Join(root, "scripts", "in-turn.sh")
		cache := t.TempDir()
		for _, c := range []struct {
			args   []string
			status int
			stdout string
			last   string
		}{
			{[]string{"-heavy", "sh", "-c", "echo ran; exit 5"}, 5, "ran\n", without},
			{[]string{"--", "sh", "-c", "exit 3"}, 3, "", without},
			{[]string{"-heavy"}, 2, "", without + usage},
			{[]string{"-alone", "true"}, 2, "", without + "in-turn: unknown option -alone\n" + usage},
		} {
			cmd := script(t, path, cache, c.args...)
			var stdout, stderr bytes.Buffer
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			err := cmd.Run()
			status := 0
			var exit *exec.ExitError
			if errors.As(err, &exit) {
				status = exit.ExitCode()
			} else if err != nil {
				t.Fatal(err)
			}
			if status != c.status {
				t.Errorf("%s, %q: exit status %d, want %d", m.name, c.args, status, c.status)
			}
			if got := stdout.String(); got != c.stdout {
				t.Errorf("%s, %q: standard output %q, want %q", m.name, c.args, got, c.stdout)
			}
			// The go command says what does not build, then the script says
			// what it does.
			s := stderr.String()
			if before := strings.TrimSuffix(s, c.last); before == s || strings.Contains(before, "main.go") != m.goErrors {
				t.Errorf("%s, %q: standard error does not end with %q, or has errors of the go command where it should not or none where it should:\n%s", m.name, c.args, c.last, s)
			}
		}
		if entries, err := os.ReadDir(filepath.Join(cache, "gnarkspect-in-turn")); err != nil || len(entries) != 0 {
			t.Errorf("%s: the cache has %d files (%v), want none", m.name, len(entries), err)
		}
	}
}
