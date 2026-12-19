// Tests of in-turn.pl, the script the verify skill starts the long checks
// through. They run the script on commands that do nothing but wait for a
// file, so what is tested is when a command starts, and each test keeps its
// runs in a directory of its own.
package scripts_test

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// patience is how long a test waits for something that has to happen. The
// tests run next to the rest of the suite, on a machine that may be busy.
const patience = 2 * time.Minute

// turns is one directory of runs and the commands a test started in it.
type turns struct {
	t   *testing.T
	dir string // GNARKSPECT_TURN_DIR
	tmp string // where the commands leave and look for their files
	all []*run
}

func newTurns(t *testing.T) *turns {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("in-turn.pl needs flock and exec")
	}
	if _, err := exec.LookPath("perl"); err != nil {
		t.Fatalf("in-turn.pl is a Perl script: %v", err)
	}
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

// run is one in-turn.pl that was started.
type run struct {
	t      *testing.T
	name   string
	cmd    *exec.Cmd
	stdout lockedBuffer
	stderr lockedBuffer
	done   chan struct{}
	err    error
}

// command returns in-turn.pl with these arguments, not started. The
// environment has the directory of the test and nothing else of in-turn.pl,
// whatever the test itself was started through, then the variables of env.
func (u *turns) command(env []string, args ...string) *exec.Cmd {
	u.t.Helper()
	script, err := filepath.Abs("in-turn.pl")
	if err != nil {
		u.t.Fatal(err)
	}
	cmd := exec.Command("perl", append([]string{script}, args...)...)
	for _, v := range os.Environ() {
		if !strings.HasPrefix(v, "GNARKSPECT_TURN") {
			cmd.Env = append(cmd.Env, v)
		}
	}
	cmd.Env = append(cmd.Env, "GNARKSPECT_TURN_DIR="+u.dir)
	cmd.Env = append(cmd.Env, env...)
	cmd.Dir = u.tmp
	return cmd
}

func (u *turns) start(name string, env []string, args ...string) *run {
	u.t.Helper()
	r := &run{t: u.t, name: name, cmd: u.command(env, args...), done: make(chan struct{})}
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

// hold starts a command through in-turn.pl that writes <name>.started when
// it runs, then waits until release(name), then ends. With heavy it is
// started with -heavy.
func (u *turns) hold(name string, heavy bool, env ...string) *run {
	u.t.Helper()
	args := []string{"sh", "-c", `: > "$1.started"; while [ ! -e "$1.go" ]; do sleep 0.05; done`, "sh", name}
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

func TestInTurnIsTheCommand(t *testing.T) {
	u := newTurns(t)
	cmd := u.command(nil, "sh", "-c", `cat; echo "to standard error" >&2; echo "$GNARKSPECT_TURN" > turn; exit 7`)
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
	for _, c := range []struct {
		name   string
		args   []string
		status int
		stderr string
	}{
		{"no command", nil, 2, "usage: scripts/in-turn.pl [-heavy] <command> [<argument>...]\n"},
		{"only the option", []string{"-heavy"}, 2, "usage: scripts/in-turn.pl [-heavy] <command> [<argument>...]\n"},
		{"unknown option", []string{"-alone", "true"}, 2, "in-turn: unknown option -alone\nusage: scripts/in-turn.pl [-heavy] <command> [<argument>...]\n"},
		{"command not found", []string{"no-such-command-of-in-turn-test"}, 127, "in-turn: cannot run no-such-command-of-in-turn-test: No such file or directory\n"},
		{"command not runnable", []string{"-heavy", notRunnable}, 126, "in-turn: cannot run " + notRunnable + ": Permission denied\n"},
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
		`(while [ ! -e left.go ]; do sleep 0.05; done) > /dev/null 2>&1 &`)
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
	impatient := u.hold("impatient", false, "GNARKSPECT_TURN_WAIT=1")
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

func TestInTurnNestedRunsAtOnce(t *testing.T) {
	u := newTurns(t)
	script, err := filepath.Abs("in-turn.pl")
	if err != nil {
		t.Fatal(err)
	}
	// Three heavy runs inside each other and a light one inside them: two
	// heavy ones may run at once, and heavy and light never, so this ends
	// only if a run inside a run does not wait.
	nested := u.start("nested", []string{"GNARKSPECT_TURN_WAIT=600"},
		"-heavy", "perl", script, "-heavy", "perl", script, "-heavy", "perl", script, "sh", "-c", ": > nested.started")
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
	want := "in-turn: cannot make " + u.dir + ": Not a directory; running without waiting\n"
	if got := r.stderr.String(); got != want {
		t.Errorf("standard error %q, want %q", got, want)
	}
}

func TestInTurnSignalReachesTheCommand(t *testing.T) {
	u := newTurns(t)
	r := u.start("r", nil, "sh", "-c", `trap 'exit 9' TERM; : > r.started; while :; do sleep 0.05; done`)
	u.untilStarted(r)
	if err := r.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if got := r.status(); got != 9 {
		t.Errorf("exit status %d, want 9 from the command's own trap", got)
	}
}
