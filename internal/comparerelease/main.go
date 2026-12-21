// Command comparerelease has the calls that a release's own tests of
// cmd/gnarkspect make to the command answered twice, by that release and by
// the command built from the working tree, and prints each call whose
// answers differ.
//
//	go run ./internal/comparerelease [<tag or commit>]
//
// What it claims: each call the tests of cmd/gnarkspect at <tag> make to the
// command gets the same exit status and the same bytes on stdout and stderr
// from the working tree's command, run right after the release's, in the same
// directory, with the same arguments and environment, and the working tree's
// command leaves the files and directories under that directory as they
// were: none added or removed, and each with the same mode, and a file with
// the same content. Each call for which that does not hold is printed. <tag>
// is the newest tag vX.Y.Z reachable from HEAD when none is given, by
// version, with a prerelease such as v1.1.0-rc.1 before v1.1.0.
//
// How: it unpacks <tag> with git archive, copies the working tree as it is on
// disk (the files git lists, tracked or not ignored) and builds cmd/gnarkspect
// from the copy. In the copy of <tag> it renames
// `func run(args []string, stdout, stderr io.Writer) int` in
// cmd/gnarkspect/main.go to runInRelease and adds calls_test.go.txt as a test
// file, whose run calls runInRelease and then the working tree's command.
// Then it runs go test -json ./cmd/gnarkspect in that copy and reads what
// each call got. Every command it runs has GOTMPDIR unset and TMPDIR set to
// a link inside the tool's own directory, so that what they leave there goes
// with it. The link leads to a directory deep below it, where the copies are
// too: from there, the go command names a file under the link by its
// absolute path, which gnarkspect replaces with the name of the file it
// stands for, and not by a shorter relative path, which would show the
// random number of gnarkspect's temporary directory. A call that prints it
// anyway, as when PWD names a directory under the link, shows as differing.
//
// What it does not claim:
//   - calls no test of <tag> makes, such as a flag or a case added since. The
//     tests that come with them judge those, and the comparison has them from
//     the next release on. A rule of the command that no test calls is a
//     missing test in cmd/gnarkspect, not something to add here;
//   - that a difference is wanted: the pull request says why it is there;
//   - the library's Go API, which its own tests judge;
//   - gnark releases other than the one the go.mod of <tag> pins, which
//     scripts/test-gnark-versions.sh runs;
//   - the tests of cmd/gnarkspect that call its functions and not run;
//   - files outside the directory the call is made in, such as a file an
//     argument names in a temporary directory of the test: the working
//     tree's command could change them unseen;
//   - what the release's call does to the files: they are compared before
//     and after the working tree's command only, so a file the release's
//     call writes and the working tree's command no longer writes is not
//     seen;
//   - what a call reads on standard input: the working tree's command gets an
//     empty one, where the release's run reads what the test gave the
//     process;
//   - tests of <tag> that read what the process writes on standard error: the
//     test file writes a line there for each call, which can fail them, and
//     then the tool exits with 2;
//   - which test made a call, when the tests that call run are parallel: each
//     call is still compared, but go test -json gives the line that names it
//     to the test it saw last;
//   - outside Unix, that a stop ends what go test started.
//
// It exits with 0 when every call got the same answers and with 1 when a call
// did not. It exits with 2 when it could not compare: it could not make the
// link, unpack, copy or build, the tests of <tag> failed with its test file
// added (unless the working tree's command changed files, which can be why), no
// call was made, the working tree's command could not be run on a call, it
// could not write what it found, or an interrupt, a terminate, a hang-up or a
// broken pipe stopped it. It removes its files, and what the commands it ran
// left in their temporary directory, in every case but a signal a program
// cannot catch.
package main

import (
	"archive/tar"
	"bytes"
	_ "embed"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
)

//go:embed calls_test.go.txt
var callsTest []byte

const (
	libModule = "github.com/da1suk8/gnarkspect"
	runFunc   = "\nfunc run(args []string, stdout, stderr io.Writer) int {\n"
	renamed   = "\nfunc runInRelease(args []string, stdout, stderr io.Writer) int {\n"
	callsFile = "zz_comparerelease_test.go"
)

const usage = `usage: go run ./internal/comparerelease [<tag or commit>]

Runs the tests of cmd/gnarkspect at <tag or commit>, the newest tag reachable
from HEAD by default, and has each call they make to the command answered by
that release and by the command built from the working tree. Prints each call
whose answers differ, then how many were the same.

Exit status: 0 every call the same, 1 a call differs, 2 could not compare.
`

func main() {
	os.Exit(compareMain(os.Args[1:], os.Stdout, os.Stderr))
}

func compareMain(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("comparerelease", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, usage) }
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 1 {
		fs.Usage()
		return 2
	}

	r := &runner{running: map[*exec.Cmd]bool{}}
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGPIPE)
	defer func() {
		signal.Stop(signals)
		close(signals)
	}()
	go func() {
		for s := range signals {
			r.stop(s)
		}
	}()

	tmp, err := os.MkdirTemp("", "gnarkspect-comparerelease-")
	if err != nil {
		fmt.Fprintf(stderr, "comparerelease: %v\n", err)
		return 2
	}
	defer os.RemoveAll(tmp)

	out := &errWriter{w: stdout}
	c, err := newComparison(r, tmp, out, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "comparerelease: %v\n", err)
		return 2
	}
	code := c.compare(fs.Arg(0))
	if s := r.stoppedBy(); s != nil {
		fmt.Fprintf(stderr, "comparerelease: stopped by %v; the comparison was not finished\n", s)
		return 2
	}
	if out.err != nil {
		fmt.Fprintf(stderr, "comparerelease: cannot write what it found: %v\n", out.err)
		return 2
	}
	return code
}

type comparison struct {
	r              *runner
	work, tmpdir   string
	env            []string
	stdout, stderr io.Writer
}

// newComparison makes a comparison that keeps its files in work, a directory
// deep below tmp, and gives what it runs TMPDIR=tmp/tmp, a link to work/tmp.
//
// The go command names a file by its path relative to where it runs when
// that is shorter than its absolute path, and gnarkspect replaces only the
// absolute path of the test file it generates in its temporary directory
// with the name it stands for. Run from a directory under work, as the go
// command sees it (with links resolved, unless PWD names it), the relative
// path to a file under the link goes up out of work: work is deep enough
// that this is longer than the absolute path through the link, so the
// random number of gnarkspect's temporary directory is not printed.
func newComparison(r *runner, tmp string, stdout, stderr io.Writer) (*comparison, error) {
	work := filepath.Join(tmp, "r")
	for i := 0; i < len(tmp)/3+1; i++ {
		work = filepath.Join(work, "d")
	}
	if err := os.MkdirAll(filepath.Join(work, "tmp"), 0o755); err != nil {
		return nil, err
	}
	tmpdir := filepath.Join(tmp, "tmp")
	if err := os.Symlink(filepath.Join(work, "tmp"), tmpdir); err != nil {
		return nil, err
	}
	return &comparison{r: r, work: work, tmpdir: tmpdir, env: commandEnv(os.Environ(), tmpdir), stdout: stdout, stderr: stderr}, nil
}

func (c *comparison) compare(base string) int {
	root, err := c.output("", "git", "rev-parse", "--show-toplevel")
	if err != nil {
		return c.fail("%v", err)
	}
	root = strings.TrimSpace(root)
	if !isLibModule(root) {
		return c.fail("%s is not a checkout of %s", root, libModule)
	}
	if base == "" {
		if base, err = c.newestTag(root); err != nil {
			return c.fail("%v", err)
		}
	}
	commit, err := c.output(root, "git", "rev-parse", "--verify", "--quiet", base+"^{commit}")
	if err != nil {
		return c.fail("%s names no commit", base)
	}
	commit = strings.TrimSpace(commit)
	if len(base) >= 7 && strings.HasPrefix(commit, base) {
		base = commit[:7]
	}
	fmt.Fprintf(c.stdout, "comparerelease: the calls the tests of cmd/gnarkspect at %s (%.7s) make, answered by it (-) and by the working tree (+)\n", base, commit)

	release := filepath.Join(c.work, "release")
	archive, err := c.output(root, "git", "archive", "--format=tar", commit)
	if err != nil {
		return c.fail("%v", err)
	}
	if err := extract(strings.NewReader(archive), release); err != nil {
		return c.fail("cannot unpack %s: %v", base, err)
	}
	listed, err := c.output(root, "git", "ls-files", "-z", "--cached", "--others", "--exclude-standard")
	if err != nil {
		return c.fail("%v", err)
	}
	checkout := filepath.Join(c.work, "checkout")
	if err := copyFiles(root, checkout, strings.Split(listed, "\x00")); err != nil {
		return c.fail("cannot copy the working tree: %v", err)
	}
	bin := filepath.Join(c.work, "gnarkspect")
	if _, err := c.output(checkout, "go", "build", "-o", bin, "./cmd/gnarkspect"); err != nil {
		return c.fail("cannot build the working tree's command: %v", err)
	}
	if err := addCalls(filepath.Join(release, "cmd", "gnarkspect")); err != nil {
		return c.fail("%s: %v", base, err)
	}

	records := filepath.Join(c.work, "calls.jsonl")
	tested, err := c.goTest(release, "./cmd/gnarkspect", bin, records)
	if err != nil {
		return c.fail("%v", err)
	}
	recs, err := readRecords(records)
	if err != nil {
		return c.fail("%v", err)
	}
	if len(recs) == 0 {
		tested.explain(c.stderr)
		return c.fail("the tests of %s made no call to the command", base)
	}
	return report(c.stdout, c.stderr, base, recs, tested)
}

func (c *comparison) fail(format string, args ...interface{}) int {
	if c.r.stoppedBy() == nil {
		fmt.Fprintf(c.stderr, "comparerelease: "+format+"\n", args...)
	}
	return 2
}

// version is a tag that names a release: vX.Y.Z, and a prerelease of one.
var version = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$`)

// newestTag is the newest tag reachable from HEAD that names a release, by
// version: a prerelease such as v1.1.0-rc.1 comes before v1.1.0.
func (c *comparison) newestTag(root string) (string, error) {
	tags, err := c.output(root, "git", "-c", "versionsort.suffix=-", "tag", "--merged", "HEAD", "--sort=-v:refname", "--list", "v*")
	if err != nil {
		return "", err
	}
	for _, tag := range strings.Split(tags, "\n") {
		if version.MatchString(tag) {
			return tag, nil
		}
	}
	return "", errors.New("no tag vX.Y.Z is reachable from HEAD; name a tag or a commit")
}

// output runs a command in dir and returns what it printed on stdout. Its
// error has the command and what it printed on stderr.
func (c *comparison) output(dir, name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	cmd.Env = c.env
	var out, errs bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errs
	if err := c.r.run(cmd); err != nil {
		if errors.Is(err, errStopped) {
			return "", err
		}
		return "", fmt.Errorf("%s: %v\n%s", strings.Join(cmd.Args, " "), err, strings.TrimSpace(errs.String()))
	}
	return out.String(), nil
}

// goTest runs go test -json on pkg in dir, with the calls file in place, and
// reads which test made each call.
func (c *comparison) goTest(dir, pkg, bin, records string) (testRun, error) {
	cmd := exec.Command("go", "test", "-count=1", "-json", "-timeout=60m", pkg)
	cmd.Dir = dir
	cmd.Env = append(append([]string(nil), c.env...), "GNARKSPECT_COMPARE_BIN="+bin, "GNARKSPECT_COMPARE_OUT="+records)
	var out, errs bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errs
	err := c.r.run(cmd)
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		return testRun{}, err
	}
	tested := parseTest(out.Bytes())
	tested.passed = err == nil
	tested.stderr = errs.String()
	return tested, nil
}

// commandEnv is the environment of every command the tool runs: environ
// without what would change how the go command builds or what the tests run,
// and with tmpdir as the temporary directory.
func commandEnv(environ []string, tmpdir string) []string {
	var env []string
	for _, kv := range environ {
		switch strings.SplitN(kv, "=", 2)[0] {
		case "GOFLAGS", "GOWORK", "GOTMPDIR", "TMPDIR", "GNARKSPECT_WANT_GNARK", "GNARKSPECT_COMPARE_BIN", "GNARKSPECT_COMPARE_OUT":
			continue
		}
		env = append(env, kv)
	}
	return append(env, "GOWORK=off", "TMPDIR="+tmpdir)
}

func isLibModule(dir string) bool {
	data, err := os.ReadFile(filepath.Join(dir, "go.mod"))
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(data), "\n") {
		if fields := strings.Fields(line); len(fields) == 2 && fields[0] == "module" {
			return fields[1] == libModule
		}
	}
	return false
}

// addCalls renames run in the main.go of dir and adds the calls file.
func addCalls(dir string) error {
	main := filepath.Join(dir, "main.go")
	src, err := os.ReadFile(main)
	if err != nil {
		return err
	}
	if n := strings.Count(string(src), runFunc); n != 1 {
		return fmt.Errorf("cmd/gnarkspect/main.go has %q %d times; the comparison needs it once", strings.TrimSpace(runFunc), n)
	}
	f, err := os.OpenFile(filepath.Join(dir, callsFile), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(callsTest); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.WriteFile(main, []byte(strings.Replace(string(src), runFunc, renamed, 1)), 0o644)
}

// extract writes the files of a tar archive from git archive under dest.
func extract(r io.Reader, dest string) error {
	tr := tar.NewReader(r)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		name := filepath.Join(dest, filepath.FromSlash(h.Name))
		if !strings.HasPrefix(name, dest+string(filepath.Separator)) {
			return fmt.Errorf("%s is outside the archive", h.Name)
		}
		switch h.Typeflag {
		case tar.TypeXGlobalHeader:
			// git archive keeps the commit here.
		case tar.TypeDir:
			if err := os.MkdirAll(name, 0o755); err != nil {
				return err
			}
		case tar.TypeReg:
			if err := writeFile(name, tr, os.FileMode(h.Mode).Perm()); err != nil {
				return err
			}
		case tar.TypeSymlink:
			if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
				return err
			}
			if err := os.Symlink(h.Linkname, name); err != nil {
				return err
			}
		default:
			return fmt.Errorf("%s has type %q, which git archive does not write", h.Name, h.Typeflag)
		}
	}
}

// copyFiles copies the files names (relative to root, with slashes) from root
// to dest. A name that is no longer on disk is left out, as is a directory,
// which is what git lists for a repository inside the working tree.
func copyFiles(root, dest string, names []string) error {
	for _, name := range names {
		if name == "" || strings.HasSuffix(name, "/") {
			continue
		}
		from := filepath.Join(root, filepath.FromSlash(name))
		to := filepath.Join(dest, filepath.FromSlash(name))
		info, err := os.Lstat(from)
		switch {
		case errors.Is(err, os.ErrNotExist):
			continue
		case err != nil:
			return err
		case info.Mode()&os.ModeSymlink != 0:
			target, err := os.Readlink(from)
			if err != nil {
				return err
			}
			if err := os.MkdirAll(filepath.Dir(to), 0o755); err != nil {
				return err
			}
			if err := os.Symlink(target, to); err != nil && !errors.Is(err, os.ErrExist) {
				return err
			}
		case info.Mode().IsRegular():
			f, err := os.Open(from)
			if err != nil {
				return err
			}
			err = writeFile(to, f, info.Mode().Perm())
			f.Close()
			if err != nil && !errors.Is(err, os.ErrExist) {
				return err
			}
		}
	}
	return nil
}

func writeFile(name string, r io.Reader, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm|0o200)
	if err != nil {
		return err
	}
	if _, err := io.Copy(f, r); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// errWriter keeps the first error a write to w returned.
type errWriter struct {
	w   io.Writer
	err error
}

func (e *errWriter) Write(p []byte) (int, error) {
	n, err := e.w.Write(p)
	if err != nil && e.err == nil {
		e.err = err
	}
	return n, err
}

var errStopped = errors.New("stopped")

// runner runs commands each in a process group of its own, so that a signal
// to the tool ends them and everything they started.
type runner struct {
	mu      sync.Mutex
	running map[*exec.Cmd]bool
	stopped os.Signal
}

func (r *runner) run(cmd *exec.Cmd) error {
	ownGroup(cmd)
	r.mu.Lock()
	if r.stopped != nil {
		r.mu.Unlock()
		return errStopped
	}
	if err := cmd.Start(); err != nil {
		r.mu.Unlock()
		return err
	}
	r.running[cmd] = true
	r.mu.Unlock()
	err := cmd.Wait()
	r.mu.Lock()
	delete(r.running, cmd)
	stopped := r.stopped
	r.mu.Unlock()
	if stopped != nil {
		return errStopped
	}
	return err
}

func (r *runner) stop(s os.Signal) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stopped == nil {
		r.stopped = s
	}
	for cmd := range r.running {
		stopGroup(cmd)
	}
}

func (r *runner) stoppedBy() os.Signal {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.stopped
}
