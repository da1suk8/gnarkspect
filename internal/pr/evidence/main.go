// Command evidence prints the "Evidence" and "Existing tests" sections of a
// pull request's description for the commit that is checked out: it runs the
// checks of the verify skill and reads the diff against the base.
//
//	go run ./internal/pr/evidence                  # print the block
//	go run ./internal/pr/evidence -against FILE    # print it and compare with the block in FILE
//
// The checks run on the commit, checked out in a directory of its own, and
// not on the working files. The long ones start through scripts/in-turn.pl
// as the base has it, never through the commit's copy. The private check is
// the command in
// GNARKSPECT_PRIVATE_CHECK. Of what it prints, only numbers and one time
// reach the block.
//
// Exit status: 0 every check passed (and with -against, the block in FILE
// says the same), 1 a check failed or the block differs, 2 the block could
// not be made.
package main

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/da1suk8/gnarkspect/internal/pr"
)

const (
	begin = "<!-- evidence:begin; printed by `go run ./internal/pr/evidence` and pasted as printed -->"
	end   = "<!-- evidence:end -->"
	// The check of the verify skill that a branch which changes only
	// documentation and instructions does not need.
	otherGnark = "scripts/test-gnark-versions.sh v0.16.0"
	closing    = 12 // lines of a command's output that are quoted
)

// turns is the script that starts a long check when the other checks on the
// machine leave room for it, and inTurn the checks it starts. The script
// becomes the check once it may run; while it waits it writes lines that
// begin with "in-turn: " to standard error, the last one with how long it
// waited. The script that runs is the base's, never the commit's.
const turns = "scripts/in-turn.pl"

var inTurn = map[string]bool{"go test ./...": true, otherGnark: true}

// queueing are the variables of scripts/in-turn.pl, the only ones named
// GNARKSPECT_ that the checks are given. The tests and scripts of the
// repository read the others, and a check given one would run other than
// the block says: GNARKSPECT_WANT_GNARK skips the tests that do not hold for
// another gnark.
var queueing = map[string]bool{"GNARKSPECT_TURN": true, "GNARKSPECT_TURN_DIR": true, "GNARKSPECT_TURN_WAIT": true}

// The checks the verify skill runs always, in its order.
var checks = []string{
	"go build ./...",
	`test -z "$(gofmt -l . | grep -v '^\.claude/')"`,
	"go vet ./... && (cd example && go vet ./...)",
	"go test ./...",
}

func main() {
	os.Exit(run(".", os.Args[1:], os.Stdout, os.Stderr))
}

// run is the command, run in dir with args, and returns its exit status.
func run(dir string, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("evidence", flag.ContinueOnError)
	flags.SetOutput(stderr)
	base := flags.String("base", "origin/main", "the branch the pull request is opened against")
	against := flags.String("against", "", "a file with a pull request's description: compare its block with the one printed now")
	if flags.Parse(args) != nil {
		return 2
	}
	fail := func(err error) int {
		fmt.Fprintln(stderr, "evidence:", err)
		return 2
	}
	// The file is read before the checks run, which take minutes.
	var pasted []byte
	if *against != "" {
		var err error
		if pasted, err = os.ReadFile(*against); err != nil {
			return fail(err)
		}
	}
	root, err := pr.Git(dir, "rev-parse", "--show-toplevel")
	if err != nil {
		return fail(err)
	}
	block, ok, err := evidence(strings.TrimSpace(root), *base, os.Getenv("GNARKSPECT_PRIVATE_CHECK"))
	if err != nil {
		return fail(err)
	}
	fmt.Fprint(stdout, block)
	if *against != "" {
		diff := differences(string(pasted), block)
		for _, line := range diff {
			fmt.Fprintln(stderr, line)
		}
		fmt.Fprintf(stderr, "evidence: %d lines differ between the block in %s and the one printed now\n", len(diff), *against)
		ok = ok && len(diff) == 0
	}
	if !ok {
		return 1
	}
	return 0
}

// evidence makes the block for the commit checked out in root. ok is false
// when a check did not pass.
func evidence(root, baseRef, private string) (block string, ok bool, err error) {
	git := func(args ...string) string {
		out, e := pr.Git(root, args...)
		if e != nil && err == nil {
			err = e
		}
		return strings.TrimRight(out, "\n")
	}
	status, head, tree := git("status", "--porcelain", "--untracked-files=normal"), git("rev-parse", "HEAD"), git("rev-parse", "HEAD^{tree}")
	base := git("merge-base", baseRef, "HEAD")
	stat := git("diff", "--no-renames", "--no-color", "--stat=100", base, head)
	if err != nil {
		return "", false, err
	}
	if status != "" {
		return "", false, fmt.Errorf("the working tree is not the commit, and the block is of the commit. Commit or remove:\n%s", status)
	}
	if flags, e := exec.Command("go", "env", "GOFLAGS").Output(); e != nil || strings.TrimSpace(string(flags)) != "" {
		return "", false, fmt.Errorf("GOFLAGS has to be empty, so that the go command runs what the block says it ran: it is %q (%v)", strings.TrimSpace(string(flags)), e)
	}
	files, err := pr.Changed(root, base, head)
	if err != nil {
		return "", false, err
	}
	tests, err := existing(root, base, head, files)
	if err != nil {
		return "", false, err
	}
	script, err := queue(root, base)
	if err != nil {
		return "", false, err
	}
	if script != "" {
		defer os.RemoveAll(filepath.Dir(script))
	}
	dir, err := export(root, head)
	if err != nil {
		return "", false, err
	}

	var b strings.Builder
	fmt.Fprintf(&b, "%s\n## Evidence\n\nCommit `%s`, tree `%s`, %s %s/%s.\nCompared with `%s` at `%s`:\n\n%s\n", begin, head, tree,
		runtime.Version(), runtime.GOOS, runtime.GOARCH, baseRef, base, fenced("text", stat))
	ok = true
	notRun := []string{"`scripts/test-gnark-versions.sh` for every supported gnark: CI runs it for the commit, one job for each release."}
	run := append([]string{}, checks...)
	if docsOnly(files) {
		notRun = append(notRun, "`"+otherGnark+"`: the branch changes only documentation and instructions.")
	} else {
		run = append(run, otherGnark)
	}
	places := []string{dir, root}
	if script != "" {
		places = append(places, filepath.Dir(script))
	}
	for _, command := range run {
		line := command
		if script != "" && inTurn[command] {
			line = "'" + strings.ReplaceAll(script, "'", `'\''`) + "' " + command
		}
		out, code, took := sh(dir, line, false)
		ok = ok && code == 0
		if line == command {
			fmt.Fprintf(&b, "\n`%s`: exit status %d, %.0f s\n", command, code, took.Seconds())
		} else {
			var waited time.Duration
			out, waited = turn(out)
			if waited > took {
				waited = took
			}
			fmt.Fprintf(&b, "\n`%s`: exit status %d, %.0f s, after %.0f s waiting its turn in `%s` of the base\n", command, code, (took - waited).Seconds(), waited.Seconds(), turns)
		}
		if last := tail(clean(out, places...), closing); last != "" {
			b.WriteString("\n" + fenced("text", last) + "\n")
		}
	}
	if private == "" {
		notRun = append(notRun, "the private check: no command is in `GNARKSPECT_PRIVATE_CHECK`.")
	} else {
		out, code, took := sh(dir, private, true)
		line, passed := privateLine([]byte(out), code)
		ok = ok && passed
		fmt.Fprintf(&b, "\n%s It took %.0f s.\n", line, took.Seconds())
	}
	b.WriteString("\nNot run:\n\n- " + strings.Join(notRun, "\n- ") + "\n\n" + tests + end + "\n")
	now, e1 := pr.Git(dir, "rev-parse", "HEAD")
	changed, e2 := pr.Git(dir, "status", "--porcelain", "--untracked-files=no")
	if e1 != nil || e2 != nil || strings.TrimSpace(now) != head || changed != "" || !same(dir, head) {
		return "", false, fmt.Errorf("the files in %s stopped being those of the commit while the checks ran: a check changed one, or another run of this program checked another commit out there. Run it again", dir)
	}
	return b.String(), ok, nil
}

// queue writes scripts/in-turn.pl as the base has it to a directory of its
// own and returns its path, or nothing when the base has no such executable
// file. The commit's copy is never run: a branch that changed it would
// decide how its own checks run, and a script that exits with 0 would pass
// them all.
func queue(root, base string) (string, error) {
	entry, err := pr.Git(root, "ls-tree", "-z", base, "--", turns)
	if err != nil {
		return "", err
	}
	fields := strings.Fields(strings.SplitN(entry, "\t", 2)[0])
	if len(fields) != 3 || fields[0] != "100755" || fields[1] != "blob" {
		return "", nil
	}
	content, err := pr.Git(root, "cat-file", "blob", fields[2])
	if err != nil {
		return "", err
	}
	dir, err := os.MkdirTemp("", "gnarkspect-turn")
	if err != nil {
		return "", err
	}
	script := filepath.Join(dir, filepath.Base(turns))
	if err := os.WriteFile(script, []byte(content), 0o755); err != nil {
		os.RemoveAll(dir)
		return "", err
	}
	return script, nil
}

// exports is the directory that holds the checkouts the checks run in.
var exports = func() string {
	cache, err := os.UserCacheDir()
	if err != nil {
		cache = os.TempDir()
	}
	return filepath.Join(cache, "gnarkspect-evidence")
}

// export checks the commit out in a directory of its own, a worktree of the
// repository in root, and returns the directory. The checks run there, so
// that they read the files of the commit and nothing else: not a file git
// ignores, not one it was told not to look at. A checkout has one such
// directory and it is kept from run to run, because the go command keeps the
// result of a test only while the files the test read have the same times.
func export(root, commit string) (string, error) {
	sum := sha256.Sum256([]byte(root))
	dir := filepath.Join(exports(), hex.EncodeToString(sum[:8]))
	if top(dir) {
		pr.Git(dir, "checkout", "-q", "-f", "--detach", commit)
		pr.Git(dir, "clean", "-q", "-fdx")
	}
	if !exact(dir, commit) {
		pr.Git(root, "worktree", "remove", "--force", dir)
		if err := os.RemoveAll(dir); err != nil {
			return "", err
		}
		if err := os.MkdirAll(filepath.Dir(dir), 0o777); err != nil {
			return "", err
		}
		if _, err := pr.Git(root, "worktree", "add", "-q", "-f", "--detach", dir, commit); err != nil {
			return "", err
		}
		if !exact(dir, commit) {
			return "", fmt.Errorf("%s does not hold the files of %s and nothing else after git checked it out there: a setting of the repository changes a file on its way out of git (a filter, a conversion of line ends), or a link of the commit leads out of it", dir, commit)
		}
	}
	return dir, nil
}

// top says whether dir is the top directory of a git checkout.
func top(dir string) bool {
	out, err := pr.Git(dir, "rev-parse", "--show-toplevel")
	is, err1 := os.Stat(strings.TrimSpace(out))
	want, err2 := os.Stat(dir)
	return err == nil && err1 == nil && err2 == nil && os.SameFile(is, want)
}

// exact says whether dir is a checkout of commit that has every file of it
// as git stores it and no other file, and no file that git was told to skip.
func exact(dir, commit string) bool {
	if !top(dir) {
		return false
	}
	head, err1 := pr.Git(dir, "rev-parse", "HEAD")
	status, err2 := pr.Git(dir, "status", "--porcelain", "--ignored", "--untracked-files=all")
	flags, err3 := pr.Git(dir, "ls-files", "-v")
	for _, line := range strings.Split(strings.TrimRight(flags, "\n"), "\n") {
		if line != "" && !strings.HasPrefix(line, "H ") {
			return false
		}
	}
	return err1 == nil && err2 == nil && err3 == nil && strings.TrimSpace(head) == commit && status == "" && same(dir, commit)
}

// same says whether every file of commit is in dir with the bytes git
// stores for it, and no link of it leads out of dir. A filter or a conversion of line ends that the settings of
// the repository name changes them on the way out, and git status then says
// nothing of it: it compares what the file would be once stored again.
func same(dir, commit string) bool {
	format, err1 := pr.Git(dir, "rev-parse", "--show-object-format")
	tree, err2 := pr.Git(dir, "ls-tree", "-r", "-z", "--full-tree", commit)
	if err1 != nil || err2 != nil {
		return false
	}
	sum := map[string]func([]byte) []byte{
		"sha1":   func(b []byte) []byte { s := sha1.Sum(b); return s[:] },
		"sha256": func(b []byte) []byte { s := sha256.Sum256(b); return s[:] },
	}[strings.TrimSpace(format)]
	if sum == nil {
		return false
	}
	for _, entry := range strings.Split(strings.TrimSuffix(tree, "\x00"), "\x00") {
		meta, path, found := strings.Cut(entry, "\t")
		fields := strings.Fields(meta)
		if !found || len(fields) != 3 {
			return false
		}
		full := filepath.Join(dir, filepath.FromSlash(path))
		var content []byte
		var err error
		switch fields[0] {
		case "100644", "100755":
			content, err = os.ReadFile(full)
		case "120000":
			// A link may not lead out of dir: the checks would read
			// a file that is not in the commit.
			var target string
			target, err = os.Readlink(full)
			content = []byte(target)
			if rel, e := filepath.Rel(dir, filepath.Join(filepath.Dir(full), target)); filepath.IsAbs(target) || e != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				return false
			}
		default:
			return false
		}
		if err != nil || hex.EncodeToString(sum(append([]byte(fmt.Sprintf("blob %d\x00", len(content))), content...))) != fields[2] {
			return false
		}
	}
	return true
}

// docsOnly says whether every file the branch changes is documentation or
// an instruction for agents. A branch that changes nothing is not.
func docsOnly(files []pr.File) bool {
	for _, f := range files {
		p := f.Path
		if !strings.HasSuffix(p, ".md") && !strings.HasPrefix(p, "docs/") && !strings.HasPrefix(p, ".claude/") && !strings.HasPrefix(p, ".github/") {
			return false
		}
	}
	return len(files) > 0
}

// sh runs a command line in dir and returns what it printed, its exit
// status and how long it took. With quiet, what it writes to standard error
// is dropped and never read; without, it is a check of the skill and is not
// given the variables named GNARKSPECT_ but those in queueing.
func sh(dir, command string, quiet bool) (string, int, time.Duration) {
	fmt.Fprintln(os.Stderr, "evidence: running", map[bool]string{false: command, true: "the private check"}[quiet])
	start := time.Now()
	cmd := exec.Command("sh", "-c", command)
	cmd.Dir = dir
	if !quiet {
		for _, variable := range os.Environ() {
			if name := strings.SplitN(variable, "=", 2)[0]; !strings.HasPrefix(name, "GNARKSPECT_") || queueing[name] {
				cmd.Env = append(cmd.Env, variable)
			}
		}
	}
	var out bytes.Buffer
	cmd.Stdout = &out
	if !quiet {
		cmd.Stderr = &out
	}
	code := 0
	if err := cmd.Run(); err != nil {
		code = -1
		if exit, isExit := err.(*exec.ExitError); isExit {
			code = exit.ExitCode()
		}
	}
	return out.String(), code, time.Since(start)
}

var waitedFor = regexp.MustCompile(`^in-turn: (?:running after|waited) (\d+) s\b`)

// turn takes the lines of scripts/in-turn.pl out of what a check printed,
// and returns how long the check waited before it ran: what the last such
// line says, or nothing when there is none.
func turn(out string) (string, time.Duration) {
	var kept []string
	var waited time.Duration
	for _, line := range strings.SplitAfter(out, "\n") {
		if !strings.HasPrefix(line, "in-turn: ") {
			kept = append(kept, line)
			continue
		}
		fmt.Fprint(os.Stderr, "evidence: ", line)
		if m := waitedFor.FindStringSubmatch(line); m != nil {
			seconds, _ := strconv.Atoi(m[1])
			waited = time.Duration(seconds) * time.Second
		}
	}
	return strings.Join(kept, ""), waited
}

// privateLine says what the private check found, from the JSON document it
// printed. The check names other people's projects, so nothing of the
// document is copied: the sentence is made of the numbers in it and of the
// time a reused run finished, read as a time and written again. passed says
// whether the check exited with 0 and the document says that it passed, with
// a line that passed and none that failed. A document that says the opposite
// of the exit status counts as one that could not be read.
func privateLine(document []byte, code int) (line string, passed bool) {
	var result struct {
		OK          bool `json:"ok"`
		Passed      *int `json:"passed"`
		Failed      *int `json:"failed"`
		SkippedSlow int  `json:"skipped_slow"`
		Weak        []struct {
			Mutations float64 `json:"mutations"`
			Usual     float64 `json:"usual"`
		} `json:"weak"`
		Reused json.RawMessage `json:"reused"`
	}
	if json.Unmarshal(document, &result) != nil || result.Passed == nil || result.Failed == nil ||
		*result.Passed < 0 || *result.Failed < 0 || result.SkippedSlow < 0 || result.OK != (code == 0) {
		return fmt.Sprintf("Private check: exit status %d, and its result could not be read.", code), false
	}
	passed = code == 0 && *result.Failed == 0 && *result.Passed > 0
	s := fmt.Sprintf("Private check: exit status %d, %d of %d lines passed", code, *result.Passed, *result.Passed+*result.Failed)
	if result.SkippedSlow != 0 {
		s += fmt.Sprintf(", %d slow lines not run", result.SkippedSlow)
	}
	for _, w := range result.Weak {
		s += fmt.Sprintf(", one line weak with %g mutations tried where %g is usual", w.Mutations, w.Usual)
	}
	var reused struct {
		Finished string `json:"finished"`
	}
	if string(result.Reused) == "false" {
		return s + ". The lines ran now.", passed
	}
	if json.Unmarshal(result.Reused, &reused) == nil {
		if t, err := time.Parse("2006-01-02 15:04:05", reused.Finished); err == nil {
			return s + ". A reused answer: nothing ran now, and these are the lines of the run that finished at " + t.Format("2006-01-02 15:04:05") + ".", passed
		}
	}
	return s + ". Whether the lines ran now or are a reused answer could not be read.", passed
}

// existing makes the "Existing tests" section: every hunk of the diff of a
// test that is on the base or of what tests run on, and the new files.
func existing(root, base, head string, files []pr.File) (string, error) {
	var b, list strings.Builder
	var changed, removed, added int
	var created []string
	for _, f := range files {
		switch {
		case !pr.TestInput(f.Path):
			continue
		case f.Status == 'A':
			created = append(created, fmt.Sprintf("`%s` (%d lines)", f.Path, f.Added))
			continue
		}
		changed++
		what := fmt.Sprintf("%d lines removed or changed, %d added", f.Removed, f.Added)
		switch {
		case f.Status == 'T' || f.Removed < 0:
			fmt.Fprintf(&list, "\n`%s`: %s.\n", f.Path, map[bool]string{true: "deleted, and it was not text", false: "its type changed or it is not text"}[f.Status == 'D'])
			continue
		case f.Status == 'D':
			what = fmt.Sprintf("deleted, %d lines", f.Removed)
		case f.Mode:
			fmt.Fprintf(&list, "\n`%s`: its mode changed.\n", f.Path)
		}
		removed, added = removed+f.Removed, added+f.Added
		hunks, err := pr.Hunks(root, base, head, f.Path)
		if err != nil {
			return "", err
		}
		var lines []string
		for _, h := range hunks {
			lines = append(lines, h.Lines...)
		}
		if len(lines) > 0 {
			what += ".\n\n" + fenced("diff", strings.Join(lines, "\n"))
		} else if f.Status != 'D' {
			continue // only the mode changed
		} else {
			what += "."
		}
		fmt.Fprintf(&list, "\n`%s`: %s\n", f.Path, what)
	}
	b.WriteString("## Existing tests\n\nOf the tests on the base and of what they run on (`*_test.go`, `internal/circuits/`, `testdata/`, `example/`, `go.mod`), ")
	if changed == 0 {
		b.WriteString("the branch changes no file.\n")
	} else {
		fmt.Fprintf(&b, "the branch changes %d files: %d lines removed or changed, %d added.\n", changed, removed, added)
	}
	b.WriteString(list.String())
	if len(created) > 0 {
		b.WriteString("\nNew files: " + strings.Join(created, ", ") + ".\n")
	}
	return b.String(), nil
}

// fenced puts text in a code block whose fence is longer than any run of
// backquotes in it.
func fenced(kind, text string) string {
	fence := "```"
	for strings.Contains(text, fence) {
		fence += "`"
	}
	return fence + kind + "\n" + text + "\n" + fence
}

// clean takes the paths of the directories, each a checkout, and of the home
// directory out of output.
func clean(out string, dirs ...string) string {
	for _, dir := range dirs {
		out = strings.ReplaceAll(out, dir, ".")
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		out = strings.ReplaceAll(out, home, "~")
	}
	return out
}

// tail returns the last n lines of out that are not empty and do not say
// that the go command downloaded something, which it does once.
func tail(out string, n int) string {
	var lines []string
	for _, line := range strings.Split(out, "\n") {
		if strings.TrimSpace(line) != "" && !strings.HasPrefix(line, "go: downloading ") {
			lines = append(lines, strings.TrimRight(line, " \t\r"))
		}
	}
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

var (
	testTime    = regexp.MustCompile(`^((?:ok|FAIL)\s+\S+)\s+(?:\d+(?:\.\d+)?s|\(cached\))$`)
	commandTime = regexp.MustCompile("(: exit status -?\\d+), \\d+ s(?:(, after )\\d+( s waiting its turn in `" + regexp.QuoteMeta(turns) + "` of the base))?$")
	// The line of the private check, as privateLine and evidence write it.
	// A line that is not written so is compared as it is.
	privateRun = regexp.MustCompile(`^(Private check: exit status -?\d+, (?:and its result could not be read|\d+ of \d+ lines passed(?:, \d+ slow lines not run)?))` +
		`(?:, one line weak with [0-9.e+-]+ mutations tried where [0-9.e+-]+ is usual)*\.` +
		`(?: The lines ran now\.| Whether the lines ran now or are a reused answer could not be read\.|` +
		` A reused answer: nothing ran now, and these are the lines of the run that finished at [0-9-]+ [0-9:]+\.)? It took \d+ s\.$`)
)

// stable returns the lines of the block in text, from the first line that
// begins one to the last line that ends one, without what differs from one
// run to the next on the same commit: how long a command or a package's
// tests took or waited for its turn, and of the private check whether it ran or was a reused
// answer and whether a line of it was weak.
func stable(text string) []string {
	lines := strings.Split(text, "\n")
	first, last := -1, -1
	for i := range lines {
		lines[i] = strings.TrimRight(lines[i], " \t\r")
		if lines[i] == begin && first < 0 {
			first = i
		}
		if lines[i] == end {
			last = i
		}
	}
	if first < 0 || last < first {
		return nil
	}
	lines = lines[first+1 : last]
	for i, line := range lines {
		// The section of existing tests holds hunks of the diff,
		// which no run changes: they are compared as they are.
		if line == "## Existing tests" {
			break
		}
		line = testTime.ReplaceAllString(line, "$1")
		line = commandTime.ReplaceAllString(line, "$1$2$3")
		lines[i] = privateRun.ReplaceAllString(line, "$1")
	}
	return lines
}

// differences lists the lines that the block pasted in a description and
// the block printed now do not share, each with the side it is on.
func differences(pasted, printed string) []string {
	was, is := stable(pasted), stable(printed)
	count := map[string]int{}
	for _, line := range was {
		count[line]++
	}
	var diff []string
	for _, line := range is {
		if count[line] > 0 {
			count[line]--
		} else {
			diff = append(diff, "printed now: "+line)
		}
	}
	for _, line := range was {
		if count[line] > 0 {
			count[line]--
			diff = append(diff, "pasted:      "+line)
		}
	}
	if len(was) == 0 {
		diff = append(diff, "pasted:      no block between the evidence:begin and evidence:end lines")
	}
	if len(diff) == 0 && strings.Join(was, "\n") != strings.Join(is, "\n") {
		diff = append(diff, "pasted:      the lines of the block printed now, in another order")
	}
	return diff
}
