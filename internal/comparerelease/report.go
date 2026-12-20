package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// result and record are what calls_test.go.txt writes, one record a line.
type result struct {
	Code   int    `json:"code"`
	Stdout []byte `json:"stdout"`
	Stderr []byte `json:"stderr"`
}

type record struct {
	Call     int      `json:"call"`
	Args     []string `json:"args"`
	Dir      string   `json:"dir"`
	Release  result   `json:"release"`
	Checkout result   `json:"checkout"`
	Changed  []string `json:"changed"`
	Error    string   `json:"error"`
}

func readRecords(name string) ([]record, error) {
	data, err := os.ReadFile(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var recs []record
	for i, line := range bytes.Split(bytes.TrimSuffix(data, []byte("\n")), []byte("\n")) {
		var rec record
		if err := json.Unmarshal(line, &rec); err != nil {
			return nil, fmt.Errorf("call %d: %v", i+1, err)
		}
		recs = append(recs, rec)
	}
	return recs, nil
}

// testRun is what go test -json said: which test made each call, which tests
// failed and what they printed.
type testRun struct {
	tests  map[int]string
	failed []string
	output map[string]*strings.Builder
	other  strings.Builder
	passed bool
	stderr string
}

const callLine = "gnarkspect-compare-call "

func parseTest(out []byte) testRun {
	t := testRun{tests: map[int]string{}, output: map[string]*strings.Builder{}}
	s := bufio.NewScanner(bytes.NewReader(out))
	s.Buffer(nil, 64<<20)
	for s.Scan() {
		var e struct{ Action, Test, Output string }
		if err := json.Unmarshal(s.Bytes(), &e); err != nil {
			t.other.Write(s.Bytes())
			t.other.WriteByte('\n')
			continue
		}
		switch {
		case e.Action == "output" && strings.HasPrefix(e.Output, callLine):
			if n, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(e.Output, callLine))); err == nil {
				t.tests[n] = e.Test
			}
		case e.Action == "output" && e.Test != "":
			b := t.output[e.Test]
			if b == nil {
				b = &strings.Builder{}
				t.output[e.Test] = b
			}
			b.WriteString(e.Output)
		case e.Action == "output":
			t.other.WriteString(e.Output)
		case e.Action == "fail" && e.Test != "":
			t.failed = append(t.failed, e.Test)
		}
	}
	return t
}

// explain says why go test failed: the tests that failed, with the last lines
// each printed, and what it printed outside a test.
func (t *testRun) explain(w io.Writer) {
	for _, name := range t.failed {
		if b := t.output[name]; b != nil {
			fmt.Fprintf(w, "--- %s failed:\n%s", name, lastLines(b.String(), 20))
		}
	}
	if s := lastLines(t.other.String()+t.stderr, 20); s != "" {
		fmt.Fprint(w, s)
	}
}

func lastLines(s string, n int) string {
	lines := strings.SplitAfter(strings.TrimRight(s, "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	out := strings.Join(lines, "")
	if out != "" {
		out += "\n"
	}
	return out
}

// tmpNames matches a path to a directory gnarkspect-<number> in tmpdir, the
// temporary directory the tool gives the commands it runs, as a call made in
// dir prints it. A directory there with that name is the command's own
// (os.MkdirTemp("", "gnarkspect-")), the go command prints its path in some
// messages, and its number is random. The path is matched whole, not as the
// end of a longer one: tmpdir in full, as given or with its links resolved,
// or the relative path from dir to it, as filepath.Rel gives it.
func tmpNames(tmpdir, dir string) *regexp.Regexp {
	prefixes := map[string]bool{}
	add := func(base, target string) {
		prefixes[filepath.ToSlash(target)+"/"] = true
		if rel, err := filepath.Rel(base, target); err == nil && base != "" {
			prefixes[filepath.ToSlash(rel)+"/"] = true
		}
	}
	add(dir, tmpdir)
	resolvedTmp, err1 := filepath.EvalSymlinks(tmpdir)
	resolvedDir, err2 := filepath.EvalSymlinks(dir)
	if err1 == nil && err2 == nil {
		add(resolvedDir, resolvedTmp)
	}
	var alternatives []string
	for p := range prefixes {
		alternatives = append(alternatives, regexp.QuoteMeta(p))
	}
	sort.Strings(alternatives)
	return regexp.MustCompile(`(?m)(^|[^\w./-])(` + strings.Join(alternatives, "|") + `)gnarkspect-[0-9]+\b`)
}

// compared is what of a result is compared: its exit status, and its output
// byte for byte (a Go string holds any bytes) but for the number of a
// directory names matches.
type compared struct {
	Code           int
	Stdout, Stderr string
}

func comparable(r result, names *regexp.Regexp) compared {
	c := compared{Code: r.Code, Stdout: string(r.Stdout), Stderr: string(r.Stderr)}
	if names != nil {
		c.Stdout = names.ReplaceAllString(c.Stdout, "${1}${2}gnarkspect-N")
		c.Stderr = names.ReplaceAllString(c.Stderr, "${1}${2}gnarkspect-N")
	}
	return c
}

// report prints each call whose answers differ, then how many were the same,
// and returns the exit status.
func report(stdout, stderr io.Writer, base string, recs []record, t testRun, tmpdir string) int {
	same, couldNot, changed := 0, 0, false
	tests := map[string]bool{}
	for _, rec := range recs {
		names := tmpNames(tmpdir, rec.Dir)
		release, checkout := comparable(rec.Release, names), comparable(rec.Checkout, names)
		name := t.tests[rec.Call]
		if name == "" {
			name = fmt.Sprintf("call %d", rec.Call)
		} else {
			tests[strings.SplitN(name, "/", 2)[0]] = true
		}
		switch {
		case rec.Error != "":
			couldNot++
			fmt.Fprintf(stdout, "NOT RUN %s: %s\n    %s\n", name, showArgs(rec.Args), rec.Error)
		case release == checkout && len(rec.Changed) == 0:
			same++
		default:
			fmt.Fprintf(stdout, "DIFFERS %s: %s\n", name, showArgs(rec.Args))
			if release.Code != checkout.Code {
				fmt.Fprintf(stdout, "    exit status %d, and %d from the working tree\n", release.Code, checkout.Code)
			}
			printDiff(stdout, "stdout", release.Stdout, checkout.Stdout)
			printDiff(stdout, "stderr", release.Stderr, checkout.Stderr)
			if len(rec.Changed) > 0 {
				changed = true
				fmt.Fprintf(stdout, "    files the working tree's command changed: %s\n", strings.Join(rec.Changed, ", "))
			}
		}
	}
	code := 0
	if same < len(recs) {
		code = 1
	}
	if !t.passed {
		t.explain(stderr)
		if changed {
			fmt.Fprintf(stderr, "comparerelease: the tests of %s failed after the working tree's command changed files\n", base)
		} else {
			fmt.Fprintf(stderr, "comparerelease: the tests of %s failed in their own tree, so the calls cannot be trusted to be theirs\n", base)
			code = 2
		}
	}
	if couldNot > 0 {
		code = 2
	}
	plural := "s"
	if len(tests) == 1 {
		plural = ""
	}
	fmt.Fprintf(stdout, "%d of %d calls the same, made by %d test%s of %s\n", same, len(recs), len(tests), plural, base)
	return code
}

const maxDiffLines = 20

// printDiff prints the lines of one stream that only one command printed:
// "-" for the release, "+" for the working tree.
func printDiff(w io.Writer, stream, release, checkout string) {
	if release == checkout {
		return
	}
	lines := diffLines(release, checkout)
	for i, l := range lines {
		if i == maxDiffLines {
			fmt.Fprintf(w, "    %s: and %d lines more\n", stream, len(lines)-i)
			break
		}
		fmt.Fprintf(w, "    %s %s\n", stream, l)
	}
}

// diffLines returns the lines of a and of b that are not in a longest
// sequence of lines common to both, in order, each marked "-" (from a) or
// "+" (from b). A last line without a newline is marked as such, so that two
// texts that differ only there do not look the same.
func diffLines(a, b string) []string {
	x, y := splitLines(a), splitLines(b)
	start := 0
	for start < len(x) && start < len(y) && x[start] == y[start] {
		start++
	}
	endX, endY := len(x), len(y)
	for endX > start && endY > start && x[endX-1] == y[endY-1] {
		endX--
		endY--
	}
	x, y = x[start:endX], y[start:endY]
	if len(x)*len(y) > 4<<20 {
		// Too long to align: every line of each side.
		return append(mark("-", x), mark("+", y)...)
	}
	// lcs[i][j] is the length of a longest common sequence of x[i:] and y[j:].
	lcs := make([][]int, len(x)+1)
	for i := range lcs {
		lcs[i] = make([]int, len(y)+1)
	}
	for i := len(x) - 1; i >= 0; i-- {
		for j := len(y) - 1; j >= 0; j-- {
			if x[i] == y[j] {
				lcs[i][j] = lcs[i+1][j+1] + 1
			} else if lcs[i+1][j] >= lcs[i][j+1] {
				lcs[i][j] = lcs[i+1][j]
			} else {
				lcs[i][j] = lcs[i][j+1]
			}
		}
	}
	var out []string
	i, j := 0, 0
	for i < len(x) || j < len(y) {
		switch {
		case i < len(x) && j < len(y) && x[i] == y[j]:
			i++
			j++
		case j == len(y) || (i < len(x) && lcs[i+1][j] >= lcs[i][j+1]):
			out = append(out, "- "+show(x[i]))
			i++
		default:
			out = append(out, "+ "+show(y[j]))
			j++
		}
	}
	return out
}

func splitLines(s string) []string {
	lines := strings.SplitAfter(s, "\n")
	if lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	return lines
}

func mark(sign string, lines []string) []string {
	var out []string
	for _, l := range lines {
		out = append(out, sign+" "+show(l))
	}
	return out
}

func show(line string) string {
	if strings.HasSuffix(line, "\n") {
		return strings.TrimSuffix(line, "\n")
	}
	return line + " (no newline at the end)"
}

const plain = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_./=:,@%+-"

// showArgs writes the arguments of a call as a command line, quoting those
// a shell would split or read otherwise.
func showArgs(args []string) string {
	if len(args) == 0 {
		return "gnarkspect (no arguments)"
	}
	parts := []string{"gnarkspect"}
	for _, a := range args {
		if a == "" || strings.IndexFunc(a, func(r rune) bool { return !strings.ContainsRune(plain, r) }) >= 0 {
			a = strconv.Quote(a)
		}
		parts = append(parts, a)
	}
	return strings.Join(parts, " ")
}
