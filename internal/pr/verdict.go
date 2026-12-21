package pr

import (
	"fmt"
	"regexp"
	"strings"
)

// Judges are the directories whose files judge a change, and instructing
// the names of the files that tell agents what to do, in any directory, as
// does a .claude directory. A pull request that touches one is the owner's
// to merge. Names are compared without case, which a file system may not
// tell apart.
var (
	Judges      = []string{".github/", ".claude/", "scripts/", "internal/pr/", "internal/comparerelease/"}
	instructing = map[string]bool{"claude.md": true, "claude.local.md": true, "agents.md": true, "gemini.md": true, ".cursorrules": true, ".mcp.json": true}
	// building are the names of the files that decide what the tests
	// build with and which packages `go test ./...` runs: a go.mod takes
	// its directory out of the module. They judge a change too, and so
	// does a vendor directory, unless they are in a testdata directory,
	// which the go command does not enter and where they are what a test
	// runs on.
	building = map[string]bool{"go.mod": true, "go.sum": true, "go.work": true, "go.work.sum": true}
)

// Judge says whether the file at path judges a change.
func Judge(path string) bool {
	lower := strings.ToLower(path)
	for _, j := range Judges {
		if strings.HasPrefix(lower, j) {
			return true
		}
	}
	dirs, exact := strings.Split(lower, "/"), strings.Split(path, "/")
	name := dirs[len(dirs)-1]
	testdata, vendor, claude := false, false, false
	for i, dir := range dirs[:len(dirs)-1] {
		// The go command skips a directory named testdata, in this case
		// only.
		testdata = testdata || exact[i] == "testdata"
		vendor = vendor || dir == "vendor"
		claude = claude || dir == ".claude"
	}
	return claude || instructing[name] || !testdata && (building[name] || vendor)
}

// Verdict says who merges a pull request that changes files. owner holds the
// reasons it is the owner's; when it is empty, the author may merge, on the
// condition that added says, if it is not empty. A change that Verdict
// cannot read is the owner's.
func Verdict(files []File) (owner []string, added string) {
	var judges, tests, unread, stops []string
	var removed, more int
	for _, f := range files {
		switch {
		case Judge(f.Path):
			judges = append(judges, f.Path)
		case f.Stops && !TestInput(f.Path):
			stops = append(stops, f.Path)
		case !TestInput(f.Path):
		case f.Status == 'A':
			// A new file that tests already there may run on, and a
			// new test file, which can change how the tests of its
			// package run: the verifier reads them. One that is
			// empty or not text counts as a line.
			more += f.Added
			if f.Added == 0 {
				more++
			}
		case f.Status == 'D' && f.Removed >= 0:
			removed += f.Removed
			tests = append(tests, f.Path)
		case f.Status != 'M' || f.Mode || f.Removed < 0:
			unread = append(unread, f.Path)
		case f.Removed > 0:
			removed += f.Removed
			tests = append(tests, f.Path)
		default:
			more += f.Added
		}
	}
	if len(tests) > 0 {
		owner = append(owner, fmt.Sprintf("%d lines of an existing test or of what one runs on removed or changed (%s)", removed, some(tests)))
	}
	if len(unread) > 0 {
		owner = append(owner, "an existing test or what one runs on changed its type or its mode, or is not text ("+some(unread)+")")
	}
	if len(judges) > 0 {
		owner = append(owner, "touches what judges a change ("+some(judges)+")")
	}
	var also []string
	if more > 0 {
		also = append(also, fmt.Sprintf("%d lines added to tests or to what they run on", more))
	}
	if len(stops) > 0 {
		also = append(also, "an init function or a call that ends the process added outside the tests ("+some(stops)+")")
	}
	return owner, strings.Join(also, "; ")
}

// stopping is an added line that can skip or stop the tests of a package
// from outside them: an init function, which runs before every test, or a
// call that ends the process.
var stopping = regexp.MustCompile(`^\+\s*func\s+init\s*\(|\b(os|syscall)\.Exit\s*\(`)

// MarkStops sets Stops on each file of Go that is not a test, judges no
// change and is not what tests run on, when a line it adds starts an init
// function or calls os.Exit or syscall.Exit. The program does not read Go:
// this points the verifier at the lines, and does not say what they do.
func MarkStops(dir, base, head string, files []File) error {
	for i, f := range files {
		if !strings.HasSuffix(f.Path, ".go") || strings.HasSuffix(f.Path, "_test.go") || Judge(f.Path) || TestInput(f.Path) || f.Status != 'A' && f.Status != 'M' {
			continue
		}
		hunks, err := Hunks(dir, base, head, f.Path)
		if err != nil {
			return err
		}
		for _, h := range hunks {
			for _, line := range h.Lines[1:] {
				files[i].Stops = files[i].Stops || strings.HasPrefix(line, "+") && stopping.MatchString(line)
			}
		}
	}
	return nil
}

// Line is the one line that says who merges: "author may merge", alone or
// with the condition, or "owner: " and the reasons. also holds reasons that
// another check found.
func Line(files []File, also []string) string {
	owner, added := Verdict(files)
	owner = append(owner, also...)
	switch {
	case len(owner) > 0:
		// A path or a reason may hold a line end.
		return "owner: " + strings.Join(strings.Fields(strings.Join(owner, "; ")), " ")
	case added != "":
		return "author may merge if they ask for no less: " + added
	}
	return "author may merge"
}

// some names the first three of paths and counts the others.
func some(paths []string) string {
	if len(paths) > 3 {
		return strings.Join(paths[:3], ", ") + fmt.Sprintf(" and %d more", len(paths)-3)
	}
	return strings.Join(paths, ", ")
}
