package pr

import (
	"fmt"
	"strings"
)

// Judges are the files that judge a change. A pull request that touches one
// is the owner's to merge.
var Judges = []string{".github/", ".claude/", "scripts/", "internal/pr/", "CLAUDE.md", "go.mod", "go.sum"}

// Verdict says who merges a pull request that changes files. owner holds the
// reasons it is the owner's; when it is empty, the author may merge, on the
// condition that added says, if it is not empty. A change that Verdict
// cannot read is the owner's.
func Verdict(files []File) (owner []string, added string) {
	var judges, tests, unread []string
	var removed, more int
	for _, f := range files {
		judge := false
		for _, j := range Judges {
			judge = judge || f.Path == j || strings.HasSuffix(j, "/") && strings.HasPrefix(f.Path, j)
		}
		switch {
		case judge:
			judges = append(judges, f.Path)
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
	if more > 0 {
		added = fmt.Sprintf("%d lines added to tests or to what they run on", more)
	}
	return owner, added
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
