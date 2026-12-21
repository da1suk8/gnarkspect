// Package pr reads what a branch changes, for the programs that judge a pull
// request. Nothing here is imported by gnarkspect itself.
package pr

import (
	"bytes"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
)

// File is one file that differs between two commits. A rename is not
// followed: a file that moved is one file deleted and one added.
type File struct {
	Path    string
	Status  byte // A added, D deleted, M modified, T changed its type
	Mode    bool // the file mode on the base is not the one on the head
	Added   int  // lines added
	Removed int  // lines removed or changed; -1 for a binary file
	Stops   bool // set by MarkStops
}

// Hunk is one hunk of a file's diff. Lines[0] is its @@ line.
type Hunk struct {
	Lines          []string
	Added, Removed int
}

// Git runs git in dir and returns what it printed.
func Git(dir string, args ...string) (string, error) {
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("git %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return string(out), nil
}

// Changed lists the files that differ between base and head, in git's order.
func Changed(dir, base, head string) ([]File, error) {
	raw, err := Git(dir, "diff", "--no-renames", "--raw", "-z", base, head)
	if err != nil {
		return nil, err
	}
	counts, err := Git(dir, "diff", "--no-renames", "--numstat", "-z", base, head)
	if err != nil {
		return nil, err
	}
	var files []File
	var ids [][2]string
	at := map[string]int{}
	// ":100644 100755 <id> <id> M", then the path, each ended by a NUL.
	for parts := strings.Split(raw, "\x00"); len(parts) >= 2; parts = parts[2:] {
		meta := strings.Fields(parts[0])
		if len(meta) != 5 || !strings.HasPrefix(meta[0], ":") {
			return nil, fmt.Errorf("git diff --raw: cannot read %q", parts[0])
		}
		at[parts[1]] = len(files)
		files = append(files, File{Path: parts[1], Status: meta[4][0], Mode: meta[0][1:] != meta[1] && meta[4] == "M"})
		ids = append(ids, [2]string{meta[2], meta[3]})
	}
	// "<added> TAB <removed> TAB <path>", ended by a NUL; "-" twice for a binary file.
	for _, line := range strings.Split(counts, "\x00") {
		cols := strings.SplitN(line, "\t", 3)
		if len(cols) != 3 {
			continue
		}
		i, ok := at[cols[2]]
		if !ok {
			return nil, fmt.Errorf("git diff --numstat: %q is not in git diff --raw", cols[2])
		}
		added, err1 := strconv.Atoi(cols[0])
		removed, err2 := strconv.Atoi(cols[1])
		if err1 != nil || err2 != nil {
			added, removed = 0, -1
		}
		files[i].Added, files[i].Removed = added, removed
	}
	// An attribute in the repository, or in its settings, can make git take
	// a text file for one that is not, and then it counts no line, even
	// with --text. A file is text here when neither side has a NUL byte in
	// its first 8000, which is how git tells when nothing says otherwise,
	// and its lines are counted from its hunks, which are read as text.
	for i := range files {
		if files[i].Removed >= 0 || !text(dir, ids[i]) {
			continue
		}
		hunks, err := Hunks(dir, base, head, files[i].Path)
		if err != nil {
			return nil, err
		}
		files[i].Added, files[i].Removed = 0, 0
		for _, h := range hunks {
			files[i].Added += h.Added
			files[i].Removed += h.Removed
		}
	}
	return files, nil
}

// text says whether the blobs of both sides of a file, where a side has
// one, have no NUL byte in their first 8000 bytes.
func text(dir string, ids [2]string) bool {
	for _, id := range ids {
		if strings.Trim(id, "0") == "" {
			continue
		}
		content, err := Git(dir, "cat-file", "blob", id)
		if err != nil {
			return false
		}
		if len(content) > 8000 {
			content = content[:8000]
		}
		if strings.IndexByte(content, 0) >= 0 {
			return false
		}
	}
	return true
}

// Hunks returns the hunks of one file's diff between base and head, read
// as text whatever an attribute says: Changed says which files are text.
func Hunks(dir, base, head, path string) ([]Hunk, error) {
	out, err := Git(dir, "diff", "--no-renames", "--no-color", "--no-ext-diff", "--no-textconv", "--text", "--diff-algorithm=myers", "-U3", base, head, "--", ":(literal)"+path)
	if err != nil {
		return nil, err
	}
	var hunks []Hunk
	for _, line := range strings.Split(strings.TrimSuffix(out, "\n"), "\n") {
		switch {
		case strings.HasPrefix(line, "@@ "):
			hunks = append(hunks, Hunk{})
		case len(hunks) == 0:
			continue // the lines before the first hunk name the file
		case strings.HasPrefix(line, "+"):
			hunks[len(hunks)-1].Added++
		case strings.HasPrefix(line, "-"):
			hunks[len(hunks)-1].Removed++
		}
		h := &hunks[len(hunks)-1]
		h.Lines = append(h.Lines, line)
	}
	return hunks, nil
}

// TestInput says whether path is a test or something tests run on: a
// *_test.go file, a file of internal/circuits/, of a testdata/ or of
// example/, or the go.mod that pins the gnark the tests run with. Names are
// compared without case, which a file system may not tell apart.
func TestInput(path string) bool {
	path = strings.ToLower(path)
	return strings.HasSuffix(path, "_test.go") || path == "go.mod" ||
		strings.HasPrefix(path, "internal/circuits/") || strings.HasPrefix(path, "example/") ||
		strings.HasPrefix(path, "testdata/") || strings.Contains(path, "/testdata/")
}
