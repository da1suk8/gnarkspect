package pr

import (
	"reflect"
	"testing"
)

func TestVerdict(t *testing.T) {
	for _, c := range []struct {
		name  string
		files []File
		owner []string
		added string
	}{
		{name: "nothing changed"},
		{name: "the library, the command and the docs", files: []File{
			{Path: "gnarkspect.go", Status: 'M', Added: 10, Removed: 4}, {Path: "cmd/gnarkspect/main.go", Status: 'M', Added: 3, Removed: 3},
			{Path: "docs/command.md", Status: 'M', Added: 5, Removed: 1}, {Path: "README.md", Status: 'M', Added: 1, Removed: 1},
			{Path: "mutate.go", Status: 'D', Removed: 900}, {Path: "new.go", Status: 'A', Added: 50}, {Path: "docs/image.png", Status: 'M', Removed: -1},
		}},
		{name: "new tests", files: []File{{Path: "cmd/gnarkspect/new_test.go", Status: 'A', Added: 120}, {Path: "new_test.go", Status: 'A', Added: 1}},
			added: "121 lines added to tests or to what they run on"},
		{name: "lines added to an existing test", files: []File{{Path: "gnarkspect_test.go", Status: 'M', Added: 40}, {Path: "example/circuit.go", Status: 'M', Added: 2}},
			added: "42 lines added to tests or to what they run on"},
		{name: "files added to what tests run on", files: []File{
			{Path: "internal/circuits/new.go", Status: 'A', Added: 30}, {Path: "cmd/gnarkspect/testdata/new/go.mod", Status: 'A', Added: 3},
			{Path: "example/new.go", Status: 'A', Added: 7}, {Path: "example/new_test.go", Status: 'A', Added: 9},
			{Path: "testdata/new-image", Status: 'A', Removed: -1}, {Path: "testdata/empty", Status: 'A'},
			{Path: "cmd/gnarkspect/testdata/new/new_test.go", Status: 'A', Added: 4}, {Path: "cmd/x/testdata/vendor/a.go", Status: 'A', Added: 1},
		}, added: "56 lines added to tests or to what they run on"},
		{name: "one line of an existing test changed", files: []File{{Path: "gnarkspect_test.go", Status: 'M', Added: 1, Removed: 1}},
			owner: []string{"1 lines of an existing test or of what one runs on removed or changed (gnarkspect_test.go)"}},
		{name: "lines removed in several files, next to lines added", files: []File{
			{Path: "a_test.go", Status: 'M', Added: 9, Removed: 2}, {Path: "example/circuit.go", Status: 'M', Removed: 1}, {Path: "internal/circuits/c.go", Status: 'M', Added: 1, Removed: 1},
			{Path: "x/testdata/want.txt", Status: 'M', Removed: 3}, {Path: "x/testdata/m/go.mod", Status: 'M', Added: 1, Removed: 1}, {Path: "b_test.go", Status: 'M', Added: 5},
		}, owner: []string{"8 lines of an existing test or of what one runs on removed or changed (a_test.go, example/circuit.go, internal/circuits/c.go and 2 more)"},
			added: "5 lines added to tests or to what they run on"},
		{name: "a test deleted", files: []File{{Path: "gone_test.go", Status: 'D', Removed: 80}},
			owner: []string{"80 lines of an existing test or of what one runs on removed or changed (gone_test.go)"}},
		{name: "an empty test file deleted", files: []File{{Path: "testdata/empty", Status: 'D'}},
			owner: []string{"0 lines of an existing test or of what one runs on removed or changed (testdata/empty)"}},
		// A rename is the file deleted and the file added.
		{name: "a test renamed", files: []File{{Path: "a_test.go", Status: 'D', Removed: 80}, {Path: "b_test.go", Status: 'A', Added: 80}},
			owner: []string{"80 lines of an existing test or of what one runs on removed or changed (a_test.go)"}, added: "80 lines added to tests or to what they run on"},
		{name: "what the program cannot read", files: []File{
			{Path: "testdata/image", Status: 'M', Removed: -1}, {Path: "testdata/gone-image", Status: 'D', Removed: -1},
			{Path: "testdata/run.sh", Status: 'M', Mode: true}, {Path: "testdata/link", Status: 'T'}, {Path: "example/sub", Status: 'U'},
		}, owner: []string{"an existing test or what one runs on changed its type or its mode, or is not text (testdata/image, testdata/gone-image, testdata/run.sh and 2 more)"}},
		{name: "what judges a change, added, changed or deleted", files: []File{
			{Path: ".claude/agents/verifier.md", Status: 'M', Added: 1}, {Path: ".claude/skills/new/SKILL.md", Status: 'A', Added: 9},
			{Path: ".github/workflows/test.yml", Status: 'M', Added: 1, Removed: 1}, {Path: ".github/pull_request_template.md", Status: 'D', Removed: 9},
			{Path: "CLAUDE.md", Status: 'M', Added: 1}, {Path: "go.mod", Status: 'M', Added: 1}, {Path: "go.sum", Status: 'M', Added: 2},
			{Path: "internal/pr/diff.go", Status: 'M', Added: 1}, {Path: "internal/pr/merge/main_test.go", Status: 'M', Added: 1, Removed: 5},
			{Path: "scripts/test-gnark-versions.sh", Status: 'M', Mode: true}, {Path: "scripts/new.sh", Status: 'A', Added: 1},
			// A go.mod takes its directory out of what `go test ./...` runs.
			{Path: "cmd/gnarkspect/go.mod", Status: 'A', Added: 1}, {Path: "example/go.mod", Status: 'M', Added: 1, Removed: 1}, {Path: "example/go.sum", Status: 'M', Added: 2},
			{Path: "go.work", Status: 'A', Added: 3}, {Path: "go.work.sum", Status: 'A', Added: 2}, {Path: "vendor/modules.txt", Status: 'A', Added: 9},
			{Path: "internal/vendor/github.com/consensys/gnark/frontend/api.go", Status: 'A', Added: 9},
			{Path: "cmd/CLAUDE.md", Status: 'A', Added: 1}, {Path: "docs/CLAUDE.local.md", Status: 'A', Added: 1}, {Path: "AGENTS.md", Status: 'A', Added: 1},
			{Path: ".mcp.json", Status: 'A', Added: 1}, {Path: "testdata/CLAUDE.md", Status: 'A', Added: 1},
			// A file system may not tell names apart by case.
			{Path: "cmd/gnarkspect/Go.mod", Status: 'A', Added: 1}, {Path: "cmd/claude.md", Status: 'A', Added: 1}, {Path: ".Claude/settings.json", Status: 'A', Added: 1},
			{Path: "x/TestData/go.mod", Status: 'A', Added: 1}, {Path: "Vendor/a.go", Status: 'A', Added: 1},
			{Path: "cmd/.claude/settings.json", Status: 'A', Added: 1}, {Path: "GEMINI.md", Status: 'A', Added: 1}, {Path: ".cursorrules", Status: 'A', Added: 1},
			{Path: "Scripts/a.sh", Status: 'A', Added: 1}, {Path: ".GitHub/workflows/x.yml", Status: 'A', Added: 1}, {Path: "Internal/PR/x.go", Status: 'A', Added: 1, Stops: true},
			// The comparison the verifier runs for keys and the exit status.
			{Path: "internal/comparerelease/report.go", Status: 'M', Added: 1, Removed: 1}, {Path: "internal/comparerelease/main_test.go", Status: 'M', Removed: 3},
		}, owner: []string{"touches what judges a change (.claude/agents/verifier.md, .claude/skills/new/SKILL.md, .github/workflows/test.yml and 33 more)"}},
		// Code outside the tests that can skip or stop them: the verifier
		// reads it. What tests run on counts as lines added already.
		{name: "an init or an exit outside the tests", files: []File{
			{Path: "quiet.go", Status: 'A', Added: 5, Stops: true}, {Path: "cmd/gnarkspect/main.go", Status: 'M', Added: 1, Removed: 1, Stops: true},
			{Path: "example/circuit.go", Status: 'M', Added: 2, Stops: true}, {Path: "new_test.go", Status: 'A', Added: 2},
		}, added: "4 lines added to tests or to what they run on; an init function or a call that ends the process added outside the tests (quiet.go, cmd/gnarkspect/main.go)"},
		{name: "four of them", files: []File{
			{Path: "CLAUDE.md", Status: 'M', Added: 1}, {Path: "go.mod", Status: 'M', Added: 1}, {Path: "go.sum", Status: 'M', Added: 1}, {Path: "scripts/a.sh", Status: 'A', Added: 1},
		}, owner: []string{"touches what judges a change (CLAUDE.md, go.mod, go.sum and 1 more)"}},
		{name: "names that only look like a judge or a test", files: []File{
			{Path: "docs/CLAUDE.md.txt", Status: 'M', Removed: 1}, {Path: "example.go", Status: 'M', Removed: 1}, {Path: "scripts.go", Status: 'M', Removed: 1},
			{Path: "internal/product/a.go", Status: 'M', Removed: 1}, {Path: "docs/go.mod.md", Status: 'A', Added: 1}, {Path: "a_test.go.txt", Status: 'D', Removed: 1},
			{Path: "vendors/a.go", Status: 'M', Removed: 1}, {Path: "docs/vendor", Status: 'M', Removed: 1}, {Path: "internal/prose/a.go", Status: 'M', Removed: 1},
			{Path: "internal/comparereleases/a.go", Status: 'M', Removed: 1}, {Path: "internal/comparerelease.go", Status: 'M', Removed: 1},
		}},
		{name: "both", files: []File{{Path: "CLAUDE.md", Status: 'M', Added: 1}, {Path: "a_test.go", Status: 'M', Removed: 2}},
			owner: []string{"2 lines of an existing test or of what one runs on removed or changed (a_test.go)", "touches what judges a change (CLAUDE.md)"}},
	} {
		owner, added := Verdict(c.files)
		if !reflect.DeepEqual(owner, c.owner) || added != c.added {
			t.Errorf("%s:\n got %q, %q\nwant %q, %q", c.name, owner, added, c.owner, c.added)
		}
	}
}
