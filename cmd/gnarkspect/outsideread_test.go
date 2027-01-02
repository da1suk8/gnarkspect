package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"testing"
	"testing/iotest"
)

// TestRunNotInRunBound holds how much a run reads of a package it was not
// given: regular files alone, and 16 MiB of one package at most.
// A file past that is named in not_read, and the run ends as it would have.
func TestRunNotInRunBound(t *testing.T) {
	const frontend = "\nimport \"github.com/consensys/gnark/frontend\"\n"
	circuit := func(name string) string {
		return fmt.Sprintf(`
type %s struct {
	Out frontend.Variable `+"`gnark:\",public\"`"+`
	In  frontend.Variable
}

func (c *%s) Define(api frontend.API) error {
	api.AssertIsEqual(c.In, c.Out)
	return nil
}
`, name, name)
	}
	// sized is a file of a package with a circuit, made size bytes long
	// with spaces: it parses whatever its size, so that a type of it that
	// is missing says the file was not read.
	sized := func(pkg, name string, size int) string {
		source := "package " + pkg + "\n" + frontend + circuit(name)
		if len(source) > size {
			t.Fatalf("a file of %d bytes cannot hold the circuit", size)
		}
		return source + strings.Repeat(" ", size-len(source))
	}

	// What docs/command.md says is read of a package: 16 MiB.
	const bound = 16 << 20

	dir := targetModule(t)
	write(t, filepath.Join(dir, "pay", "pay.go"), "package pay\n"+frontend+circuit("Plain"))
	// One file of as many bytes as are read, and one of a byte more.
	write(t, filepath.Join(dir, "exact", "exact.go"), sized("exact", "Exact", bound))
	write(t, filepath.Join(dir, "over", "over.go"), sized("over", "Over", bound+1))
	// Two files that come to as many bytes as are read, and a third.
	write(t, filepath.Join(dir, "sum", "a.go"), sized("sum", "First", bound/2))
	write(t, filepath.Join(dir, "sum", "b.go"), sized("sum", "Second", bound/2))
	write(t, filepath.Join(dir, "sum", "c.go"), sized("sum", "Third", 1024))
	// A file of as many bytes as are read, after a file of a few bytes.
	write(t, filepath.Join(dir, "second", "a.go"), "package second\n")
	write(t, filepath.Join(dir, "second", "b.go"), sized("second", "Late", bound))
	// A file that is not read may be the one with the word Define, so the
	// files of its package that do not parse are named beside it, also
	// where no file that was read has the word: here the only file with
	// the word is past what is read, and there no file can be read for it.
	write(t, filepath.Join(dir, "word", "big.go"), sized("word", "Big", bound+1))
	write(t, filepath.Join(dir, "word", "broken.go"), "package word\n\nfunc (\n")
	write(t, filepath.Join(dir, "word", "fine.go"), "package word\n")
	write(t, filepath.Join(dir, "gone", "broken.go"), "package gone\n\nfunc (\n")
	linked := os.Symlink("nothing", filepath.Join(dir, "gone", "gone.go")) == nil
	// Where every file was read and none has the word, a file that does
	// not parse is not named.
	write(t, filepath.Join(dir, "quiet", "broken.go"), "package quiet\n\nfunc (\n")
	// A file that is not read takes nothing from what the others may have.
	write(t, filepath.Join(dir, "after", "a.go"), sized("after", "Large", bound+1))
	write(t, filepath.Join(dir, "after", "b.go"), sized("after", "Small", 1024))
	// A file of zero bytes after a declaration, as a sparse file is: it
	// does not parse.
	write(t, filepath.Join(dir, "zeros", "ok.go"), "package zeros\n"+frontend+circuit("Fine"))
	write(t, filepath.Join(dir, "zeros", "zeros.go"), "package zeros\n\nvar x int\n")
	if err := os.Truncate(filepath.Join(dir, "zeros", "zeros.go"), 1<<20); err != nil {
		t.Fatal(err)
	}
	// A file that is not a regular file, in a package without the word
	// Define: were it opened and read, nothing would name it.
	device := runtime.GOOS != "windows"
	if device {
		write(t, filepath.Join(dir, "device", "open.go"), "package device\n")
		if err := os.Symlink(os.DevNull, filepath.Join(dir, "device", "null.go")); err != nil {
			t.Fatal(err)
		}
	}
	enter(t, dir)

	type outsideType struct {
		Type string `json:"type"`
	}
	type outside struct {
		Package string        `json:"package"`
		Types   []outsideType `json:"types"`
		NotRead []string      `json:"not_read"`
	}
	var doc struct {
		ExitStatus int        `json:"exit_status"`
		NotInRun   *[]outside `json:"not_in_run"`
	}
	var stdout, stderr bytes.Buffer
	if code := run([]string{"-json", "./pay"}, &stdout, &stderr); code != exitClean {
		t.Errorf("exit status %d, want %d", code, exitClean)
	}
	if stderr.Len() != 0 {
		t.Errorf("standard error has\n%s", stderr.String())
	}
	if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil {
		t.Fatalf("stdout is not the document: %v\n%s", err, stdout.String())
	}
	if doc.ExitStatus != exitClean {
		t.Errorf("the document gives exit status %d, want %d", doc.ExitStatus, exitClean)
	}
	if doc.NotInRun == nil {
		t.Fatalf("the document has no not_in_run:\n%s", stdout.String())
	}
	got := map[string]outside{}
	for _, o := range *doc.NotInRun {
		for i, f := range o.NotRead {
			o.NotRead[i] = filepath.ToSlash(f)
		}
		got[strings.TrimPrefix(o.Package, "example.org/target/")] = o
	}
	types := func(names ...string) []outsideType {
		all := []outsideType{}
		for _, name := range names {
			all = append(all, outsideType{Type: name})
		}
		return all
	}
	want := map[string]outside{
		"exact":  {Types: types("Exact")},
		"over":   {Types: types(), NotRead: []string{"over/over.go"}},
		"sum":    {Types: types("First", "Second"), NotRead: []string{"sum/c.go"}},
		"after":  {Types: types("Small"), NotRead: []string{"after/a.go"}},
		"second": {Types: types(), NotRead: []string{"second/b.go"}},
		"word":   {Types: types(), NotRead: []string{"word/big.go", "word/broken.go"}},
		"zeros":  {Types: types("Fine"), NotRead: []string{"zeros/zeros.go"}},
	}
	if linked {
		want["gone"] = outside{Types: types(), NotRead: []string{"gone/broken.go", "gone/gone.go"}}
	} else {
		delete(got, "gone")
	}
	var names []string
	for name := range want {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		w := want[name]
		w.Package = "example.org/target/" + name
		if g, ok := got[name]; !ok || !reflect.DeepEqual(g, w) {
			t.Errorf("not_in_run has for %s\n%+v\nwant\n%+v", name, g, w)
		}
	}
	if device {
		// The document names a link by the file it leads to.
		g := got["device"]
		if len(g.Types) != 0 || len(g.NotRead) != 1 || !strings.HasSuffix(g.NotRead[0], "dev/null") {
			t.Errorf("not_in_run has for device\n%+v\nwant no type and the link in not_read", g)
		}
		want["device"] = outside{}
	}
	if len(got) != len(want) {
		t.Errorf("not_in_run has %d packages, want %d:\n%+v", len(got), len(want), got)
	}
}

// TestDefinedOutsideZeros holds that a file of zero bytes does not cost
// memory by its size: the parser keeps an error for each byte of one. It
// counts what the process allocates, so it is not for a package whose tests
// run in parallel.
func TestDefinedOutsideZeros(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "zeros.go"), "package zeros\n\n// Define\nvar x int\n")
	const size = 1 << 20
	if err := os.Truncate(filepath.Join(dir, "zeros.go"), size); err != nil {
		t.Fatal(err)
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	o := definedOutside(&listedPackage{Dir: dir, ImportPath: "example.org/zeros", Name: "zeros", GoFiles: []string{"zeros.go"}}, accounted{})
	runtime.ReadMemStats(&after)
	if want := []string{filepath.Join(dir, "zeros.go")}; len(o.Types) != 0 || !reflect.DeepEqual(o.Unparsed, want) {
		t.Errorf("got %+v, want no type and %v as not read", o, want)
	}
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 16*size {
		t.Errorf("a file of %d zero bytes had %d bytes allocated, want no more than %d", size, allocated, 16*size)
	}
}

// TestDefinedOutsideTestFile holds that a Define written in a test file, on
// a type a non-test file declares, is placed where the type is declared: the
// test files are looked through with the non-test files in scope.
func TestDefinedOutsideTestFile(t *testing.T) {
	dir := t.TempDir()
	const frontend = "\nimport \"github.com/consensys/gnark/frontend\"\n"
	write(t, filepath.Join(dir, "p.go"), "package p\n"+frontend+"\ntype Shared struct{ X frontend.Variable }\n")
	write(t, filepath.Join(dir, "p_test.go"), "package p\n"+frontend+"\nfunc (c *Shared) Define(api frontend.API) error { return nil }\n")
	o := definedOutside(&listedPackage{Dir: dir, ImportPath: "example.org/p", Name: "p", GoFiles: []string{"p.go"}, TestGoFiles: []string{"p_test.go"}}, accounted{})
	want := []outsideType{{Name: "Shared", file: filepath.Join(dir, "p.go"), line: 5, column: 6}}
	if !reflect.DeepEqual(o.Types, want) || len(o.Unparsed) != 0 {
		t.Errorf("got %+v, want the types %+v and no file that was not read", o, want)
	}
}

// TestReadUpTo holds which files are read and how much of them.
func TestReadUpTo(t *testing.T) {
	dir := t.TempDir()
	file := func(name string, size int) string {
		path := filepath.Join(dir, name)
		write(t, path, strings.Repeat("x", size))
		return path
	}
	link := func(name, to string) string {
		path := filepath.Join(dir, name)
		if err := os.Symlink(to, path); err != nil {
			t.Skipf("no symbolic link: %v", err)
		}
		return path
	}
	for _, tc := range []struct {
		name string
		path func() string
		most int64
		want int // the bytes read, and -1 for a file that is not read
	}{
		{"as many bytes as may be read", func() string { return file("exact", 10) }, 10, 10},
		{"a byte more", func() string { return file("more", 11) }, 10, -1},
		{"fewer bytes", func() string { return file("fewer", 3) }, 10, 3},
		{"an empty file when nothing may be read", func() string { return file("empty", 0) }, 0, 0},
		{"a byte when nothing may be read", func() string { return file("byte", 1) }, 0, -1},
		{"no file", func() string { return filepath.Join(dir, "missing") }, 10, -1},
		{"a directory", func() string { return dir }, 1 << 20, -1},
		{"a link to a file", func() string { return link("tofile", file("target", 4)) }, 10, 4},
		{"a link to a file of a byte more", func() string { return link("tomore", file("large", 11)) }, 10, -1},
		{"a link to a directory", func() string { return link("todir", dir) }, 1 << 20, -1},
		{"a link to itself", func() string { return link("loop", filepath.Join(dir, "loop")) }, 10, -1},
		{"a link to nothing", func() string { return link("dangling", filepath.Join(dir, "nothing")) }, 10, -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src, ok := readUpTo(tc.path(), tc.most)
			if got := len(src); ok != (tc.want >= 0) || (ok && got != tc.want) || (!ok && src != nil) {
				t.Errorf("read %d bytes, %v; want %d", got, ok, tc.want)
			}
		})
	}
	t.Run("a link to a device", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("no device file to link to")
		}
		// An empty file would be read: the device is not opened.
		if src, ok := readUpTo(link("device", os.DevNull), 10); ok {
			t.Errorf("read %d bytes of a device", len(src))
		}
	})
}

// growing gives a megabyte, as a file does that grew after its size was
// looked at, and counts the bytes it gave.
type growing struct{ given int }

func (g *growing) Read(p []byte) (int, error) {
	if g.given >= 1<<20 {
		return 0, io.EOF
	}
	for i := range p {
		p[i] = 'x'
	}
	g.given += len(p)
	return len(p), nil
}

// TestReadAtMost holds that no more is taken from a file than may be read
// and a byte, whatever the file has: its size was looked at before it was
// opened, and it may have grown since.
func TestReadAtMost(t *testing.T) {
	if src, ok := readAtMost(strings.NewReader("0123456789"), 10); !ok || string(src) != "0123456789" {
		t.Errorf("as many bytes as may be read: got %q, %v", src, ok)
	}
	if src, ok := readAtMost(strings.NewReader("0123456789x"), 10); ok || src != nil {
		t.Errorf("a byte more: got %q, %v", src, ok)
	}
	var g growing
	if src, ok := readAtMost(&g, 10); ok || src != nil || g.given != 11 {
		t.Errorf("a file that grew: got %d bytes, %v, and %d bytes were taken; want 11 taken and none returned", len(src), ok, g.given)
	}
	if src, ok := readAtMost(iotest.ErrReader(errors.New("no")), 10); ok || src != nil {
		t.Errorf("a file that fails: got %q, %v", src, ok)
	}
}

// TestScans holds that a source the scanner has an error for is one the
// parser has an error for, so that such a file does not parse whether the
// parser is asked or not.
func TestScans(t *testing.T) {
	for _, tc := range []struct {
		name, src string
		want      bool
	}{
		{"a file that parses", "package p\n\n// A comment.\nvar s = \"text\"\n", true},
		{"an empty file", "", true},
		{"what the scanner reads and the parser refuses", "package p\n\nfunc\n", true},
		{"a zero byte", "package p\n\nvar x int\n\x00", false},
		{"a zero byte in a comment", "package p\n\n// \x00\n", false},
		{"a byte that is not UTF-8", "package p\n\nvar x int\n\xff", false},
		{"a comment that does not end", "package p\n\n/* ", false},
		{"a string that does not end", "package p\n\nvar s = \"", false},
		{"a character no token starts with", "package p\n\nvar x = $\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := scans([]byte(tc.src)); got != tc.want {
				t.Errorf("scans is %v, want %v", got, tc.want)
			}
			if _, err := parser.ParseFile(token.NewFileSet(), "p.go", tc.src, parser.SkipObjectResolution); !tc.want && err == nil {
				t.Errorf("the parser has no error for a source the scanner has one for")
			}
		})
	}
}
