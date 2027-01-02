package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

// TestRunNotInRun holds what the JSON document says of the packages of the
// module that a run was not given: the types with a Define method that are
// in them, which the run has not read.
func TestRunNotInRun(t *testing.T) {
	// A type with a Define method, as a file of a package declares it.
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
	const frontend = "\nimport \"github.com/consensys/gnark/frontend\"\n"

	dir := targetModule(t)
	// The package the runs are given.
	write(t, filepath.Join(dir, "pay", "pay.go"), "package pay\n"+frontend+circuit("Plain"))
	// A package they are not given, with a type of each kind: one a run
	// would compile from its zero value, a generic one, one of a test file
	// and one of the external test package.
	agg := "package agg\n" + frontend + circuit("Vote") + `
type Gen[T any] struct {
	In T
}

func (c *Gen[T]) Define(api frontend.API) error { return nil }
`
	aggTest := "package agg\n" + frontend + circuit("inTest")
	aggExt := "package agg_test\n" + frontend + circuit("ext")
	write(t, filepath.Join(dir, "agg", "agg.go"), agg)
	write(t, filepath.Join(dir, "agg", "agg_test.go"), aggTest)
	write(t, filepath.Join(dir, "agg", "ext_test.go"), aggExt)
	// A package with the word and no such method.
	write(t, filepath.Join(dir, "util", "util.go"), "package util\n\n// Define is a function here, and no method.\nfunc Define() {}\n")
	// What the go command does not list for ./... in the directory of
	// go.mod: another module, a directory named testdata, one that starts
	// with an underscore or a dot, and a package all of whose files a build
	// constraint leaves out. A file that one leaves out is not read either,
	// whether the constraint is a line of the file or in its name.
	write(t, filepath.Join(dir, "nested", "go.mod"), "module example.org/target/nested\n\ngo 1.19\n")
	write(t, filepath.Join(dir, "nested", "inner", "inner.go"), "package inner\n"+frontend+circuit("Nested"))
	write(t, filepath.Join(dir, "agg", "testdata", "td", "td.go"), "package td\n"+frontend+circuit("InTestdata"))
	write(t, filepath.Join(dir, "_under", "under.go"), "package under\n"+frontend+circuit("Under"))
	write(t, filepath.Join(dir, ".hidden", "hidden.go"), "package hidden\n"+frontend+circuit("Hidden"))
	write(t, filepath.Join(dir, "tagged", "tagged.go"), "//go:build integration\n\npackage tagged\n"+frontend+circuit("Tagged"))
	write(t, filepath.Join(dir, "half", "half.go"), "package half\n")
	write(t, filepath.Join(dir, "half", "half_plan9.go"), "package half\n"+frontend+circuit("OnPlan9"))
	write(t, filepath.Join(dir, "half", "tagged.go"), "//go:build integration\n\npackage half\n"+frontend+circuit("HalfTagged"))
	enter(t, dir)

	type position struct {
		File         string `json:"file"`
		Line, Column int
	}
	type outsideType struct {
		Type     string   `json:"type"`
		Position position `json:"position"`
	}
	type outside struct {
		Package string        `json:"package"`
		Types   []outsideType `json:"types"`
		NotRead []string      `json:"not_read"`
	}
	type document struct {
		ExitStatus int        `json:"exit_status"`
		NotInRun   *[]outside `json:"not_in_run"`
		Packages   []struct {
			Circuits []struct {
				Circuit string `json:"circuit"`
			} `json:"circuits"`
		} `json:"packages"`
	}
	// runJSON runs the command with -json and returns its document, with
	// the text of both streams. No run may change a file of the module.
	runJSON := func(t *testing.T, code int, args ...string) (document, string, string) {
		t.Helper()
		before := snapshot(t, dir)
		var stdout, stderr bytes.Buffer
		if got := run(append([]string{"-json"}, args...), &stdout, &stderr); got != code {
			t.Errorf("exit status %d, want %d\nstderr:\n%s", got, code, stderr.String())
		}
		var doc document
		if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil {
			t.Fatalf("stdout is not the document: %v\n%s\nstderr:\n%s", err, stdout.String(), stderr.String())
		}
		if doc.ExitStatus != code {
			t.Errorf("the document gives exit status %d, and the command exits with %d", doc.ExitStatus, code)
		}
		if after := snapshot(t, dir); !reflect.DeepEqual(before, after) {
			t.Errorf("the module was modified:\nbefore %v\nafter  %v", before, after)
		}
		return doc, stdout.String(), stderr.String()
	}
	// typeAt is a type as the document has it: where the source declares it,
	// in a file named from the directory of the run.
	typeAt := func(name, file, source string) outsideType {
		return outsideType{Type: name, Position: position{File: file, Line: lineOf(t, source, "type "+name), Column: 6}}
	}
	aggTypes := func(prefix string) []outsideType {
		return []outsideType{
			typeAt("Vote", prefix+"agg/agg.go", agg),
			typeAt("Gen", prefix+"agg/agg.go", agg),
			typeAt("inTest", prefix+"agg/agg_test.go", aggTest),
			typeAt("ext", prefix+"agg/ext_test.go", aggExt),
		}
	}
	const aggPath = "example.org/target/agg"
	// list is the not_in_run of a document that has one.
	list := func(t *testing.T, doc document, stdout string) []outside {
		t.Helper()
		if doc.NotInRun == nil {
			t.Fatalf("the document has no not_in_run:\n%s", stdout)
		}
		return *doc.NotInRun
	}
	// entry is what a list has for a package, and nil when it has nothing.
	entry := func(all []outside, path string) *outside {
		for i := range all {
			if all[i].Package == path {
				return &all[i]
			}
		}
		return nil
	}
	// none holds that a document has no not_in_run: the run did not look.
	none := func(t *testing.T, doc document, stdout string) {
		t.Helper()
		if doc.NotInRun != nil || strings.Contains(stdout, "not_in_run") {
			t.Errorf("the document has not_in_run:\n%s", stdout)
		}
	}

	var withField string
	t.Run("a run on one package", func(t *testing.T) {
		doc, stdout, stderr := runJSON(t, exitClean, "./pay")
		if got, want := list(t, doc, stdout), []outside{{Package: aggPath, Types: aggTypes("")}}; !reflect.DeepEqual(got, want) {
			t.Errorf("not_in_run is\n%+v\nwant\n%+v\n%s", got, want, stdout)
		}
		// It comes before the packages of the run.
		summary, field, packages := strings.Index(stdout, "\n\t\"summary\": {"), strings.Index(stdout, "\n\t\"not_in_run\": ["), strings.Index(stdout, "\n\t\"packages\": [")
		if summary < 0 || field < summary || packages < field {
			t.Errorf("summary at %d, not_in_run at %d, packages at %d:\n%s", summary, field, packages, stdout)
		}
		if stderr != "" {
			t.Errorf("standard error has %q", stderr)
		}
		withField = stdout
	})

	t.Run("from a directory below that of go.mod", func(t *testing.T) {
		if err := os.Chdir("pay"); err != nil {
			t.Fatal(err)
		}
		defer os.Chdir(dir)
		doc, stdout, _ := runJSON(t, exitClean)
		if got, want := list(t, doc, stdout), []outside{{Package: aggPath, Types: aggTypes("../")}}; !reflect.DeepEqual(got, want) {
			t.Errorf("not_in_run is\n%+v\nwant\n%+v\n%s", got, want, stdout)
		}
	})

	// The list of a run that looked and found no such type is empty. It is
	// there all the same, which is what tells such a run from one that did
	// not look.
	t.Run("a run that is given every package", func(t *testing.T) {
		for _, args := range [][]string{{"./..."}, {"./pay", "./agg/..."}, {"./pay", "example.org/target/agg"}} {
			doc, stdout, _ := runJSON(t, exitClean, args...)
			if got := list(t, doc, stdout); len(got) != 0 || !strings.Contains(stdout, "\n\t\"not_in_run\": [],\n\t\"packages\": [") {
				t.Errorf("gnarkspect -json %s has the not_in_run %+v:\n%s", strings.Join(args, " "), got, stdout)
			}
		}
	})

	// A package that the run was given through a symbolic link to its
	// directory is one of the run under the path of the link, and is not
	// named under its own.
	t.Run("a package given through a symbolic link", func(t *testing.T) {
		link := filepath.Join(dir, "link")
		if err := os.Symlink("agg", link); err != nil {
			t.Skip(err)
		}
		defer os.Remove(link)
		var stdout, stderr bytes.Buffer
		if code := run([]string{"-json", "./link"}, &stdout, &stderr); code != exitClean {
			t.Errorf("exit status %d, want %d\nstderr:\n%s", code, exitClean, stderr.String())
		}
		var doc document
		if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil {
			t.Fatalf("stdout is not the document: %v\n%s", err, stdout.String())
		}
		if got, want := list(t, doc, stdout.String()), []outside{{Package: "example.org/target/pay", Types: []outsideType{{Type: "Plain", Position: position{File: "pay/pay.go", Line: 5, Column: 6}}}}}; !reflect.DeepEqual(got, want) {
			t.Errorf("not_in_run is\n%+v\nwant\n%+v\n%s", got, want, stdout.String())
		}
	})

	// A run of the circuits it names says nothing of any other type, of
	// its own package or of another.
	t.Run("a run of the circuits it names", func(t *testing.T) {
		doc, stdout, _ := runJSON(t, exitClean, "-circuit", "Plain", "./pay")
		none(t, doc, stdout)
		doc, stdout, _ = runJSON(t, exitClean, "-external-circuit", "ext", "./agg")
		none(t, doc, stdout)
	})

	t.Run("the text report", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		if code := run([]string{"./pay"}, &stdout, &stderr); code != exitClean {
			t.Errorf("exit status %d, want %d", code, exitClean)
		}
		if strings.Contains(apartFromNotGiven(t, stdout.String()), "agg") || !strings.Contains(stdout.String(), "# example.org/target/pay\n== Plain\n") || stderr.Len() > 0 {
			t.Errorf("stdout:\n%s\nstderr:\n%s", stdout.String(), stderr.String())
		}
	})

	// -compare reads past the field: two documents that differ in it alone
	// have no change.
	t.Run("-compare", func(t *testing.T) {
		if !strings.Contains(withField, "not_in_run") {
			t.Skip("the run on one package printed no not_in_run")
		}
		var all map[string]json.RawMessage
		if err := json.Unmarshal([]byte(withField), &all); err != nil {
			t.Fatal(err)
		}
		delete(all, "not_in_run")
		without, err := json.Marshal(all)
		if err != nil {
			t.Fatal(err)
		}
		docs := t.TempDir()
		with, plain := filepath.Join(docs, "with.json"), filepath.Join(docs, "without.json")
		write(t, with, withField)
		write(t, plain, string(without))
		for _, args := range [][]string{{with, plain}, {plain, with}} {
			var stdout, stderr bytes.Buffer
			code := run(append([]string{"-compare"}, args...), &stdout, &stderr)
			if want := "gnarkspect: 0 worse, 0 better, 0 neither, 0 not comparable\n"; code != exitClean || stdout.String() != want || stderr.Len() > 0 {
				t.Errorf("exit status %d, stdout %q, stderr %q", code, stdout.String(), stderr.String())
			}
		}
	})

	// A file that a build constraint leaves out is read by a run that has
	// the tag, as it is in a package of the run.
	t.Run("with a build tag", func(t *testing.T) {
		t.Setenv("GOFLAGS", "-tags=integration")
		doc, stdout, _ := runJSON(t, exitClean, "./pay")
		want := []outside{
			{Package: aggPath, Types: aggTypes("")},
			{Package: "example.org/target/half", Types: []outsideType{{Type: "HalfTagged", Position: position{File: "half/tagged.go", Line: 7, Column: 6}}}},
			{Package: "example.org/target/tagged", Types: []outsideType{{Type: "Tagged", Position: position{File: "tagged/tagged.go", Line: 7, Column: 6}}}},
		}
		if got := list(t, doc, stdout); !reflect.DeepEqual(got, want) {
			t.Errorf("not_in_run is\n%+v\nwant\n%+v\n%s", got, want, stdout)
		}
	})

	// When the go command does not list the packages of the module, the
	// document is the one of the run without the field, and standard error
	// says so. The exit status is what it is without the listing.
	t.Run("a listing that fails", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("the stand-in for the go command is a shell script")
		}
		realGo, err := exec.LookPath("go")
		if err != nil {
			t.Fatal(err)
		}
		bin := t.TempDir()
		script := "#!/bin/sh\ncase \" $* \" in *\" -find \"*) echo 'go: no listing today' >&2; exit 1;; esac\nexec '" + realGo + "' \"$@\"\n"
		if err := os.WriteFile(filepath.Join(bin, "go"), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
		doc, stdout, stderr := runJSON(t, exitClean, "./pay")
		none(t, doc, stdout)
		if want := "gnarkspect: the packages of the module that the run was not given could not be listed, so the document has no not_in_run: go list ./...: exit status 1\ngo: no listing today\n"; stderr != want {
			t.Errorf("standard error is %q, want %q", stderr, want)
		}
	})

	// Packages that no run could check are named all the same: none of them
	// is loaded or compiled. In a package where a file has the word Define,
	// every file that does not parse is named as not read: it may hold the
	// method, the type, or the name the package has for API, as in aliased.
	// A package without the word is not in the list, whatever its files.
	const (
		aliasedPath = "example.org/target/aliased"
		brokenPath  = "example.org/target/broken"
		noimpPath   = "example.org/target/noimp"
		shutPath    = "example.org/target/shut"
	)
	write(t, filepath.Join(dir, "aliased", "api.go"), "package aliased\n"+frontend+"\ntype API = frontend.API\n\nfunc (\n")
	write(t, filepath.Join(dir, "aliased", "a.go"), "package aliased\n\ntype A struct{}\n\nfunc (c *A) Define(api API) error { return nil }\n")
	write(t, filepath.Join(dir, "quiet", "quiet.go"), "package quiet\n\nfunc (\n")
	fine := "package broken\n" + frontend + circuit("Fine")
	noimp := "package noimp\n\nimport (\n\t\"example.org/gone\"\n\t\"github.com/consensys/gnark/frontend\"\n)\n\nvar _ = gone.X\n" + circuit("NoImp")
	write(t, filepath.Join(dir, "broken", "fine.go"), fine)
	write(t, filepath.Join(dir, "broken", "broken.go"), "package broken\n\nfunc (c *Lost) Define(api frontend.API) error {\n")
	write(t, filepath.Join(dir, "broken", "other.go"), "package broken\n\nfunc (\n")
	write(t, filepath.Join(dir, "noimp", "noimp.go"), noimp)
	write(t, filepath.Join(dir, "shut", "shut.go"), "package shut\n\nfunc (c *Shut) Define(api frontend.API) error {\n")
	t.Run("packages that do not compile", func(t *testing.T) {
		doc, stdout, stderr := runJSON(t, exitClean, "./pay")
		want := []outside{
			{Package: aggPath, Types: aggTypes("")},
			{Package: aliasedPath, Types: []outsideType{}, NotRead: []string{"aliased/api.go"}},
			{Package: brokenPath, Types: []outsideType{typeAt("Fine", "broken/fine.go", fine)}, NotRead: []string{"broken/broken.go", "broken/other.go"}},
			{Package: noimpPath, Types: []outsideType{typeAt("NoImp", "noimp/noimp.go", noimp)}},
			{Package: shutPath, Types: []outsideType{}, NotRead: []string{"shut/shut.go"}},
		}
		if got := list(t, doc, stdout); !reflect.DeepEqual(got, want) {
			t.Errorf("not_in_run is\n%+v\nwant\n%+v\n%s", got, want, stdout)
		}
		if stderr != "" {
			t.Errorf("standard error has %q", stderr)
		}
	})

	// The document of a run that ends because a generated test did not run
	// has the field as well.
	write(t, filepath.Join(dir, "unbuilt", "unbuilt.go"), "package unbuilt\n"+frontend+circuit("Unbuilt"))
	write(t, filepath.Join(dir, "unbuilt", "unbuilt_test.go"), "package unbuilt\n\nvar _ int = \"no\"\n")
	t.Run("a generated test that did not run", func(t *testing.T) {
		doc, stdout, _ := runJSON(t, exitError, "./unbuilt")
		var packages []string
		for _, p := range list(t, doc, stdout) {
			packages = append(packages, p.Package)
		}
		if want := []string{aggPath, aliasedPath, brokenPath, noimpPath, "example.org/target/pay", shutPath}; !reflect.DeepEqual(packages, want) {
			t.Errorf("not_in_run has the packages %q, want %q\n%s", packages, want, stdout)
		}
	})

	// The list goes by where a type is declared. A package whose circuits
	// are those its GnarkspectCircuits returns, of types of other packages,
	// is not in it. A type that is not generic stays in it when a package of
	// the run returns a circuit of it: a run given the type's package as
	// well compiles it from its zero value too. A generic type is accounted
	// for by such a circuit, as a passed-over one of a package of the run
	// is, and is not in the list then; it is when the function that may
	// return one did not return. The types that a run given their package
	// neither compiles nor names as passed over are not in it either.
	const (
		givesPath  = "example.org/target/gives"
		unseenPath = "example.org/target/unseen"
	)
	for name, body := range map[string]string{
		"givesgen":    `return map[string]frontend.Circuit{"Gen of a variable": &agg.Gen[frontend.Variable]{}}`,
		"givesfailed": "var none *agg.Gen[frontend.Variable]\n\t_ = *none\n\treturn nil",
	} {
		write(t, filepath.Join(dir, name, name+".go"), "package "+name+"\n")
		write(t, filepath.Join(dir, name, name+"_test.go"), "package "+name+`

import (
	"example.org/target/agg"
	"github.com/consensys/gnark/frontend"
)

func GnarkspectCircuits() map[string]frontend.Circuit {
	`+body+`
}
`)
	}
	write(t, filepath.Join(dir, "gives", "gives.go"), "package gives\n")
	write(t, filepath.Join(dir, "gives", "gives_test.go"), `package gives

import (
	"example.org/target/agg"
	"github.com/consensys/gnark/frontend"
)

func GnarkspectCircuits() map[string]frontend.Circuit {
	return map[string]frontend.Circuit{"Vote": &agg.Vote{}}
}
`)
	base := "package unseen\n" + frontend + circuit("Base") + `
type Wrapper struct {
	Base
	Extra frontend.Variable
}

type Bracketed struct {
	In frontend.Variable
}

func (c *(Bracketed)) Define(api frontend.API) error { return nil }
`
	write(t, filepath.Join(dir, "unseen", "base.go"), base)
	write(t, filepath.Join(dir, "unseen", "dot.go"), `package unseen

import . "github.com/consensys/gnark/frontend"

type Dotted struct {
	In Variable
}

func (c *Dotted) Define(api API) error { return nil }
`)
	write(t, filepath.Join(dir, "unseen", "c.go"), "package unseen\n\nimport \"C\"\n"+frontend+circuit("WithC"))
	// A package that is not in the run is not built, and its own
	// GnarkspectCircuits is not called: a type of a test file that the
	// function returns a circuit of is in the list, though a run given the
	// package has the circuit and passes over nothing.
	const ownPath = "example.org/target/owngives"
	own := "package owngives\n" + frontend + circuit("hidden") + `
func GnarkspectCircuits() map[string]frontend.Circuit {
	return map[string]frontend.Circuit{"h": &hidden{}}
}
`
	write(t, filepath.Join(dir, "owngives", "owngives.go"), "package owngives\n")
	write(t, filepath.Join(dir, "owngives", "owngives_test.go"), own)
	t.Run("where a type is declared", func(t *testing.T) {
		doc, stdout, _ := runJSON(t, exitClean, "./pay")
		if entry(list(t, doc, stdout), givesPath) != nil {
			t.Errorf("not_in_run has %s, which has no type with a Define method:\n%s", givesPath, stdout)
		}
		if got, want := entry(list(t, doc, stdout), unseenPath), (&outside{Package: unseenPath, Types: []outsideType{typeAt("Base", "unseen/base.go", base)}}); !reflect.DeepEqual(got, want) {
			t.Errorf("not_in_run has\n%+v\nwant\n%+v\n%s", got, want, stdout)
		}

		if got, want := entry(list(t, doc, stdout), ownPath), (&outside{Package: ownPath, Types: []outsideType{typeAt("hidden", "owngives/owngives_test.go", own)}}); !reflect.DeepEqual(got, want) {
			t.Errorf("not_in_run has\n%+v\nwant\n%+v\n%s", got, want, stdout)
		}
		doc, stdout, _ = runJSON(t, exitClean, "./owngives")
		if len(doc.Packages) != 1 || len(doc.Packages[0].Circuits) != 1 || doc.Packages[0].Circuits[0].Circuit != "h" || strings.Contains(stdout, "passed_over") {
			t.Errorf("the run given the package is not of the one circuit h with no type passed over:\n%s", stdout)
		}

		doc, stdout, _ = runJSON(t, exitClean, "./gives")
		if len(doc.Packages) != 1 || len(doc.Packages[0].Circuits) != 1 || doc.Packages[0].Circuits[0].Circuit != "Vote" {
			t.Fatalf("the run is not of the one circuit Vote:\n%s", stdout)
		}
		if got, want := entry(list(t, doc, stdout), aggPath), (&outside{Package: aggPath, Types: aggTypes("")}); !reflect.DeepEqual(got, want) {
			t.Errorf("not_in_run has\n%+v\nwant\n%+v\n%s", got, want, stdout)
		}

		// The generic type: the one input of its circuit is in no
		// constraint, which is a finding.
		doc, stdout, _ = runJSON(t, exitFindings, "./givesgen")
		if len(doc.Packages) != 1 || len(doc.Packages[0].Circuits) != 1 || doc.Packages[0].Circuits[0].Circuit != "Gen of a variable" {
			t.Fatalf("the run is not of the one circuit of Gen:\n%s", stdout)
		}
		all := aggTypes("")
		if got, want := entry(list(t, doc, stdout), aggPath), (&outside{Package: aggPath, Types: []outsideType{all[0], all[2], all[3]}}); !reflect.DeepEqual(got, want) {
			t.Errorf("not_in_run has\n%+v\nwant\n%+v\n%s", got, want, stdout)
		}
		doc, stdout, _ = runJSON(t, exitError, "./givesfailed")
		if got, want := entry(list(t, doc, stdout), aggPath), (&outside{Package: aggPath, Types: all}); !reflect.DeepEqual(got, want) {
			t.Errorf("not_in_run has\n%+v\nwant\n%+v\n%s", got, want, stdout)
		}
	})

	// A file that cannot be read is named as not read, also when no other
	// file of its package has the word Define.
	t.Run("a file that cannot be read", func(t *testing.T) {
		if runtime.GOOS == "windows" || os.Geteuid() == 0 {
			t.Skip("the file is made unreadable by its mode")
		}
		locked := filepath.Join(dir, "locked", "locked.go")
		write(t, filepath.Join(dir, "locked", "open.go"), "package locked\n")
		write(t, locked, "package locked\n"+frontend+circuit("Locked"))
		if err := os.Chmod(locked, 0); err != nil {
			t.Fatal(err)
		}
		defer os.Remove(locked)
		var stdout, stderr bytes.Buffer
		if code := run([]string{"-json", "./pay"}, &stdout, &stderr); code != exitClean {
			t.Errorf("exit status %d, want %d\nstderr:\n%s", code, exitClean, stderr.String())
		}
		var doc document
		if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil {
			t.Fatalf("stdout is not the document: %v\n%s", err, stdout.String())
		}
		const path = "example.org/target/locked"
		if got, want := entry(list(t, doc, stdout.String()), path), (&outside{Package: path, Types: []outsideType{}, NotRead: []string{"locked/locked.go"}}); !reflect.DeepEqual(got, want) {
			t.Errorf("not_in_run has\n%+v\nwant\n%+v\n%s", got, want, stdout.String())
		}
	})

	// The go command says of a directory it cannot read that it could not
	// follow the pattern, and lists the packages it found. The list would
	// not be all there is, so the document has none and standard error says
	// why.
	t.Run("a directory that cannot be read", func(t *testing.T) {
		if runtime.GOOS == "windows" || os.Geteuid() == 0 {
			t.Skip("the directory is made unreadable by its mode")
		}
		closed := filepath.Join(dir, "closed")
		write(t, filepath.Join(closed, "closed.go"), "package closed\n"+frontend+circuit("Closed"))
		if err := os.Chmod(closed, 0); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(closed, 0o755)
		var stdout, stderr bytes.Buffer
		if code := run([]string{"-json", "./pay"}, &stdout, &stderr); code != exitClean {
			t.Errorf("exit status %d, want %d\nstderr:\n%s", code, exitClean, stderr.String())
		}
		var doc document
		if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil {
			t.Fatalf("stdout is not the document: %v\n%s", err, stdout.String())
		}
		none(t, doc, stdout.String())
		if want := "gnarkspect: the packages of the module that the run was not given could not be listed, so the document has no not_in_run: go list ./...: "; !strings.HasPrefix(stderr.String(), want) || strings.Count(stderr.String(), "\n") != 1 {
			t.Errorf("standard error is %q, want one line that starts with %q", stderr.String(), want)
		}
	})

	// The go command says the same of a directory with Go files whose name
	// no import path can have, and the run answers the same way.
	t.Run("a directory whose name no import path can have", func(t *testing.T) {
		spaced := filepath.Join(dir, "has space")
		write(t, filepath.Join(spaced, "spaced.go"), "package spaced\n"+frontend+circuit("Spaced"))
		defer os.RemoveAll(spaced)
		var stdout, stderr bytes.Buffer
		if code := run([]string{"-json", "./pay"}, &stdout, &stderr); code != exitClean {
			t.Errorf("exit status %d, want %d\nstderr:\n%s", code, exitClean, stderr.String())
		}
		var doc document
		if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil {
			t.Fatalf("stdout is not the document: %v\n%s", err, stdout.String())
		}
		none(t, doc, stdout.String())
		if want := "gnarkspect: the packages of the module that the run was not given could not be listed, so the document has no not_in_run: go list ./...: "; !strings.HasPrefix(stderr.String(), want) || strings.Count(stderr.String(), "\n") != 1 {
			t.Errorf("standard error is %q, want one line that starts with %q", stderr.String(), want)
		}
	})
}
