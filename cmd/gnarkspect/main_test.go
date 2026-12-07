package main

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

func TestNewCircuit(t *testing.T) {
	for _, tc := range []struct{ in, label, expr string }{
		{"Transfer", "Transfer", "&Transfer{}"},
		{" Transfer ", "Transfer", "&Transfer{}"},
		{"NewTransfer(8)", "NewTransfer(8)", "NewTransfer(8)"},
		{"&Merkle{Path: make([]frontend.Variable, 3)}", "&Merkle{Path: make([]frontend.Variable, 3)}", "&Merkle{Path: make([]frontend.Variable, 3)}"},
	} {
		got, err := newCircuit(tc.in)
		if err != nil {
			t.Errorf("newCircuit(%q): %v", tc.in, err)
			continue
		}
		if got.Label != tc.label || got.Expr != tc.expr {
			t.Errorf("newCircuit(%q) = %+v, want label %q and expression %q", tc.in, got, tc.label, tc.expr)
		}
	}
	for _, in := range []string{"&Transfer{", "a b", ""} {
		if _, err := newCircuit(in); err == nil {
			t.Errorf("newCircuit(%q): no error", in)
		}
	}
}

func TestCurveID(t *testing.T) {
	for in, want := range map[string]string{"bn254": "BN254", "bls12-381": "BLS12_381", "BW6_761": "BW6_761"} {
		if got, err := curveID(in); err != nil || got != want {
			t.Errorf("curveID(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"", "bn 254", "254", "bn254.ScalarField"} {
		if _, err := curveID(in); err == nil {
			t.Errorf("curveID(%q): no error", in)
		}
	}
}

func TestDiscover(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "a.go"), `package p

import "github.com/consensys/gnark/frontend"

type ByPointer struct{ X frontend.Variable }

func (c *ByPointer) Define(api frontend.API) error { return nil }

type ByValue struct{ X frontend.Variable }

func (c ByValue) Define(frontend.API) error { return nil }

// A method of another shape, and a function, are not what makes a circuit.
type NotACircuit struct{}

func (NotACircuit) Define(name string) error { return nil }

func Define(api frontend.API) error { return nil }

type NoResult struct{}

func (NoResult) Define(api frontend.API) {}
`)
	write(t, filepath.Join(dir, "b.go"), `package p

import fe "github.com/consensys/gnark/frontend"

type Aliased struct{}

func (*Aliased) Define(api fe.API) error { return nil }

// Left out: there is no telling what to instantiate it with.
type Generic[T any] struct{}

func (*Generic[T]) Define(api fe.API) error { return nil }
`)
	got, err := discover(dir, []string{"a.go", "b.go"})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"Aliased", "ByPointer", "ByValue"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("discover = %v, want %v", got, want)
	}
}

func TestRenderTest(t *testing.T) {
	src, err := renderTest(testData{
		Package: "zk",
		Curve:   "BLS12_381",
		Builder: "scs",
		Circuits: []circuit{
			{Label: "Transfer", Expr: "&Transfer{}"},
			{Label: `New("a")`, Expr: `New("a")`},
		},
		ReportFile: `/tmp/a "b"/report.txt`,
		StatusFile: "/tmp/status.txt",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"package zk\n",
		`"github.com/consensys/gnark/frontend/cs/scs"`,
		"gnarkspectECC.BLS12_381.ScalarField()",
		`check("Transfer", func() frontend.Circuit { return &Transfer{} })`,
		`check("New(\"a\")", func() frontend.Circuit { return New("a") })`,
		`gnarkspectOS.WriteFile("/tmp/a \"b\"/report.txt", `,
		`gnarkspectOS.WriteFile("/tmp/status.txt", `,
	} {
		if !strings.Contains(string(src), want) {
			t.Errorf("generated test lacks %q", want)
		}
	}
}

// TestRun runs the command against a module made for the test and checks, each
// time, that not one file of that module changed.
//
// The module pins the gnark in this repository's go.mod, whatever gnark the
// tests themselves were built against: this package does not import gnark, so
// its tests cannot tell. scripts/test-gnark-versions.sh says so by setting
// GNARKSPECT_WANT_GNARK, and runs the command itself on a module that pins the
// gnark it is testing.
func TestRun(t *testing.T) {
	if v := os.Getenv("GNARKSPECT_WANT_GNARK"); v != "" {
		t.Skipf("scripts/test-gnark-versions.sh runs the command on gnark %s itself", v)
	}
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if !isLibModule(root) {
		t.Fatalf("%s is not the gnarkspect module", root)
	}

	dir := t.TempDir()
	gomod, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(dir, "go.mod"), strings.Replace(string(gomod), "module "+libModule, "module example.org/target", 1))
	gosum, err := os.ReadFile(filepath.Join(root, "go.sum"))
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(dir, "go.sum"), string(gosum))
	write(t, filepath.Join(dir, "zk", "circuit.go"), `package zk

import "github.com/consensys/gnark/frontend"

// Session forgets its nonce.
type Session struct {
	Square   frontend.Variable `+"`gnark:\",public\"`"+`
	Nonce    frontend.Variable `+"`gnark:\",public\"`"+`
	Preimage frontend.Variable
}

func (c *Session) Define(api frontend.API) error {
	api.AssertIsEqual(api.Mul(c.Preimage, c.Preimage), c.Square)
	return nil
}

// Product has to be sized before it is compiled.
type Product struct {
	Out     frontend.Variable `+"`gnark:\",public\"`"+`
	Factors []frontend.Variable
}

func NewProduct(n int) *Product { return &Product{Factors: make([]frontend.Variable, n)} }

func (c *Product) Define(api frontend.API) error {
	p := frontend.Variable(1)
	for i := range c.Factors {
		p = api.Mul(p, c.Factors[i])
	}
	api.AssertIsEqual(p, c.Out)
	return nil
}
`)

	write(t, filepath.Join(dir, "plain", "plain.go"), "package plain\n\nfunc Double(x int) int { return 2 * x }\n")
	write(t, filepath.Join(dir, "deep", "cube", "cube.go"), `package cube

import "github.com/consensys/gnark/frontend"

// Cube uses both of its inputs.
type Cube struct {
	Out frontend.Variable `+"`gnark:\",public\"`"+`
	In  frontend.Variable
}

func (c *Cube) Define(api frontend.API) error {
	api.AssertIsEqual(api.Mul(c.In, c.In, c.In), c.Out)
	return nil
}
`)

	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	defer os.Chdir(wd)

	before := snapshot(t, dir)
	for _, tc := range []struct {
		name       string
		args       []string
		code       int
		stdout     []string // each has to appear
		stderr     string   // has to appear, when not empty
		notStdouts []string // none may appear
	}{
		{
			name: "no arguments: every package below the current directory",
			args: nil,
			// Product's zero value has no factors: that is an error, and an
			// error outranks the finding in Session.
			code: exitError,
			stdout: []string{
				"# example.org/target/deep/cube\n== Cube\ngnarkspect: gnark v0.9.0, R1CS, ",
				"# example.org/target/zk\n== Product\nerror: Factors: empty []frontend.Variable.",
				"== Session\ngnarkspect: gnark v0.9.0, R1CS, ",
				`unconstrained-input: public input "Nonce" (wire 2) appears in no constraint`,
			},
			// A package without circuits is passed over.
			notStdouts: []string{"example.org/target/plain"},
		},
		{
			name:       "one package, with nothing to report",
			args:       []string{"./deep/..."},
			code:       exitClean,
			stdout:     []string{"# example.org/target/deep/cube\n== Cube\n", "0 unconstrained"},
			notStdouts: []string{"example.org/target/zk", "error:", "unconstrained-input"},
		},
		{
			name:   "two packages, named",
			args:   []string{"./zk", "./deep/cube"},
			code:   exitError,
			stdout: []string{"# example.org/target/zk\n", "# example.org/target/deep/cube\n"},
		},
		{
			name:   "one circuit, named",
			args:   []string{"-circuit", "Session", "./zk"},
			code:   exitFindings,
			stdout: []string{"# example.org/target/zk\n== Session\n", `public input "Nonce"`},
		},
		{
			name:       "a circuit sized by an expression, with nothing to report",
			args:       []string{"-circuit", "NewProduct(3)", "-circuit", "&Product{Factors: make([]frontend.Variable, 2)}", "./zk"},
			code:       exitClean,
			stdout:     []string{"== NewProduct(3)\ngnarkspect: gnark v0.9.0, R1CS, ", "== &Product{Factors: make([]frontend.Variable, 2)}\n", "0 unconstrained"},
			notStdouts: []string{"error:", "unconstrained-input"},
		},
		{
			name:   "sparse R1CS",
			args:   []string{"-builder", "scs", "-circuit", "Session", "./zk"},
			code:   exitFindings,
			stdout: []string{"SparseR1CS", `public input "Nonce" (wire 1)`},
		},
		{
			name:   "a name the package does not have",
			args:   []string{"-circuit", "Missing", "./zk"},
			code:   exitError,
			stdout: []string{"# example.org/target/zk\nerror: the generated test did not run\n"},
			stderr: "undefined: Missing",
		},
		{
			name:   "a circuit named without saying which package",
			args:   []string{"-circuit", "Session"},
			code:   exitError,
			stderr: "-circuit names circuits of one package, and ./... matches 3",
		},
		{
			name:   "a curve gnark-crypto does not have",
			args:   []string{"-curve", "nope-1", "./zk"},
			code:   exitError,
			stderr: "has no ecc.NOPE_1",
		},
		{
			name:   "a package without circuits",
			args:   []string{"./plain"},
			code:   exitError,
			stderr: "no type in example.org/target/plain has a Define(frontend.API) error method",
		},
		{
			name:   "a directory without Go files",
			args:   []string{"."},
			code:   exitError,
			stderr: "go list",
		},
		{
			name:   "a package of another module",
			args:   []string{"github.com/consensys/gnark/frontend"},
			code:   exitError,
			stderr: "github.com/consensys/gnark/frontend is not in the module of the current directory",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run(tc.args, &stdout, &stderr)
			if code != tc.code {
				t.Errorf("exit status %d, want %d", code, tc.code)
			}
			for _, want := range tc.stdout {
				if !strings.Contains(stdout.String(), want) {
					t.Errorf("stdout lacks %q", want)
				}
			}
			for _, unwanted := range tc.notStdouts {
				if strings.Contains(stdout.String(), unwanted) {
					t.Errorf("stdout has %q", unwanted)
				}
			}
			if tc.stderr != "" && !strings.Contains(stderr.String(), tc.stderr) {
				t.Errorf("stderr lacks %q", tc.stderr)
			}
			if t.Failed() {
				t.Logf("stdout:\n%s\nstderr:\n%s", stdout.String(), stderr.String())
			}
			if after := snapshot(t, dir); !reflect.DeepEqual(before, after) {
				t.Errorf("the module was modified:\nbefore %v\nafter  %v", before, after)
			}
		})
	}

	// The go command reports downloads on stderr while it works. This is what
	// a first run looks like, when the module cache has nothing yet.
	t.Run("a go command that writes to stderr", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("the stand-in for the go command is a shell script")
		}
		realGo, err := exec.LookPath("go")
		if err != nil {
			t.Fatal(err)
		}
		bin := t.TempDir()
		script := "#!/bin/sh\necho 'go: downloading example.org/noise v1.0.0' >&2\nexec '" + realGo + "' \"$@\"\n"
		if err := os.WriteFile(filepath.Join(bin, "go"), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

		var stdout, stderr bytes.Buffer
		if code := run([]string{"-circuit", "Session", "./zk"}, &stdout, &stderr); code != exitFindings {
			t.Errorf("exit status %d, want %d\nstdout:\n%s\nstderr:\n%s", code, exitFindings, stdout.String(), stderr.String())
		}
		if !strings.Contains(stdout.String(), `public input "Nonce"`) {
			t.Errorf("stdout lacks the finding:\n%s", stdout.String())
		}
	})
}

func write(t *testing.T, name, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// snapshot maps every file under dir to a hash of its content.
func snapshot(t *testing.T, dir string) map[string]string {
	t.Helper()
	files := map[string]string{}
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		files[rel] = fmt.Sprintf("%x", sha256.Sum256(data))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}
