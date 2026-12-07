package gnarkspect

import "testing"

func TestVersionFromSource(t *testing.T) {
	cases := []struct{ name, file, want string }{
		{"module cache", "/home/u/go/pkg/mod/github.com/consensys/gnark@v0.10.0/constraint/term.go", "v0.10.0"},
		{"pseudo-version", "/home/u/go/pkg/mod/github.com/consensys/gnark@v0.14.1-0.20250903123456-abcdef123456/constraint/term.go", "v0.14.1-0.20250903123456-abcdef123456"},
		{"trimpath", "github.com/consensys/gnark@v0.16.3/constraint/term.go", "v0.16.3"},
		{"replaced by a fork", "/home/u/go/pkg/mod/example.com/fork/gnark@v0.10.1/constraint/term.go", "example.com/fork/gnark@v0.10.1"},
		{"replaced by a directory", "/home/u/src/gnark/constraint/term.go", "/home/u/src/gnark"},
		{"vendored", "/home/u/src/app/vendor/github.com/consensys/gnark/constraint/term.go", "/home/u/src/app/vendor/github.com/consensys/gnark"},
	}
	for _, tc := range cases {
		if got := versionFromSource(tc.file); got != tc.want {
			t.Errorf("%s: versionFromSource(%q) = %q, want %q", tc.name, tc.file, got, tc.want)
		}
	}
}
