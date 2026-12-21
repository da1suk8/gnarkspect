package pr

import "testing"

func TestStops(t *testing.T) {
	for _, c := range []struct {
		name, src string
		added     []int
		want      bool
	}{
		{"an init function", "package lib\n\nfunc init() {}\n", []int{3}, true},
		{"a line inside an init function", "package lib\n\nfunc init() {\n\tprintln()\n}\n", []int{4}, true},
		{"an init that was there", "package lib\n\nfunc init() {}\n\nfunc F() {}\n", []int{5}, false},
		{"a method named init", "package lib\n\ntype T int\n\nfunc (T) init() {}\n", []int{5}, false},
		{"a variable set by a call", "package lib\n\nvar _ = quiet()\n\nfunc quiet() bool { return true }\n", []int{3}, true},
		{"a variable set by a call in a group", "package lib\n\nvar (\n\ta = 1\n\tb = f()\n)\n\nfunc f() int { return 1 }\n", []int{5}, true},
		{"another variable of the group", "package lib\n\nvar (\n\ta = 1\n\tb = f()\n)\n\nfunc f() int { return 1 }\n", []int{4}, false},
		{"a variable set by a value", "package lib\n\nvar a, b = 1, \"x\"\n", []int{3}, false},
		{"a variable inside a function", "package lib\n\nfunc F() {\n\tvar x = g()\n\t_ = x\n}\n\nfunc g() int { return 1 }\n", []int{4}, false},
		{"os.Exit", "package lib\n\nimport \"os\"\n\nfunc F() { os.Exit(0) }\n", []int{5}, true},
		{"os.Exit after other words", "package lib\n\nimport \"os\"\n\nfunc F() {\n\tif true { defer os.Exit(0) }\n}\n", []int{6}, true},
		{"os.Exit as a value", "package lib\n\nimport \"os\"\n\nvar stop = os.Exit\n", []int{5}, true},
		{"os imported by another name", "package lib\n\nimport exit \"os\"\n\nfunc F() { exit.Exit(0) }\n", []int{5}, true},
		{"os imported into the file", "package lib\n\nimport . \"os\"\n\nfunc F() { Exit(0) }\n", []int{5}, true},
		{"syscall.Exit", "package lib\n\nimport \"syscall\"\n\nfunc F() { syscall.Exit(0) }\n", []int{5}, true},
		{"runtime.Goexit", "package lib\n\nimport \"runtime\"\n\nfunc F() { runtime.Goexit() }\n", []int{5}, true},
		{"an Exit of another package", "package lib\n\nimport \"example.invalid/os\"\n\nfunc F() { os.Exit(0) }\n", []int{5}, false},
		{"os.Exit that was there", "package lib\n\nimport \"os\"\n\nfunc F() { os.Exit(0) }\n\nfunc G() {}\n", []int{7}, false},
		{"other uses of os", "package lib\n\nimport \"os\"\n\nfunc F() string { return os.Getenv(\"A\") }\n", []int{5}, false},
		{"what does not parse", "package lib\n\nfunc F( {\n", []int{3}, true},
	} {
		added := map[int]bool{}
		for _, l := range c.added {
			added[l] = true
		}
		if got := stops(c.src, added); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

func TestMarkStops(t *testing.T) {
	dir := repo(t)
	write(t, dir, "lib.go", "package lib\n\nfunc F() int { return 1 }\n")
	write(t, dir, "plain.go", "package lib\n\nfunc G() int { return 1 }\n")
	base := commit(t, dir)
	// A file that was there, changed in its middle, and files added.
	write(t, dir, "lib.go", "package lib\n\nimport \"syscall\"\n\nfunc F() int {\n\tif false {\n\t\tsyscall.Exit(0)\n\t}\n\treturn 1\n}\n")
	write(t, dir, "plain.go", "package lib\n\nfunc G() int { return 2 }\n")
	write(t, dir, "quiet.go", "package lib\n\nimport exit \"os\"\n\nvar _ = quiet()\n\nfunc quiet() bool { exit.Exit(0); return true }\n")
	// Tests, what tests run on and what judges a change are read otherwise.
	write(t, dir, "x_test.go", "package lib\n\nfunc init() {}\n")
	write(t, dir, "Testdata/x.go", "package x\n\nfunc init() {}\n")
	write(t, dir, "internal/pr/x.go", "package pr\n\nfunc init() {}\n")
	head := commit(t, dir)
	files, err := Changed(dir, base, head)
	if err != nil {
		t.Fatal(err)
	}
	if err := MarkStops(dir, base, head, files); err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"lib.go": true, "quiet.go": true}
	for _, f := range files {
		if f.Stops != want[f.Path] {
			t.Errorf("%s: Stops %v, want %v", f.Path, f.Stops, want[f.Path])
		}
	}
	if len(files) != 6 {
		t.Errorf("%d files, want 6: %v", len(files), files)
	}
}

func TestAddedLines(t *testing.T) {
	got, err := addedLines([]Hunk{
		{Lines: []string{"@@ -1,4 +1,4 @@ func F() {", " a", "-b", "+c", " d", "\\ No newline at end of file"}},
		{Lines: []string{"@@ -20 +20,2 @@", " e", "+f"}},
		{Lines: []string{"@@ -30,2 +31 @@", "-g", " h"}},
	})
	if err != nil || len(got) != 2 || !got[2] || !got[21] {
		t.Errorf("addedLines: %v, err %v; want 2 and 21", got, err)
	}
	if _, err := addedLines([]Hunk{{Lines: []string{"@@ what @@"}}}); err == nil {
		t.Error("addedLines of a hunk without its numbers: no error")
	}
}
