package gnarkspect

import (
	"path"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"

	"github.com/consensys/gnark/constraint"
)

const gnarkModule = "github.com/consensys/gnark"

// GnarkVersion reports which gnark the running binary was built against.
//
// When gnarkspect is added to another module, this is the evidence that the
// other module's gnark was left alone: the report must still name the version
// that module pins.
//
// The answer is read from where the compiler found gnark's source, because the
// usual source, debug.ReadBuildInfo, lists no dependencies in a test binary,
// and a test is where gnarkspect normally runs. gnark's own gnark.Version is no
// substitute: several tags report another release's number (v0.13.0 says
// 0.12.0, v0.10.0 says 0.10.0-alpha).
//
// The result is a module version such as "v0.10.0" for gnark itself,
// "example.com/fork/gnark@v0.10.1" for a replacement module, and a directory
// for a replacement by local path or a vendored copy.
func GnarkVersion() string {
	pc := reflect.ValueOf((*constraint.Term).IsConstant).Pointer()
	fn := runtime.FuncForPC(pc)
	if fn == nil {
		return ""
	}
	file, _ := fn.FileLine(pc)
	return versionFromSource(file)
}

// versionFromSource extracts the module version from the path of a source file
// two levels below a module root, as the Go module cache lays it out:
// <cache>/github.com/consensys/gnark@v0.10.0/constraint/term.go. Building with
// -trimpath drops <cache>/ and keeps the rest.
func versionFromSource(file string) string {
	root := path.Dir(path.Dir(filepath.ToSlash(file)))
	i := strings.LastIndex(root, "@")
	if i < 0 {
		return root
	}
	module, version := root[:i], root[i+1:]
	if module == gnarkModule || strings.HasSuffix(module, "/"+gnarkModule) {
		return version
	}
	if j := strings.LastIndex(module, "/pkg/mod/"); j >= 0 {
		module = module[j+len("/pkg/mod/"):]
	}
	return module + "@" + version
}
