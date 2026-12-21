// Command merge says who merges a pull request: its author, or the owner of
// the repository. It reads the diff between the base and the head and
// prints one line, "author may merge" or "owner: " and the reasons.
//
//	go run ./internal/pr/merge                        # the commit checked out against origin/main
//	go run ./internal/pr/merge -base <ref> -head <ref>
//	go run ./internal/pr/merge -owner "<reason>"      # a reason another check found
//
// With -github it also writes the line as the outputs "state" and
// "description" of a workflow step, and to the summary of the job.
//
// When it cannot read the change, the line is "owner: " and why. The exit
// status is 0 whatever the line says.
package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/da1suk8/gnarkspect/internal/pr"
)

// reasons collects the values of a flag that is given more than once.
type reasons []string

func (r *reasons) String() string     { return strings.Join(*r, "; ") }
func (r *reasons) Set(s string) error { *r = append(*r, s); return nil }

func main() {
	base := flag.String("base", "origin/main", "the branch the pull request is opened against")
	head := flag.String("head", "HEAD", "the last commit of the pull request")
	github := flag.Bool("github", false, "write the line to $GITHUB_OUTPUT and $GITHUB_STEP_SUMMARY as well")
	var also reasons
	flag.Var(&also, "owner", "a reason another check found for leaving the pull request to the owner; may be repeated")
	flag.Parse()

	line := verdict(".", *base, *head, also)
	fmt.Println(line)
	if *github {
		if err := publish(line); err != nil {
			fmt.Fprintln(os.Stderr, "merge:", err)
			os.Exit(2)
		}
	}
}

// publish writes the line where a workflow reads it: the state and the
// description of a commit status as outputs of the step, and the whole line
// in the summary of the job. A description holds 140 characters.
func publish(line string) error {
	state := "failure"
	if strings.HasPrefix(line, "author may merge") {
		state = "success"
	}
	description := []rune(line)
	if len(description) > 140 {
		description = append(description[:139], '…')
	}
	if err := add("GITHUB_OUTPUT", "state="+state+"\ndescription="+string(description)+"\n"); err != nil {
		return err
	}
	return add("GITHUB_STEP_SUMMARY", "who merges: "+line+"\n")
}

// verdict makes the line for the change from the merge base of base and
// head to head.
func verdict(dir, base, head string, also []string) string {
	from, err := pr.Git(dir, "merge-base", base, head)
	if err != nil {
		return "owner: the check could not read the change: " + strings.Join(strings.Fields(err.Error()), " ")
	}
	files, err := pr.Changed(dir, strings.TrimSpace(from), head)
	if err == nil {
		err = pr.MarkStops(dir, strings.TrimSpace(from), head, files)
	}
	if err != nil {
		return "owner: the check could not read the change: " + strings.Join(strings.Fields(err.Error()), " ")
	}
	return pr.Line(files, also)
}

// add writes text at the end of the file an environment variable names.
func add(variable, text string) error {
	f, err := os.OpenFile(os.Getenv(variable), os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o666)
	if err != nil {
		return fmt.Errorf("$%s: %v", variable, err)
	}
	if _, err := f.WriteString(text); err != nil {
		f.Close()
		return fmt.Errorf("$%s: %v", variable, err)
	}
	return f.Close()
}
