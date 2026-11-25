package cli

import (
	"bytes"
	"fmt"
	"io"
	"os/exec"
	"path"
	"strings"

	pin "github.com/git-pkgs/pin"
)

// warnGitIgnored warns when git ignores files that sync just wrote. A bare
// vendor/ line in .gitignore (common in Go repos) matches the default
// out: "static/vendor", so git status hides the files and the next commit
// ships a pin.lock that references files not in the tree. Outside a git
// work tree, or without git on PATH, it prints nothing.
func warnGitIgnored(w io.Writer, dir string, res *pin.SyncResult) {
	if res == nil || res.Lock == nil || len(res.Written) == 0 {
		return
	}
	var in bytes.Buffer
	for _, f := range res.Written {
		in.WriteString(path.Join(res.Lock.OutDir, f))
		in.WriteByte(0)
	}
	cmd := exec.Command("git", "-C", dir, "check-ignore", "--verbose", "-z", "--stdin")
	cmd.Stdin = &in
	out, err := cmd.Output()
	if err != nil {
		// Exit 1 means nothing is ignored and 128 means dir is not in a
		// work tree. Neither needs a warning, and sync works without git.
		return
	}
	// --verbose -z prints source, line, pattern and path, each NUL-terminated.
	fields := strings.Split(strings.TrimSuffix(string(out), "\x00"), "\x00")
	type rule struct{ where, pattern string }
	var order []rule
	paths := map[rule][]string{}
	for i := 0; i+3 < len(fields); i += 4 {
		pattern := fields[i+2]
		if strings.HasPrefix(pattern, "!") {
			// --verbose also reports negated matches, which un-ignore the path.
			continue
		}
		r := rule{where: fields[i] + ":" + fields[i+1], pattern: pattern}
		if _, ok := paths[r]; !ok {
			order = append(order, r)
		}
		paths[r] = append(paths[r], fields[i+3])
	}
	for _, r := range order {
		p := paths[r]
		more, them := "", "it"
		if len(p) > 1 {
			more, them = fmt.Sprintf(" and %d more", len(p)-1), "them"
		}
		fmt.Fprintf(w, "warning: git ignores %s%s (%s %q), which pin.lock lists; commit %s with git add -f or change out: in the manifest\n",
			p[0], more, r.where, r.pattern, them)
	}
}
