package gitrepo_test

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/polycratia/srcproof/internal/gitrepo"
)

func TestCommitObjectGivesOnlyACommitNamedInFull(t *testing.T) {
	binary, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git is not installed")
	}
	dir := t.TempDir()
	git := func(args ...string) string {
		t.Helper()
		cmd := exec.Command(binary, append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_CONFIG_NOSYSTEM=1",
			"GIT_CONFIG_GLOBAL="+os.DevNull,
			"GIT_TERMINAL_PROMPT=0",
		)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("git %s: %v", strings.Join(args, " "), err)
		}
		return string(out)
	}
	named := func(revision string) string {
		t.Helper()
		return strings.TrimSpace(git("rev-parse", "--verify", revision))
	}

	git("init", "-q")
	git("config", "user.name", "srcproof test")
	git("config", "user.email", "test@example.com")
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/cited\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	git("add", "go.mod")
	git("commit", "-q", "--no-gpg-sign", "-m", "subject", "-m", "a body under a blank line")
	git("tag", "-a", "v1.4.0", "-m", "an annotated tag")
	commit := named("HEAD")
	want := git("cat-file", "commit", commit)

	repo, err := gitrepo.Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer repo.Close()

	cases := []struct {
		name   string
		object string
		want   error
	}{
		{"nothing", "", gitrepo.ErrObjectName},
		{"a ref", "HEAD", gitrepo.ErrObjectName},
		{"an option", "--help", gitrepo.ErrObjectName},
		{"an abbreviated sha", commit[:12], gitrepo.ErrObjectName},
		{"an uppercase sha", strings.Repeat("A", 40), gitrepo.ErrObjectName},
		{"a sha with a newline", commit + "\n", gitrepo.ErrObjectName},
		{"a commit that is not there", strings.Repeat("0", 40), gitrepo.ErrMissingHistory},
		{"a tree", named("HEAD^{tree}"), gitrepo.ErrMissingHistory},
		{"a blob", named("HEAD:go.mod"), gitrepo.ErrMissingHistory},
		{"an annotated tag", named("refs/tags/v1.4.0"), gitrepo.ErrMissingHistory},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			object, err := repo.CommitObject(c.object)
			if !errors.Is(err, c.want) {
				t.Fatalf("CommitObject(%q): %v, want %v", c.object, err, c.want)
			}
			if object != nil {
				t.Errorf("a refused object still gave %q", object)
			}
			again, err := repo.CommitObject(commit)
			if err != nil {
				t.Fatalf("the commit read after a refusal: %v", err)
			}
			if string(again) != want {
				t.Errorf("the commit read after a refusal is %q, want %q", again, want)
			}
		})
	}
}
