// The tests here let git sign commits with an ssh key and read them back
// through gitrepo, so what this package splits is what git actually wrote.
package commitsig_test

import (
	"encoding/base64"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/polycratia/srcproof/internal/commitsig"
	"github.com/polycratia/srcproof/internal/gitrepo"
	"github.com/polycratia/srcproof/internal/sshsig"
)

func tool(t *testing.T, name string) string {
	t.Helper()
	path, err := exec.LookPath(name)
	if err != nil {
		t.Skipf("%s is not installed; signed commits are not read here", name)
	}
	return path
}

// throwaway generates a key in the test directory and returns the SHA256
// fingerprint of its public half, which is what a signature is compared
// against.
func throwaway(t *testing.T, keygen, path, comment string) string {
	t.Helper()
	if out, err := exec.Command(keygen, "-q", "-t", "ed25519", "-N", "", "-C", comment, "-f", path).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen -t ed25519: %v\n%s", err, out)
	}
	text, err := os.ReadFile(path + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	fields := strings.Fields(string(text))
	if len(fields) < 2 || fields[0] != sshsig.KeyType {
		t.Fatalf("ssh-keygen wrote %q", text)
	}
	blob, err := base64.StdEncoding.DecodeString(fields[1])
	if err != nil {
		t.Fatal(err)
	}
	return sshsig.Fingerprint(blob)
}

// gitCLI runs git in one directory with no configuration from the machine or
// from the user, so only what the test sets is read.
type gitCLI struct {
	t    *testing.T
	path string
	dir  string
	home string
}

func (g gitCLI) try(args ...string) (string, error) {
	cmd := exec.Command(g.path, append([]string{"-C", g.dir}, args...)...)
	cmd.Env = append(os.Environ(),
		"HOME="+g.home,
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL="+os.DevNull,
		"GIT_TERMINAL_PROMPT=0",
	)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (g gitCLI) run(args ...string) string {
	g.t.Helper()
	out, err := g.try(args...)
	if err != nil {
		g.t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(out)
}

func (g gitCLI) add(file, text string) {
	g.t.Helper()
	if err := os.WriteFile(filepath.Join(g.dir, file), []byte(text), 0o644); err != nil {
		g.t.Fatal(err)
	}
	g.run("add", file)
}

func TestCommitsGitSignedAreDecidedAgainstOneKey(t *testing.T) {
	binary := tool(t, "git")
	keygen := tool(t, "ssh-keygen")
	home := t.TempDir()
	dir := filepath.Join(home, "repo")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	mine := filepath.Join(home, "mine")
	other := filepath.Join(home, "other")
	mineFingerprint := throwaway(t, keygen, mine, "mine@srcproof.test")
	otherFingerprint := throwaway(t, keygen, other, "other@srcproof.test")

	git := gitCLI{t: t, path: binary, dir: dir, home: home}
	git.run("init", "-q")
	for _, setting := range [][2]string{
		{"user.name", "srcproof test"},
		{"user.email", "test@example.com"},
		{"commit.gpgsign", "false"},
		{"gpg.format", "ssh"},
		{"user.signingkey", mine + ".pub"},
	} {
		git.run("config", setting[0], setting[1])
	}

	git.add("go.mod", "module example.com/cited\n")
	if out, err := git.try("commit", "-q", "-S", "-m", "signed with the article key"); err != nil {
		t.Skipf("git cannot sign a commit with an ssh key here: %v\n%s", err, out)
	}
	signed := git.run("rev-parse", "HEAD")

	git.add("README.md", "one line\n")
	git.run("commit", "-q", "--no-gpg-sign", "-m", "not signed at all")
	unsigned := git.run("rev-parse", "HEAD")

	git.run("config", "user.signingkey", other+".pub")
	git.add("notes.md", "two lines\n")
	git.run("commit", "-q", "-S", "-m", "signed with another key")
	foreign := git.run("rev-parse", "HEAD")

	reader, err := gitrepo.Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer reader.Close()

	object, err := reader.CommitObject(signed)
	if err != nil {
		t.Fatalf("CommitObject: %v", err)
	}
	if !strings.Contains(string(object), commitsig.Header) {
		t.Fatalf("git wrote no %s header:\n%s", commitsig.Header, object)
	}
	armored, payload, err := commitsig.Split(object)
	if err != nil {
		t.Fatalf("Split: %v", err)
	}
	if !strings.HasPrefix(armored, sshsig.Begin) {
		t.Errorf("the signature is not an armored SSH one:\n%s", armored)
	}
	if strings.Contains(string(payload), commitsig.Header) {
		t.Errorf("the payload still carries the header git signed without:\n%s", payload)
	}

	cases := []struct {
		name        string
		commit      string
		fingerprint string
		want        error
	}{
		{"signed with the key that signed the record", signed, mineFingerprint, nil},
		{"carrying no signature", unsigned, mineFingerprint, commitsig.ErrUnsigned},
		{"signed with a second key", foreign, mineFingerprint, commitsig.ErrOtherKey},
		{"read against a key that signed nothing here", signed, otherFingerprint, commitsig.ErrOtherKey},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			object, err := reader.CommitObject(c.commit)
			if err != nil {
				t.Fatalf("CommitObject: %v", err)
			}
			err = commitsig.Check(c.commit, object, c.fingerprint)
			switch {
			case c.want == nil && err != nil:
				t.Fatalf("Check: %v, want a pass", err)
			case c.want != nil && !errors.Is(err, c.want):
				t.Fatalf("Check: %v, want %v", err, c.want)
			}
			if err != nil && !strings.Contains(err.Error(), c.commit) {
				t.Errorf("%q does not name the commit it refused", err)
			}
		})
	}

	if _, err := reader.CommitObject(strings.Repeat("0", 40)); !errors.Is(err, gitrepo.ErrMissingHistory) {
		t.Errorf("a commit the clone does not have: %v, want ErrMissingHistory", err)
	}
}
