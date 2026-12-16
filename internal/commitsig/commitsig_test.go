package commitsig

import (
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/polycratia/srcproof/internal/sshsig"
)

// clone is a throwaway repository in the test directory.
type clone struct {
	t   *testing.T
	dir string
}

func (c clone) try(args ...string) (string, error) {
	cmd := exec.Command("git", append([]string{"-C", c.dir}, args...)...)
	cmd.Env = append(os.Environ(),
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL="+os.DevNull,
		"GIT_TERMINAL_PROMPT=0",
	)
	var stdout, stderr strings.Builder
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("git %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return stdout.String(), nil
}

func (c clone) git(args ...string) string {
	c.t.Helper()
	out, err := c.try(args...)
	if err != nil {
		c.t.Fatal(err)
	}
	return out
}

func (c clone) add(name, text string) {
	c.t.Helper()
	if err := os.WriteFile(filepath.Join(c.dir, name), []byte(text), 0o644); err != nil {
		c.t.Fatal(err)
	}
	c.git("add", name)
}

func (c clone) head() string {
	c.t.Helper()
	return strings.TrimSpace(c.git("rev-parse", "HEAD"))
}

func (c clone) object(commit string) []byte {
	c.t.Helper()
	return []byte(c.git("cat-file", "commit", commit))
}

// newKey generates one key and returns the public key file git is told to sign
// with together with the fingerprint a reader names that key by.
func newKey(t *testing.T, dir, name string) (string, string) {
	t.Helper()
	path := filepath.Join(dir, name)
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", name, "-f", path).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen: %v: %s", err, out)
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
	return path + ".pub", sshsig.Fingerprint(blob)
}

// signedCommit builds a clone whose first commit is signed with a throwaway
// key and returns the clone, that commit and the fingerprint of the key.
func signedCommit(t *testing.T) (clone, string, string) {
	t.Helper()
	for _, tool := range []string{"git", "ssh-keygen"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s is not installed", tool)
		}
	}
	base := t.TempDir()
	keys := filepath.Join(base, "keys")
	dir := filepath.Join(base, "clone")
	for _, made := range []string{keys, dir} {
		if err := os.Mkdir(made, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	key, fingerprint := newKey(t, keys, "mine")
	c := clone{t: t, dir: dir}
	c.git("init", "-q")
	c.git("config", "user.name", "srcproof")
	c.git("config", "user.email", "hey@polycratia.com")
	c.git("config", "gpg.format", "ssh")
	c.add("first.txt", "the first file\n")
	if _, err := c.try("-c", "user.signingkey="+key, "commit", "-q", "-S", "-m", "signed by the article key"); err != nil {
		t.Skipf("this git cannot sign a commit with an ssh key: %v", err)
	}
	return c, c.head(), fingerprint
}

func TestOnlyACommitSignedWithTheRecordKeyPasses(t *testing.T) {
	c, mine, fingerprint := signedCommit(t)
	other, otherFingerprint := newKey(t, t.TempDir(), "other")

	c.add("second.txt", "the second file\n")
	c.git("-c", "user.signingkey="+other, "commit", "-q", "-S", "-m", "signed by another key")
	elsewhere := c.head()

	c.add("third.txt", "the third file\n")
	c.git("commit", "-q", "--no-gpg-sign", "-m", "signed by nobody")
	unsigned := c.head()

	if err := Check(mine, c.object(mine), fingerprint); err != nil {
		t.Fatalf("a commit signed with the key of the record: %v", err)
	}
	if err := Check(mine, c.object(mine), otherFingerprint); !errors.Is(err, ErrOtherKey) {
		t.Errorf("a record signed with another key: %v, want ErrOtherKey", err)
	}
	for commit, want := range map[string]error{elsewhere: ErrOtherKey, unsigned: ErrUnsigned} {
		err := Check(commit, c.object(commit), fingerprint)
		if !errors.Is(err, want) {
			t.Errorf("commit %s: %v, want %v", commit, err, want)
			continue
		}
		if !strings.Contains(err.Error(), commit) {
			t.Errorf("%q does not name the commit", err)
		}
	}
}

func TestTheSignatureIsReadOverTheCommitWithoutItsHeader(t *testing.T) {
	c, mine, _ := signedCommit(t)
	armored, payload, err := Split(c.object(mine))
	if err != nil {
		t.Fatalf("Split: %v", err)
	}
	if strings.Contains(string(payload), Header) {
		t.Errorf("the payload still carries the signature header:\n%s", payload)
	}
	if !strings.HasPrefix(string(payload), "tree ") || !strings.HasSuffix(string(payload), "signed by the article key\n") {
		t.Errorf("the payload is not the commit object with its header taken out:\n%s", payload)
	}
	parsed, err := sshsig.Parse(armored)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if parsed.Namespace != sshsig.GitNamespace {
		t.Errorf("namespace %q, want %q", parsed.Namespace, sshsig.GitNamespace)
	}
	if err := parsed.VerifyUnder(sshsig.GitNamespace, payload); err != nil {
		t.Errorf("the signature does not verify over the rebuilt payload: %v", err)
	}
	if err := parsed.VerifyUnder(sshsig.GitNamespace, []byte(string(payload)+"\n")); !errors.Is(err, sshsig.ErrSignature) {
		t.Errorf("a changed payload: %v, want ErrSignature", err)
	}
	if err := parsed.Verify(payload); !errors.Is(err, sshsig.ErrNamespace) {
		t.Errorf("a commit signature read as a record signature: %v, want ErrNamespace", err)
	}
}

func TestWhatIsNotAnSshSignedCommitIsRefused(t *testing.T) {
	tree := "tree " + strings.Repeat("a", 40) + "\n"
	author := "author srcproof <hey@polycratia.com> 0 +0000\n"
	cases := map[string]struct {
		object string
		want   error
	}{
		"pgp": {object: tree + "gpgsig " + PGPBegin + "\n \n iQEzBAABCgAdFiEE\n -----END PGP SIGNATURE-----\n" + author + "\nthe message\n", want: ErrNotSSH},
		"unsigned": {object: tree + author + "\nthe message\n", want: ErrUnsigned},
		"twice":    {object: tree + "gpgsig one\ngpgsig two\n" + author + "\nthe message\n", want: ErrDouble},
		"shapeless": {object: tree + author, want: ErrObject},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			err := Check("0123456789abcdef0123456789abcdef01234567", []byte(c.object), "SHA256:none")
			if !errors.Is(err, c.want) {
				t.Fatalf("Check: %v, want %v", err, c.want)
			}
			if !strings.Contains(err.Error(), "0123456789abcdef0123456789abcdef01234567") {
				t.Errorf("%q does not name the commit", err)
			}
		})
	}
}
