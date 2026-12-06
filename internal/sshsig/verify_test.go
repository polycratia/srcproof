package sshsig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const document = "{\n  \"@type\": \"TechArticle\"\n}\n"

func digestOf(hash string, message []byte) []byte {
	if hash == "sha256" {
		sum := sha256.Sum256(message)
		return sum[:]
	}
	sum := sha512.Sum512(message)
	return sum[:]
}

// made builds a signature by hand, so a namespace and a hash this package
// refuses can still be presented to it.
func made(key *local, namespace, hash string, message []byte) string {
	var preamble writer
	preamble.raw([]byte(Magic))
	preamble.text([]byte(namespace))
	preamble.text(nil)
	preamble.text([]byte(hash))
	preamble.text(digestOf(hash, message))
	var blob writer
	blob.raw([]byte(Magic))
	blob.count(Version)
	blob.text(key.PublicKey())
	blob.text([]byte(namespace))
	blob.text(nil)
	blob.text([]byte(hash))
	blob.text(blobOf(KeyType, ed25519.Sign(key.private, preamble.out)))
	return armor(blob.out)
}

func TestASignatureVerifiesOverTheRecordAndNothingElse(t *testing.T) {
	key := newLocal(t)
	message := []byte(document)
	signature, err := Sign(key, message)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	parsed, err := Parse(signature.Armored)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if parsed.Namespace != Namespace || parsed.Hash != HashAlgorithm || parsed.Type != KeyType {
		t.Errorf("parsed %+v", parsed)
	}
	if parsed.Fingerprint != Fingerprint(key.PublicKey()) {
		t.Errorf("fingerprint %q, want %q", parsed.Fingerprint, Fingerprint(key.PublicKey()))
	}
	if err := parsed.Verify(message); err != nil {
		t.Errorf("Verify: %v", err)
	}
	for _, other := range [][]byte{[]byte("another record\n"), append([]byte(document), '\n'), nil} {
		if err := parsed.Verify(other); !errors.Is(err, ErrSignature) {
			t.Errorf("Verify over other bytes: %v, want ErrSignature", err)
		}
	}
}

func TestOnlyTheArticleNamespaceAndTheTwoHashesAreAccepted(t *testing.T) {
	key := newLocal(t)
	message := []byte(document)
	for _, hash := range Hashes {
		parsed, err := Parse(made(key, Namespace, hash, message))
		if err != nil {
			t.Fatalf("Parse under %s: %v", hash, err)
		}
		if err := parsed.Verify(message); err != nil {
			t.Errorf("Verify under %s: %v", hash, err)
		}
	}
	for _, namespace := range []string{"git", "file", "somewhere-else"} {
		parsed, err := Parse(made(key, namespace, HashAlgorithm, message))
		if err != nil {
			t.Fatalf("Parse under %s: %v", namespace, err)
		}
		err = parsed.Verify(message)
		if !errors.Is(err, ErrNamespace) {
			t.Fatalf("a %s signature: %v, want ErrNamespace", namespace, err)
		}
		if !strings.Contains(err.Error(), namespace) {
			t.Errorf("%q does not name the namespace it refused", err)
		}
	}
	parsed, err := Parse(made(key, Namespace, "sha1", message))
	if err != nil {
		t.Fatalf("Parse under sha1: %v", err)
	}
	if err := parsed.Verify(message); !errors.Is(err, ErrHash) {
		t.Errorf("a sha1 signature: %v, want ErrHash", err)
	}
}

func TestAKeyThatIsNotEd25519DoesNotVerify(t *testing.T) {
	for _, kind := range []string{"ssh-rsa", "ecdsa-sha2-nistp256"} {
		var blob writer
		blob.raw([]byte(Magic))
		blob.count(Version)
		blob.text(blobOf(kind, []byte{1}, []byte{2}))
		blob.text([]byte(Namespace))
		blob.text(nil)
		blob.text([]byte(HashAlgorithm))
		blob.text(blobOf(kind, []byte{3}))
		parsed, err := Parse(armor(blob.out))
		if err != nil {
			t.Fatalf("Parse a %s signature: %v", kind, err)
		}
		if err := parsed.Verify([]byte(document)); !errors.Is(err, ErrKeyType) {
			t.Errorf("a %s signature: %v, want ErrKeyType", kind, err)
		}
	}
}

func TestWhatIsNotASignatureIsRefused(t *testing.T) {
	key := newLocal(t)
	good, err := Sign(key, []byte(document))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	cases := map[string]string{
		"no armor at all":           "nothing here\n",
		"only the begin line":       Begin + "\n",
		"base64 that does not hold": Begin + "\nnot base64!!\n" + End + "\n",
		"text after the armor":      good.Armored + "trailing\n",
	}
	for name, armored := range cases {
		if _, err := Parse(armored); !errors.Is(err, ErrArmor) {
			t.Errorf("%s: %v, want ErrArmor", name, err)
		}
	}
	if _, err := Parse(armor([]byte("not a signature blob"))); !errors.Is(err, ErrBlob) {
		t.Errorf("a blob that is not sshsig: %v, want ErrBlob", err)
	}
}

func keygen(t *testing.T) string {
	t.Helper()
	path, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("ssh-keygen is not installed; the interop is not checked here")
	}
	return path
}

func TestASignatureFromSshKeygenVerifiesHere(t *testing.T) {
	tool := keygen(t)
	dir := t.TempDir()
	key := filepath.Join(dir, "id_ed25519")
	if out, err := exec.Command(tool, "-q", "-t", "ed25519", "-N", "", "-C", "srcproof@test", "-f", key).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen -t ed25519: %v\n%s", err, out)
	}
	message := []byte(document)
	path := filepath.Join(dir, "article.md.srcproof.jsonld")
	if err := os.WriteFile(path, message, 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(tool, "-Y", "sign", "-q", "-n", Namespace, "-f", key, path).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen -Y sign: %v\n%s", err, out)
	}
	armored, err := os.ReadFile(path + Suffix)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := Parse(string(armored))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if err := parsed.Verify(message); err != nil {
		t.Errorf("Verify a signature ssh-keygen made: %v", err)
	}
	if err := parsed.Verify([]byte("another record\n")); !errors.Is(err, ErrSignature) {
		t.Errorf("Verify over other bytes: %v, want ErrSignature", err)
	}
}

func TestSshKeygenAcceptsASignatureMadeHere(t *testing.T) {
	tool := keygen(t)
	key := newLocal(t)
	message := []byte(document)
	signature, err := Sign(key, message)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	dir := t.TempDir()
	sig := filepath.Join(dir, "article.md.srcproof.jsonld"+Suffix)
	if err := os.WriteFile(sig, []byte(signature.Armored), 0o644); err != nil {
		t.Fatal(err)
	}
	signers := filepath.Join(dir, "allowed_signers")
	line := "hey@polycratia.com " + KeyType + " " + base64.StdEncoding.EncodeToString(key.PublicKey()) + "\n"
	if err := os.WriteFile(signers, []byte(line), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(tool, "-Y", "verify", "-f", signers, "-I", "hey@polycratia.com", "-n", Namespace, "-s", sig)
	cmd.Stdin = bytes.NewReader(message)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen -Y verify: %v\n%s", err, out)
	}
}
