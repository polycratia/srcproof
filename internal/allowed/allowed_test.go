package allowed

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"strings"
	"testing"

	"github.com/polycratia/srcproof/internal/sshsig"
)

const signers = "allowed_signers"

func field(value []byte) []byte {
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(value))), value...)
}

func blobOf(kind string, parts ...[]byte) []byte {
	out := field([]byte(kind))
	for _, part := range parts {
		out = append(out, field(part)...)
	}
	return out
}

func key(t *testing.T) []byte {
	t.Helper()
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return blobOf(sshsig.KeyType, public)
}

func line(principals, options string, blob []byte) string {
	fields := []string{principals}
	if options != "" {
		fields = append(fields, options)
	}
	fields = append(fields, sshsig.KeyType, base64.StdEncoding.EncodeToString(blob))
	return strings.Join(fields, " ")
}

func TestAPrincipalIsTrustedOnlyWithItsOwnKey(t *testing.T) {
	mine, other := key(t), key(t)
	file := Parse(signers, "# who may sign\n"+
		line("hey@polycratia.com", "", mine)+" srcproof@test\n"+
		line("someone@example.com", "", other)+"\n")
	if len(file.Warnings) != 0 {
		t.Fatalf("warnings %v", file.Warnings)
	}
	entry, err := file.Match("hey@polycratia.com", sshsig.Namespace, mine)
	if err != nil {
		t.Fatalf("Match: %v", err)
	}
	if entry.Fingerprint != sshsig.Fingerprint(mine) || entry.Comment != "srcproof@test" || entry.Line != 2 {
		t.Errorf("entry %+v", entry)
	}
	if _, err := file.Match("hey@polycratia.com", sshsig.Namespace, other); !errors.Is(err, ErrNoKey) {
		t.Errorf("the principal with another key: %v, want ErrNoKey", err)
	}
	for _, principal := range []string{"hey@polycratia.co", "hey", "HEY@polycratia.com", ""} {
		if _, err := file.Match(principal, sshsig.Namespace, mine); !errors.Is(err, ErrNoPrincipal) {
			t.Errorf("Match(%q): %v, want ErrNoPrincipal", principal, err)
		}
	}
}

func TestNamespacesOnALineAreHonoured(t *testing.T) {
	mine := key(t)
	file := Parse(signers, strings.Join([]string{
		line("article@example.com", `namespaces="`+sshsig.Namespace+`"`, mine),
		line("commits@example.com", `namespaces="git"`, mine),
		line("both@example.com", `namespaces="git,`+sshsig.Namespace+`"`, mine),
	}, "\n")+"\n")
	if len(file.Warnings) != 0 || len(file.Entries) != 3 {
		t.Fatalf("entries %+v warnings %v", file.Entries, file.Warnings)
	}
	for _, principal := range []string{"article@example.com", "both@example.com"} {
		if _, err := file.Match(principal, sshsig.Namespace, mine); err != nil {
			t.Errorf("Match(%q): %v", principal, err)
		}
	}
	err := func() error {
		_, err := file.Match("commits@example.com", sshsig.Namespace, mine)
		return err
	}()
	if !errors.Is(err, ErrNamespace) {
		t.Fatalf("a line that allows only git: %v, want ErrNamespace", err)
	}
	if !strings.Contains(err.Error(), "git") {
		t.Errorf("%q does not say what the line allows", err)
	}
}

func TestALineThatSaysMoreThanCanBeHonouredIsNeverTrusted(t *testing.T) {
	mine := key(t)
	text := strings.Join([]string{
		line("ca@example.com", "cert-authority", mine),
		line("after@example.com", `valid-after="20260101"`, mine),
		line("before@example.com", `valid-before="20270101"`, mine),
		line("*@example.com", "", mine),
		"rsa@example.com ssh-rsa " + base64.StdEncoding.EncodeToString(blobOf("ssh-rsa", []byte{1}, []byte{2})),
		line("unknown@example.com", "verify-time=20260101", mine),
	}, "\n") + "\n"
	file := Parse(signers, text)
	if len(file.Entries) != 0 {
		t.Fatalf("got %d trusted entries %+v, want 0", len(file.Entries), file.Entries)
	}
	if len(file.Warnings) != 6 {
		t.Fatalf("got %d warnings %v, want 6", len(file.Warnings), file.Warnings)
	}
	want := []string{"cert-authority", "valid-after", "valid-before", "pattern", "ssh-rsa", "verify-time"}
	for i, word := range want {
		got := file.Warnings[i].String()
		if !strings.HasPrefix(got, signers+":") {
			t.Errorf("warning %d: %q does not name the file and the line", i, got)
		}
		if !strings.Contains(got, word) {
			t.Errorf("warning %d: %q does not mention %q", i, got, word)
		}
	}
	for _, principal := range []string{"ca@example.com", "after@example.com", "before@example.com", "*@example.com", "rsa@example.com", "unknown@example.com"} {
		if _, err := file.Match(principal, sshsig.Namespace, mine); !errors.Is(err, ErrNoPrincipal) {
			t.Errorf("Match(%q): %v, want ErrNoPrincipal", principal, err)
		}
	}
}
