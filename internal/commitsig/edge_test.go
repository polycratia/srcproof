package commitsig

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"strings"
	"testing"

	"github.com/polycratia/srcproof/internal/sshsig"
)

const askedCommit = "0123456789abcdef0123456789abcdef01234567"

const commitHeaders = "tree " + askedCommit + "\n" +
	"author srcproof <hey@polycratia.com> 0 +0000\n" +
	"committer srcproof <hey@polycratia.com> 0 +0000\n"

// mergedTag is the header git keeps a merged tag in. The tag carries a
// signature of its own, which is not the signature of the commit.
const mergedTag = "mergetag object " + askedCommit + "\n" +
	" type commit\n" +
	" tag v1.4.0\n" +
	" \n" +
	" gpgsig is only a word in this tag\n" +
	" -----BEGIN SSH SIGNATURE-----\n" +
	" AAAA\n" +
	" -----END SSH SIGNATURE-----\n"

// handKey signs without git or ssh-keygen, so a commit neither of them would
// write can still be presented.
type handKey struct {
	blob    []byte
	private ed25519.PrivateKey
}

func newHandKey(t *testing.T) handKey {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return handKey{blob: wire([]byte(sshsig.KeyType), public), private: private}
}

func (k handKey) fingerprint() string { return sshsig.Fingerprint(k.blob) }

func (k handKey) sign(namespace, payload string) string {
	digest := sha512.Sum512([]byte(payload))
	preamble := []byte(sshsig.Magic)
	preamble = append(preamble, wire([]byte(namespace), nil, []byte("sha512"), digest[:])...)
	signed := wire([]byte(sshsig.KeyType), ed25519.Sign(k.private, preamble))
	blob := []byte(sshsig.Magic)
	blob = binary.BigEndian.AppendUint32(blob, uint32(sshsig.Version))
	blob = append(blob, wire(k.blob, []byte(namespace), nil, []byte("sha512"), signed)...)
	return armorOf(blob)
}

func wire(parts ...[]byte) []byte {
	var out []byte
	for _, part := range parts {
		out = binary.BigEndian.AppendUint32(out, uint32(len(part)))
		out = append(out, part...)
	}
	return out
}

func armorOf(blob []byte) string {
	text := base64.StdEncoding.EncodeToString(blob)
	out := sshsig.Begin + "\n"
	for len(text) > sshsig.Wrap {
		out += text[:sshsig.Wrap] + "\n"
		text = text[sshsig.Wrap:]
	}
	return out + text + "\n" + sshsig.End + "\n"
}

// headerOf folds an armored signature into the header git keeps it in.
func headerOf(armored string) string {
	folded := strings.ReplaceAll(strings.TrimSuffix(armored, "\n"), "\n", "\n ")
	return Header + " " + folded + "\n"
}

func refusedWith(t *testing.T, object, fingerprint string, want error) {
	t.Helper()
	err := Check(askedCommit, []byte(object), fingerprint)
	if !errors.Is(err, want) {
		t.Fatalf("Check: %v, want %v", err, want)
	}
	if !strings.Contains(err.Error(), askedCommit) {
		t.Errorf("%q does not name the commit", err)
	}
}

func TestOnlyTheSignatureHeaderIsTakenOutOfThePayload(t *testing.T) {
	key := newHandKey(t)
	cases := []struct {
		name    string
		before  string
		after   string
		message string
	}{
		{"a plain commit", "", "", "the message\n"},
		{"an empty message", "", "", ""},
		{"a message with no trailing newline", "", "", "the message"},
		{"a message that reads like the header", "", "", "subject\n\ngpgsig in prose\n indented\n\nlast\n"},
		{"a header after the signature", "", "encoding ISO-8859-1\n", "the message\n"},
		{"a merged tag before the signature", mergedTag, "", "the message\n"},
		{"a merged tag after the signature", "", mergedTag, "the message\n"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			want := commitHeaders + c.before + c.after + "\n" + c.message
			signature := key.sign(sshsig.GitNamespace, want)
			object := []byte(commitHeaders + c.before + headerOf(signature) + c.after + "\n" + c.message)

			armored, payload, err := Split(object)
			if err != nil {
				t.Fatalf("Split: %v", err)
			}
			if armored != signature {
				t.Errorf("signature %q, want %q", armored, signature)
			}
			if string(payload) != want {
				t.Errorf("payload %q, want %q", payload, want)
			}
			if err := Check(askedCommit, object, key.fingerprint()); err != nil {
				t.Errorf("Check: %v, want a pass", err)
			}
		})
	}
}

func TestACommitChangedAfterSigningIsRefused(t *testing.T) {
	key := newHandKey(t)
	signature := key.sign(sshsig.GitNamespace, commitHeaders+"\nthe message\n")
	object := commitHeaders + headerOf(signature) + "\nthe message\n"
	if err := Check(askedCommit, []byte(object), key.fingerprint()); err != nil {
		t.Fatalf("the commit as it was signed: %v", err)
	}
	cases := []struct {
		name string
		old  string
		new  string
	}{
		{"another tree", "tree 0", "tree 1"},
		{"another author", "author srcproof", "author someone"},
		{"another message", "\nthe message\n", "\nthe messages\n"},
		{"a parent that was not signed", "author ", "parent " + askedCommit + "\nauthor "},
		{"a header added after the signature", "\n\nthe message", "\nencoding UTF-8\n\nthe message"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			changed := strings.Replace(object, c.old, c.new, 1)
			if changed == object {
				t.Fatalf("%q is not in the commit", c.old)
			}
			refusedWith(t, changed, key.fingerprint(), sshsig.ErrSignature)
		})
	}
}

func TestNamingTheRecordKeyIsNotEnough(t *testing.T) {
	mine, other := newHandKey(t), newHandKey(t)
	payload := commitHeaders + "\nthe message\n"
	forged := handKey{blob: mine.blob, private: other.private}
	object := commitHeaders + headerOf(forged.sign(sshsig.GitNamespace, payload)) + "\nthe message\n"
	refusedWith(t, object, mine.fingerprint(), sshsig.ErrSignature)
}

func TestAnEmptyFingerprintTrustsNoKey(t *testing.T) {
	key := newHandKey(t)
	signature := key.sign(sshsig.GitNamespace, commitHeaders+"\nthe message\n")
	refusedWith(t, commitHeaders+headerOf(signature)+"\nthe message\n", "", ErrOtherKey)
}

func TestASignatureMadeUnderAnotherNamespaceIsNotACommitSignature(t *testing.T) {
	key := newHandKey(t)
	for _, namespace := range []string{sshsig.Namespace, "file", ""} {
		signature := key.sign(namespace, commitHeaders+"\nthe message\n")
		object := commitHeaders + headerOf(signature) + "\nthe message\n"
		err := Check(askedCommit, []byte(object), key.fingerprint())
		if err == nil {
			t.Errorf("a signature under %q passed", namespace)
			continue
		}
		if namespace == "" {
			continue
		}
		if !errors.Is(err, ErrNamespace) {
			t.Errorf("a signature under %q: %v, want ErrNamespace", namespace, err)
		}
		if !strings.Contains(err.Error(), namespace) {
			t.Errorf("%q does not name the namespace %q", err, namespace)
		}
	}
}

func TestAHeaderThatHoldsNoReadableSignatureIsRefused(t *testing.T) {
	key := newHandKey(t)
	signature := key.sign(sshsig.GitNamespace, commitHeaders+"\nthe message\n")
	cases := []struct {
		name   string
		header string
		want   error
	}{
		{"a bare header", Header + "\n", sshsig.ErrArmor},
		{"a header with an empty value", Header + " \n", sshsig.ErrArmor},
		{"an armor that was cut short", headerOf(strings.TrimSuffix(signature, sshsig.End+"\n")), sshsig.ErrArmor},
		{"a line folded in after the armor", headerOf(signature + "trailing\n"), sshsig.ErrArmor},
		{"an armor around something else", headerOf(armorOf([]byte("not a signature blob"))), sshsig.ErrBlob},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			refusedWith(t, commitHeaders+c.header+"\nthe message\n", key.fingerprint(), c.want)
		})
	}
}

func TestSplitGivesNothingBackWhenItRefuses(t *testing.T) {
	cases := []struct {
		name   string
		object string
		want   error
	}{
		{"an empty object", "", ErrObject},
		{"a signature only in the message", commitHeaders + "\n" + headerOf(armorOf([]byte("a blob"))), ErrUnsigned},
		{"a signature only in a merged tag", commitHeaders + mergedTag + "\nthe message\n", ErrUnsigned},
		{"a header that only begins the same", commitHeaders + Header + "nature one\n\nthe message\n", ErrUnsigned},
		{"two signatures with a header between them", commitHeaders + Header + " one\n more\nencoding UTF-8\n" + Header + " two\n\nthe message\n", ErrDouble},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			armored, payload, err := Split([]byte(c.object))
			if !errors.Is(err, c.want) {
				t.Fatalf("Split: %v, want %v", err, c.want)
			}
			if armored != "" || payload != nil {
				t.Errorf("a refused object still gave %q and %q", armored, payload)
			}
		})
	}
}
