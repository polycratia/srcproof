package sshsig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"strings"
	"testing"
)

// local signs with a key the test generates and keeps what it was asked to
// sign, so the preamble can be read back out of it.
type local struct {
	public  ed25519.PublicKey
	private ed25519.PrivateKey
	signed  [][]byte
}

func (l *local) PublicKey() []byte { return blobOf(KeyType, l.public) }

func (l *local) Sign(data []byte) ([]byte, error) {
	l.signed = append(l.signed, data)
	return blobOf(KeyType, ed25519.Sign(l.private, data)), nil
}

func newLocal(t *testing.T) *local {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &local{public: public, private: private}
}

// elsewhere is a key of another type; it is never asked to sign.
type elsewhere struct{}

func (elsewhere) PublicKey() []byte { return blobOf("ssh-rsa", []byte{1}, []byte{2}) }

func (elsewhere) Sign([]byte) ([]byte, error) {
	return nil, errors.New("this key must never be asked to sign")
}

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

// fields splits a blob into the length-prefixed fields it holds.
func fields(t *testing.T, blob []byte) [][]byte {
	t.Helper()
	var out [][]byte
	for len(blob) > 0 {
		if len(blob) < 4 {
			t.Fatalf("%d trailing byte(s) are not a length-prefixed field", len(blob))
		}
		length := int(binary.BigEndian.Uint32(blob[:4]))
		if length > len(blob)-4 {
			t.Fatalf("a field says %d byte(s) and %d are left", length, len(blob)-4)
		}
		out = append(out, blob[4:4+length])
		blob = blob[4+length:]
	}
	return out
}

func TestTheBlobIsTheOneProtocolSshsigDescribes(t *testing.T) {
	key := newLocal(t)
	message := []byte("{\"@type\": \"TechArticle\"}\n")
	signature, err := Sign(key, message)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	rest, found := bytes.CutPrefix(signature.Blob, []byte(Magic))
	if !found || len(rest) < 4 {
		t.Fatalf("the blob does not begin with %q", Magic)
	}
	if version := binary.BigEndian.Uint32(rest[:4]); version != Version {
		t.Errorf("version %d, want %d", version, Version)
	}
	parts := fields(t, rest[4:])
	if len(parts) != 5 {
		t.Fatalf("got %d fields, want 5", len(parts))
	}
	if !bytes.Equal(parts[0], key.PublicKey()) {
		t.Error("the blob names a public key the signer does not hold")
	}
	if string(parts[1]) != "srcproof-article-v1" {
		t.Errorf("namespace %q, want srcproof-article-v1", parts[1])
	}
	if len(parts[2]) != 0 {
		t.Errorf("the reserved field holds %q", parts[2])
	}
	if string(parts[3]) != "sha512" {
		t.Errorf("hash algorithm %q, want sha512", parts[3])
	}

	if len(key.signed) != 1 {
		t.Fatalf("the key was asked to sign %d time(s), want 1", len(key.signed))
	}
	if !bytes.Equal(key.signed[0], Signed(message)) {
		t.Error("the key signed something other than the preamble")
	}
	if bytes.Contains(key.signed[0], message) {
		t.Error("the key signed the message itself, not its digest")
	}
	digest := sha512.Sum512(message)
	if !bytes.Contains(key.signed[0], digest[:]) {
		t.Error("the key did not sign the sha512 of the message")
	}
	inner := fields(t, parts[4])
	if len(inner) != 2 || string(inner[0]) != KeyType {
		t.Fatalf("the signature field is not an %s signature: %q", KeyType, parts[4])
	}
	if !ed25519.Verify(key.public, key.signed[0], inner[1]) {
		t.Error("the signature does not verify over the bytes the key signed")
	}
}

func TestTheArmorIsTheOneSshKeygenWrites(t *testing.T) {
	key := newLocal(t)
	signature, err := Sign(key, bytes.Repeat([]byte("a record of some length\n"), 20))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	lines := strings.Split(signature.Armored, "\n")
	last := len(lines) - 1
	if lines[0] != Begin || lines[last-1] != End || lines[last] != "" {
		t.Fatalf("the armor is not bounded by its two lines:\n%s", signature.Armored)
	}
	body := lines[1 : last-1]
	if len(body) < 2 {
		t.Fatalf("a signature of %d byte(s) wrapped to %d line(s)", len(signature.Blob), len(body))
	}
	for i, line := range body {
		if len(line) > Wrap || (i < len(body)-1 && len(line) != Wrap) {
			t.Errorf("line %d is %d characters, want %d", i, len(line), Wrap)
		}
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.Join(body, ""))
	if err != nil {
		t.Fatalf("the armored base64 does not decode: %v", err)
	}
	if !bytes.Equal(decoded, signature.Blob) {
		t.Error("the armor does not carry the blob")
	}
}

func TestTheSameRecordSignsToTheSameBytes(t *testing.T) {
	key := newLocal(t)
	message := []byte("one record\n")
	first, err := Sign(key, message)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	again, err := Sign(key, message)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if first.Armored != again.Armored {
		t.Errorf("ed25519 is deterministic, but two runs wrote different bytes:\n%s\n%s",
			first.Armored, again.Armored)
	}
	other, err := Sign(key, []byte("another record\n"))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if other.Armored == first.Armored {
		t.Error("two different records signed to the same bytes")
	}
}

func TestAKeyThatIsNotEd25519IsRefused(t *testing.T) {
	if _, err := Sign(elsewhere{}, []byte("a record\n")); !errors.Is(err, ErrKeyType) {
		t.Errorf("Sign with an ssh-rsa key: %v, want ErrKeyType", err)
	}
}
