// Package sshsig builds the signature blob of OpenSSH's PROTOCOL.sshsig. What
// the key signs is the magic preamble, the namespace, the reserved field and
// the sha512 of the message, never the message itself; the blob around it is
// armored the way ssh-keygen -Y sign writes it, so ssh-keygen reads it back.
package sshsig

import (
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// The parts of the format that are fixed by PROTOCOL.sshsig.
const (
	Magic         = "SSHSIG"
	Version       = 1
	HashAlgorithm = "sha512"
	KeyType       = "ssh-ed25519"
)

// Namespace is the one namespace srcproof signs under. A signature made here
// is worth nothing anywhere else, and one made elsewhere is worth nothing
// here.
const Namespace = "srcproof-article-v1"

// Suffix is added to the record path for the file a signature is written to.
const Suffix = ".sig"

// The armor, with the column ssh-keygen breaks the base64 at.
const (
	Begin = "-----BEGIN SSH SIGNATURE-----"
	End   = "-----END SSH SIGNATURE-----"
	Wrap  = 70
)

// ErrKeyType says the key is not the one type a record is signed with.
var ErrKeyType = errors.New("a record is signed with an " + KeyType + " key")

// Signer signs with one key it never hands out: it names the public key blob
// the signature is read under and signs the bytes it is given.
type Signer interface {
	PublicKey() []byte
	Sign(data []byte) ([]byte, error)
}

// Signature is one signature, as the blob and as the armored text.
type Signature struct {
	Blob    []byte
	Armored string
}

// Sign signs one message. ed25519 is deterministic and nothing in the blob
// carries a timestamp or a nonce, so the same message under the same key
// signs to the same bytes.
func Sign(signer Signer, message []byte) (Signature, error) {
	public := signer.PublicKey()
	if kind := keyType(public); kind != KeyType {
		return Signature{}, fmt.Errorf("%w, not %q", ErrKeyType, kind)
	}
	signature, err := signer.Sign(Signed(message))
	if err != nil {
		return Signature{}, err
	}
	if kind := keyType(signature); kind != KeyType {
		return Signature{}, fmt.Errorf("%w, not %q", ErrKeyType, kind)
	}
	var blob writer
	blob.raw([]byte(Magic))
	blob.count(Version)
	blob.text(public)
	blob.text([]byte(Namespace))
	blob.text(nil)
	blob.text([]byte(HashAlgorithm))
	blob.text(signature)
	return Signature{Blob: blob.out, Armored: armor(blob.out)}, nil
}

// Signed is what the key is asked to sign: the digest of the message under
// the namespace, so a signature cannot be lifted into another namespace.
func Signed(message []byte) []byte {
	digest := sha512.Sum512(message)
	var out writer
	out.raw([]byte(Magic))
	out.text([]byte(Namespace))
	out.text(nil)
	out.text([]byte(HashAlgorithm))
	out.text(digest[:])
	return out.out
}

func armor(blob []byte) string {
	encoded := base64.StdEncoding.EncodeToString(blob)
	var out strings.Builder
	out.WriteString(Begin + "\n")
	for i := 0; i < len(encoded); i += Wrap {
		out.WriteString(encoded[i:min(i+Wrap, len(encoded))])
		out.WriteByte('\n')
	}
	out.WriteString(End + "\n")
	return out.String()
}

// keyType reads the type a public key blob or a signature blob names first.
func keyType(blob []byte) string {
	if len(blob) < 4 {
		return ""
	}
	length := int(binary.BigEndian.Uint32(blob[:4]))
	if length < 0 || length > len(blob)-4 {
		return ""
	}
	return string(blob[4 : 4+length])
}

type writer struct{ out []byte }

func (w *writer) raw(value []byte)   { w.out = append(w.out, value...) }
func (w *writer) count(value uint32) { w.out = binary.BigEndian.AppendUint32(w.out, value) }

func (w *writer) text(value []byte) {
	w.count(uint32(len(value)))
	w.raw(value)
}
