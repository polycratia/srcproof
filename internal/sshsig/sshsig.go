// Package sshsig builds and reads the signature blob of OpenSSH's
// PROTOCOL.sshsig. What the key signs is the magic preamble, the namespace,
// the reserved field and the digest of the message, never the message itself;
// the blob around it is armored the way ssh-keygen -Y sign writes it, so
// ssh-keygen reads one back and one it wrote reads here.
package sshsig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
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

// Hashes are the hash algorithms a signature may name. PROTOCOL.sshsig allows
// these two, so a signature naming anything else is refused rather than
// hashed some other way.
var Hashes = []string{"sha256", "sha512"}

// Namespace is the one namespace srcproof signs under. A signature made here
// is worth nothing anywhere else, and one made elsewhere is worth nothing
// here.
const Namespace = "srcproof-article-v1"

// GitNamespace is the namespace git signs commits and tags under. Nothing is
// ever signed under it here; a commit signature is only ever read under it.
const GitNamespace = "git"

// Suffix is added to the record path for the file a signature is written to.
const Suffix = ".sig"

// The armor, with the column ssh-keygen breaks the base64 at.
const (
	Begin = "-----BEGIN SSH SIGNATURE-----"
	End   = "-----END SSH SIGNATURE-----"
	Wrap  = 70
)

// The ways a signature is refused.
var (
	ErrKeyType   = errors.New("a record is signed with an " + KeyType + " key")
	ErrArmor     = errors.New("not an armored SSH SIGNATURE")
	ErrBlob      = errors.New("not a signature blob of PROTOCOL.sshsig")
	ErrNamespace = errors.New("the signature was not made under " + Namespace)
	ErrHash      = errors.New("the signature names a hash that is neither sha256 nor sha512")
	ErrSignature = errors.New("the signature does not verify over these bytes")
)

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
	if kind := BlobType(public); kind != KeyType {
		return Signature{}, fmt.Errorf("%w, not %q", ErrKeyType, kind)
	}
	signature, err := signer.Sign(Signed(message))
	if err != nil {
		return Signature{}, err
	}
	if kind := BlobType(signature); kind != KeyType {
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
func Signed(message []byte) []byte { return SignedWith(message, HashAlgorithm) }

// SignedWith is the preamble under one of the two hashes the format allows.
// The namespace is the constant and not whatever a signature claimed, so
// bytes signed under another namespace cannot verify here even by accident.
func SignedWith(message []byte, hash string) []byte {
	return SignedUnder(Namespace, message, hash)
}

// SignedUnder is the preamble of one namespace. A reader names the namespace
// it is deciding under — a record under srcproof-article-v1, a commit under
// git — and never takes the one a signature claims for itself.
func SignedUnder(namespace string, message []byte, hash string) []byte {
	var digest []byte
	switch hash {
	case "sha256":
		sum := sha256.Sum256(message)
		digest = sum[:]
	case "sha512":
		sum := sha512.Sum512(message)
		digest = sum[:]
	default:
		return nil
	}
	var out writer
	out.raw([]byte(Magic))
	out.text([]byte(namespace))
	out.text(nil)
	out.text([]byte(hash))
	out.text(digest)
	return out.out
}

// Parsed is one signature read out of its armor, before it is checked against
// any bytes and before anything is decided about whose key it names.
type Parsed struct {
	Version     uint32
	Namespace   string
	Hash        string
	PublicKey   []byte
	Type        string
	Signature   []byte
	Fingerprint string
}

// Parse reads an armored signature.
func Parse(armored string) (Parsed, error) {
	var body strings.Builder
	begun, ended := false, false
	for _, line := range strings.Split(armored, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "":
		case line == Begin && !begun:
			begun = true
		case line == End && begun && !ended:
			ended = true
		case !begun || ended:
			return Parsed{}, fmt.Errorf("%w: %q sits outside the armor", ErrArmor, line)
		default:
			body.WriteString(line)
		}
	}
	if !begun || !ended {
		return Parsed{}, fmt.Errorf("%w: the %s and %s lines are not both there", ErrArmor, Begin, End)
	}
	blob, err := base64.StdEncoding.DecodeString(body.String())
	if err != nil {
		return Parsed{}, fmt.Errorf("%w: the base64 does not decode: %v", ErrArmor, err)
	}
	return ParseBlob(blob)
}

// ParseBlob reads the unarmored blob.
func ParseBlob(blob []byte) (Parsed, error) {
	rest, found := bytes.CutPrefix(blob, []byte(Magic))
	if !found {
		return Parsed{}, fmt.Errorf("%w: it does not begin with %q", ErrBlob, Magic)
	}
	r := reader{buf: rest}
	version, err := r.count()
	if err != nil {
		return Parsed{}, err
	}
	names := []string{"public key", "namespace", "reserved field", "hash algorithm", "signature"}
	parts := make([][]byte, len(names))
	for i, what := range names {
		if parts[i], err = r.text(what); err != nil {
			return Parsed{}, err
		}
	}
	switch {
	case version != Version:
		return Parsed{}, fmt.Errorf("%w: it is version %d, not %d", ErrBlob, version, Version)
	case len(parts[2]) != 0:
		return Parsed{}, fmt.Errorf("%w: the reserved field holds %d byte(s)", ErrBlob, len(parts[2]))
	case len(r.buf) != 0:
		return Parsed{}, fmt.Errorf("%w: %d byte(s) follow the signature", ErrBlob, len(r.buf))
	}
	return Parsed{
		Version:     version,
		Namespace:   string(parts[1]),
		Hash:        string(parts[3]),
		PublicKey:   parts[0],
		Type:        BlobType(parts[0]),
		Signature:   parts[4],
		Fingerprint: Fingerprint(parts[0]),
	}, nil
}

// Verify checks one signature against the bytes it claims to be of, in this
// process and with crypto/ed25519: nothing is read from the network and no key
// is fetched from anywhere. The namespace is refused by name before anything
// is hashed, so a commit signature cannot be replayed as an article
// signature. Whether the key it names is trusted is a separate question.
func (p Parsed) Verify(message []byte) error { return p.VerifyUnder(Namespace, message) }

// VerifyUnder checks one signature under the namespace the reader names, which
// is how a commit signature is decided under git while a record is decided
// under srcproof-article-v1. The namespace is compared before anything is
// hashed, and the digest is taken under the namespace asked for and not under
// the one the signature carries.
func (p Parsed) VerifyUnder(namespace string, message []byte) error {
	if p.Namespace != namespace {
		return fmt.Errorf("%w: it was made under %q, %s", ErrNamespace, p.Namespace, descriptionOf(p.Namespace))
	}
	if !knownHash(p.Hash) {
		return fmt.Errorf("%w: it names %q", ErrHash, p.Hash)
	}
	public, err := publicKey(p.PublicKey)
	if err != nil {
		return err
	}
	signature, err := signatureOf(p.Signature)
	if err != nil {
		return err
	}
	if !ed25519.Verify(public, SignedUnder(namespace, message, p.Hash), signature) {
		return ErrSignature
	}
	return nil
}

// descriptionOf names the namespaces a reader is most likely to be handed by
// mistake, so a commit signature is refused as what it is.
func descriptionOf(namespace string) string {
	switch namespace {
	case GitNamespace:
		return "the namespace git signs commits and tags under"
	case "file":
		return "the namespace ssh-keygen -Y sign uses for files"
	case Namespace:
		return "the namespace a record is signed under"
	}
	return "which is not the namespace a record is signed under"
}

func knownHash(name string) bool {
	for _, hash := range Hashes {
		if name == hash {
			return true
		}
	}
	return false
}

func publicKey(blob []byte) (ed25519.PublicKey, error) {
	parts, err := fieldsOf(blob)
	if err != nil {
		return nil, err
	}
	if len(parts) != 2 || string(parts[0]) != KeyType {
		return nil, fmt.Errorf("%w, not %q", ErrKeyType, BlobType(blob))
	}
	if len(parts[1]) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: its key is %d byte(s), not %d", ErrKeyType, len(parts[1]), ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(parts[1]), nil
}

func signatureOf(blob []byte) ([]byte, error) {
	parts, err := fieldsOf(blob)
	if err != nil {
		return nil, err
	}
	if len(parts) != 2 || string(parts[0]) != KeyType {
		return nil, fmt.Errorf("%w, not %q", ErrKeyType, BlobType(blob))
	}
	if len(parts[1]) != ed25519.SignatureSize {
		return nil, fmt.Errorf("%w: it is %d byte(s), not %d", ErrSignature, len(parts[1]), ed25519.SignatureSize)
	}
	return parts[1], nil
}

func fieldsOf(blob []byte) ([][]byte, error) {
	r := reader{buf: blob}
	var out [][]byte
	for len(r.buf) > 0 {
		value, err := r.text("field")
		if err != nil {
			return nil, err
		}
		out = append(out, value)
	}
	return out, nil
}

// Fingerprint is the SHA256 fingerprint of a public key blob, as ssh-keygen
// prints it.
func Fingerprint(blob []byte) string {
	sum := sha256.Sum256(blob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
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

// BlobType reads the type a public key blob or a signature blob names first.
func BlobType(blob []byte) string {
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

type reader struct{ buf []byte }

func (r *reader) count() (uint32, error) {
	if len(r.buf) < 4 {
		return 0, fmt.Errorf("%w: a 4-byte length is cut short", ErrBlob)
	}
	value := binary.BigEndian.Uint32(r.buf[:4])
	r.buf = r.buf[4:]
	return value, nil
}

func (r *reader) text(what string) ([]byte, error) {
	length, err := r.count()
	if err != nil {
		return nil, err
	}
	if int64(length) > int64(len(r.buf)) {
		return nil, fmt.Errorf("%w: the %s says %d byte(s) and %d are left", ErrBlob, what, length, len(r.buf))
	}
	value := r.buf[:length]
	r.buf = r.buf[length:]
	return value, nil
}
