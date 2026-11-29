// Package agent speaks the SSH agent protocol over the socket SSH_AUTH_SOCK
// names: it lists the identities an agent holds and asks it to sign. The key
// stays in the agent, so nothing here opens a key file or reads a passphrase.
package agent

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
)

// KeyType is the one key type a record is signed with.
const KeyType = "ssh-ed25519"

// Socket is the environment variable that names the agent socket.
const Socket = "SSH_AUTH_SOCK"

// The message numbers of the agent protocol that are used here.
const (
	msgFailure           = 5
	msgRequestIdentities = 11
	msgIdentitiesAnswer  = 12
	msgSignRequest       = 13
	msgSignResponse      = 14
)

// maxMessage is the largest reply that is read, as in OpenSSH's own agent.
const maxMessage = 256 * 1024

const (
	fingerprintPrefix = "SHA256:"
	// fingerprintLength is the base64 of a sha256 digest without padding.
	fingerprintLength = 43
)

// The ways a key or an agent is refused.
var (
	ErrNoAgent     = errors.New("no ssh-agent is reachable: " + Socket + " names no socket")
	ErrFingerprint = errors.New("a key is named by its fingerprint, as SHA256: and 43 base64 characters")
	ErrUnknownKey  = errors.New("the agent holds no key with that fingerprint")
	ErrKeyType     = errors.New("a record is signed with an " + KeyType + " key")
	ErrRefused     = errors.New("the agent refused the request")
	ErrProtocol    = errors.New("the agent answered outside the protocol")
)

// Key is one identity the agent holds.
type Key struct {
	Blob        []byte
	Type        string
	Comment     string
	Fingerprint string
}

// Fingerprint is the SHA256 fingerprint of a public key blob, spelled the way
// ssh-add -l and ssh-keygen -lf spell it.
func Fingerprint(blob []byte) string {
	sum := sha256.Sum256(blob)
	return fingerprintPrefix + base64.RawStdEncoding.EncodeToString(sum[:])
}

// CheckFingerprint refuses anything that is not a SHA256 fingerprint, so a
// comment or a file name is never taken for the name of a key.
func CheckFingerprint(name string) error {
	rest, ok := strings.CutPrefix(name, fingerprintPrefix)
	if !ok || len(rest) != fingerprintLength {
		return fmt.Errorf("%w; %q is not one", ErrFingerprint, name)
	}
	if _, err := base64.RawStdEncoding.DecodeString(rest); err != nil {
		return fmt.Errorf("%w; %q is not one", ErrFingerprint, name)
	}
	return nil
}

// Conn is one connection to the running agent.
type Conn struct{ conn net.Conn }

// Dial connects to the agent the environment names.
func Dial() (*Conn, error) {
	path := os.Getenv(Socket)
	if path == "" {
		return nil, ErrNoAgent
	}
	conn, err := net.Dial("unix", path)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNoAgent, err)
	}
	return &Conn{conn: conn}, nil
}

func (c *Conn) Close() error { return c.conn.Close() }

// Identities returns the keys the agent holds, in the order it lists them.
func (c *Conn) Identities() ([]Key, error) {
	reply, err := c.roundTrip([]byte{msgRequestIdentities})
	if err != nil {
		return nil, err
	}
	if err := expect(reply, msgIdentitiesAnswer); err != nil {
		return nil, err
	}
	count, err := reply.count()
	if err != nil {
		return nil, err
	}
	var keys []Key
	for i := uint32(0); i < count; i++ {
		blob, err := reply.text()
		if err != nil {
			return nil, err
		}
		comment, err := reply.text()
		if err != nil {
			return nil, err
		}
		keys = append(keys, Key{
			Blob:        blob,
			Type:        keyType(blob),
			Comment:     string(comment),
			Fingerprint: Fingerprint(blob),
		})
	}
	return keys, nil
}

// Find returns the key the agent holds under one fingerprint. A fingerprint
// the agent does not hold is refused rather than quietly replaced by another
// identity, and a key of another type is refused with the type it is.
func (c *Conn) Find(fingerprint string) (Key, error) {
	if err := CheckFingerprint(fingerprint); err != nil {
		return Key{}, err
	}
	keys, err := c.Identities()
	if err != nil {
		return Key{}, err
	}
	for _, key := range keys {
		if key.Fingerprint != fingerprint {
			continue
		}
		if key.Type != KeyType {
			return Key{}, fmt.Errorf("%w, and %s is %s", ErrKeyType, fingerprint, key.Type)
		}
		return key, nil
	}
	return Key{}, fmt.Errorf("%w; it holds %s", ErrUnknownKey, held(keys))
}

// Sign asks the agent to sign data with one of its keys and returns the
// signature blob it answers with.
func (c *Conn) Sign(key Key, data []byte) ([]byte, error) {
	if key.Type != KeyType {
		return nil, fmt.Errorf("%w, and %s is %s", ErrKeyType, key.Fingerprint, key.Type)
	}
	var request writer
	request.number(msgSignRequest)
	request.text(key.Blob)
	request.text(data)
	request.count(0) // ed25519 takes no signature flags
	reply, err := c.roundTrip(request.out)
	if err != nil {
		return nil, err
	}
	if err := expect(reply, msgSignResponse); err != nil {
		return nil, err
	}
	signature, err := reply.text()
	if err != nil {
		return nil, err
	}
	if kind := keyType(signature); kind != KeyType {
		return nil, fmt.Errorf("%w, and the agent signed with %q", ErrKeyType, kind)
	}
	return signature, nil
}

func (c *Conn) roundTrip(request []byte) (*reader, error) {
	frame := binary.BigEndian.AppendUint32(nil, uint32(len(request)))
	if _, err := c.conn.Write(append(frame, request...)); err != nil {
		return nil, err
	}
	var header [4]byte
	if _, err := io.ReadFull(c.conn, header[:]); err != nil {
		return nil, err
	}
	length := binary.BigEndian.Uint32(header[:])
	if length == 0 || length > maxMessage {
		return nil, fmt.Errorf("%w: it announced a reply of %d byte(s)", ErrProtocol, length)
	}
	reply := make([]byte, length)
	if _, err := io.ReadFull(c.conn, reply); err != nil {
		return nil, err
	}
	return &reader{rest: reply}, nil
}

func expect(reply *reader, kind byte) error {
	got, err := reply.number()
	if err != nil {
		return err
	}
	switch got {
	case kind:
		return nil
	case msgFailure:
		return ErrRefused
	}
	return fmt.Errorf("%w: message %d where %d was due", ErrProtocol, got, kind)
}

func held(keys []Key) string {
	if len(keys) == 0 {
		return "no key at all"
	}
	names := make([]string, 0, len(keys))
	for _, key := range keys {
		names = append(names, key.Fingerprint+" ("+key.Type+")")
	}
	return strings.Join(names, ", ")
}

// keyType reads the type a public key blob or a signature blob names first.
func keyType(blob []byte) string {
	r := reader{rest: blob}
	name, err := r.text()
	if err != nil {
		return ""
	}
	return string(name)
}

// writer builds a message out of the field kinds the protocol has.
type writer struct{ out []byte }

func (w *writer) number(value byte)  { w.out = append(w.out, value) }
func (w *writer) count(value uint32) { w.out = binary.BigEndian.AppendUint32(w.out, value) }

func (w *writer) text(value []byte) {
	w.count(uint32(len(value)))
	w.out = append(w.out, value...)
}

// reader reads those same fields out of a reply.
type reader struct{ rest []byte }

func (r *reader) number() (byte, error) {
	if len(r.rest) == 0 {
		return 0, short()
	}
	value := r.rest[0]
	r.rest = r.rest[1:]
	return value, nil
}

func (r *reader) count() (uint32, error) {
	if len(r.rest) < 4 {
		return 0, short()
	}
	value := binary.BigEndian.Uint32(r.rest[:4])
	r.rest = r.rest[4:]
	return value, nil
}

func (r *reader) text() ([]byte, error) {
	length, err := r.count()
	if err != nil {
		return nil, err
	}
	if uint64(length) > uint64(len(r.rest)) {
		return nil, short()
	}
	value := r.rest[:length]
	r.rest = r.rest[length:]
	return value, nil
}

func short() error {
	return fmt.Errorf("%w: a message ended before its fields did", ErrProtocol)
}
