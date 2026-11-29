package agent_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/polycratia/srcproof/internal/agent"
	"github.com/polycratia/srcproof/internal/sshsig"
)

const (
	msgFailure           = 5
	msgRequestIdentities = 11
	msgIdentitiesAnswer  = 12
	msgSignRequest       = 13
	msgSignResponse      = 14
)

// identity is one key the in-process agent holds. A key with no private half
// is listed but cannot sign, the way a key of another type is only listed.
type identity struct {
	blob    []byte
	comment string
	private ed25519.PrivateKey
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

func generated(t *testing.T, comment string) identity {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return identity{blob: blobOf(agent.KeyType, public), comment: comment, private: private}
}

func foreign() identity {
	return identity{blob: blobOf("ssh-rsa", []byte{1}, []byte{2}), comment: "not ed25519"}
}

// serve runs an agent on a unix socket in the test directory and names it in
// SSH_AUTH_SOCK, the way a real ssh-agent does.
func serve(t *testing.T, keys ...identity) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "agent.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Skipf("a unix socket could not be bound here: %v", err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go handle(conn, keys)
		}
	}()
	t.Setenv(agent.Socket, path)
}

func handle(conn net.Conn, keys []identity) {
	defer conn.Close()
	for {
		var header [4]byte
		if _, err := io.ReadFull(conn, header[:]); err != nil {
			return
		}
		request := make([]byte, binary.BigEndian.Uint32(header[:]))
		if _, err := io.ReadFull(conn, request); err != nil {
			return
		}
		reply := answer(request, keys)
		frame := binary.BigEndian.AppendUint32(nil, uint32(len(reply)))
		if _, err := conn.Write(append(frame, reply...)); err != nil {
			return
		}
	}
}

func answer(request []byte, keys []identity) []byte {
	if len(request) == 0 {
		return []byte{msgFailure}
	}
	switch request[0] {
	case msgRequestIdentities:
		reply := append([]byte{msgIdentitiesAnswer}, binary.BigEndian.AppendUint32(nil, uint32(len(keys)))...)
		for _, key := range keys {
			reply = append(reply, field(key.blob)...)
			reply = append(reply, field([]byte(key.comment))...)
		}
		return reply
	case msgSignRequest:
		blob, rest := next(request[1:])
		data, _ := next(rest)
		for _, key := range keys {
			if key.private == nil || !bytes.Equal(key.blob, blob) {
				continue
			}
			return append([]byte{msgSignResponse},
				field(blobOf(agent.KeyType, ed25519.Sign(key.private, data)))...)
		}
	}
	return []byte{msgFailure}
}

func next(buf []byte) ([]byte, []byte) {
	length := int(binary.BigEndian.Uint32(buf[:4]))
	return buf[4 : 4+length], buf[4+length:]
}

// signer signs through the agent: the private key stays where it is.
type signer struct {
	conn *agent.Conn
	key  agent.Key
}

func (s signer) PublicKey() []byte { return s.key.Blob }

func (s signer) Sign(data []byte) ([]byte, error) { return s.conn.Sign(s.key, data) }

func dial(t *testing.T) *agent.Conn {
	t.Helper()
	conn, err := agent.Dial()
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

func TestARecordIsSignedThroughTheAgent(t *testing.T) {
	key := generated(t, "srcproof@test")
	serve(t, key, foreign())
	conn := dial(t)

	held, err := conn.Find(agent.Fingerprint(key.blob))
	if err != nil {
		t.Fatalf("Find: %v", err)
	}
	if held.Type != agent.KeyType || held.Comment != "srcproof@test" {
		t.Errorf("key %+v", held)
	}
	message := []byte("{\n  \"@type\": \"TechArticle\"\n}\n")
	first, err := sshsig.Sign(signer{conn: conn, key: held}, message)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	again, err := sshsig.Sign(signer{conn: conn, key: held}, message)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if first.Armored != again.Armored {
		t.Error("ed25519 is deterministic, but the agent signed the same record differently")
	}
	if !strings.HasPrefix(first.Armored, sshsig.Begin+"\n") {
		t.Fatalf("the signature is not armored:\n%s", first.Armored)
	}
	checkWithOpenSSH(t, message, first.Armored)
}

// checkWithOpenSSH reads the signature back with the tool it is written for.
func checkWithOpenSSH(t *testing.T, message []byte, armored string) {
	t.Helper()
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Log("ssh-keygen is not installed; the armored signature was not read back with it")
		return
	}
	path := filepath.Join(t.TempDir(), "article.md"+sshsig.Suffix)
	if err := os.WriteFile(path, []byte(armored), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(keygen, "-Y", "check-novalidate", "-n", sshsig.Namespace, "-s", path)
	cmd.Stdin = bytes.NewReader(message)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen -Y check-novalidate: %v\n%s", err, out)
	}
}

func TestOnlyTheNamedEd25519KeyOfTheAgentSigns(t *testing.T) {
	key := generated(t, "held")
	other := foreign()
	serve(t, key, other)
	conn := dial(t)

	keys, err := conn.Identities()
	if err != nil {
		t.Fatalf("Identities: %v", err)
	}
	if len(keys) != 2 {
		t.Fatalf("got %d identities %+v, want 2", len(keys), keys)
	}
	absent := agent.Fingerprint(generated(t, "elsewhere").blob)
	if _, err := conn.Find(absent); !errors.Is(err, agent.ErrUnknownKey) {
		t.Errorf("Find on a key the agent does not hold: %v, want ErrUnknownKey", err)
	}
	if _, err := conn.Find(agent.Fingerprint(other.blob)); !errors.Is(err, agent.ErrKeyType) {
		t.Errorf("Find on an ssh-rsa key: %v, want ErrKeyType", err)
	}
	for _, name := range []string{"", "SHA256:", "held", strings.ToLower(agent.Fingerprint(key.blob))} {
		if _, err := conn.Find(name); !errors.Is(err, agent.ErrFingerprint) {
			t.Errorf("Find(%q): %v, want ErrFingerprint", name, err)
		}
	}
}

func TestWithoutAnAgentNothingIsSigned(t *testing.T) {
	t.Setenv(agent.Socket, "")
	if _, err := agent.Dial(); !errors.Is(err, agent.ErrNoAgent) {
		t.Errorf("Dial without a socket: %v, want ErrNoAgent", err)
	}
	t.Setenv(agent.Socket, filepath.Join(t.TempDir(), "nothing.sock"))
	if _, err := agent.Dial(); !errors.Is(err, agent.ErrNoAgent) {
		t.Errorf("Dial on a socket that is not there: %v, want ErrNoAgent", err)
	}
}
