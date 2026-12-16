// Package commitsig reads the signature a commit object carries. Git keeps it
// in a gpgsig header and signs the commit without that header, so the payload
// is rebuilt the same way here before anything is decided, and every answer but
// a signature that verifies against one named key is a refusal.
package commitsig

import (
	"bytes"
	"errors"
	"fmt"
	"strings"

	"github.com/polycratia/srcproof/internal/sshsig"
)

// Header is the commit header git keeps a signature in.
const Header = "gpgsig"

// PGPBegin is the first line of a PGP signature, which is not an SSH one and
// cannot be read against an SSH key.
const PGPBegin = "-----BEGIN PGP SIGNATURE-----"

// The ways a commit signature is refused. None of them is ever a pass.
var (
	ErrObject    = errors.New("not a commit object")
	ErrUnsigned  = errors.New("the commit carries no signature")
	ErrDouble    = errors.New("the commit carries more than one " + Header + " header")
	ErrNotSSH    = errors.New("the commit is signed with PGP, and only an SSH signature can be read against a signing key")
	ErrNamespace = errors.New("the commit signature was not made under the namespace " + sshsig.GitNamespace)
	ErrOtherKey  = errors.New("the commit is signed with another key than the record")
)

// Split separates a commit object into the signature it carries and the bytes
// that signature is made over: every header but gpgsig, with the continuation
// lines of each, and the message under them.
func Split(object []byte) (string, []byte, error) {
	headers, message, found := bytes.Cut(object, []byte("\n\n"))
	if !found {
		return "", nil, fmt.Errorf("%w: no blank line separates its headers from its message", ErrObject)
	}
	var kept, signature []string
	carried, seen := false, false
	for _, line := range strings.Split(string(headers), "\n") {
		switch {
		case carried && strings.HasPrefix(line, " "):
			signature = append(signature, strings.TrimPrefix(line, " "))
			continue
		case line == Header, strings.HasPrefix(line, Header+" "):
			if seen {
				return "", nil, ErrDouble
			}
			carried, seen = true, true
			signature = append(signature, strings.TrimPrefix(strings.TrimPrefix(line, Header), " "))
			continue
		}
		carried = false
		kept = append(kept, line)
	}
	if !seen {
		return "", nil, ErrUnsigned
	}
	payload := make([]byte, 0, len(object))
	payload = append(payload, strings.Join(kept, "\n")...)
	payload = append(payload, "\n\n"...)
	payload = append(payload, message...)
	return strings.Join(signature, "\n") + "\n", payload, nil
}

// Check decides the signature of one commit object against the SHA256
// fingerprint of a public key. The namespace has to be the one git signs
// under, so a record signature cannot be presented as a commit signature, and
// every error names the commit it was asked about.
func Check(commit string, object []byte, fingerprint string) error {
	armored, payload, err := Split(object)
	if err != nil {
		return fmt.Errorf("commit %s: %w", commit, err)
	}
	if strings.HasPrefix(armored, PGPBegin) {
		return fmt.Errorf("commit %s: %w", commit, ErrNotSSH)
	}
	parsed, err := sshsig.Parse(armored)
	if err != nil {
		return fmt.Errorf("commit %s: %w", commit, err)
	}
	if parsed.Namespace != sshsig.GitNamespace {
		return fmt.Errorf("commit %s: %w: it was made under %q", commit, ErrNamespace, parsed.Namespace)
	}
	if parsed.Fingerprint != fingerprint {
		return fmt.Errorf("commit %s: %w: it is signed with %s and the record with %s",
			commit, ErrOtherKey, parsed.Fingerprint, fingerprint)
	}
	if err := parsed.VerifyUnder(sshsig.GitNamespace, payload); err != nil {
		return fmt.Errorf("commit %s: %w", commit, err)
	}
	return nil
}
