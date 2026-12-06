// Package allowed reads an OpenSSH allowed_signers file and decides which key
// a principal is trusted with. Only what a line says is honoured: a line that
// carries a certificate authority, a validity window, an option this tool
// does not know or a wildcard principal is skipped with a warning rather than
// read loosely.
package allowed

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/polycratia/srcproof/internal/sshsig"
)

// The ways a principal is not trusted with a key.
var (
	ErrNoPrincipal = errors.New("no allowed_signers line names this principal")
	ErrNoKey       = errors.New("the principal is named, but not with this key")
	ErrNamespace   = errors.New("the line that names this key does not allow this namespace")
)

// options this tool cannot honour. Trusting such a line would mean ignoring
// part of what it says.
var refused = []string{"cert-authority", "valid-after", "valid-before"}

// Entry is one line that is trusted as it stands.
type Entry struct {
	Line        int
	Principals  []string
	Namespaces  []string
	Type        string
	Key         []byte
	Fingerprint string
	Comment     string
}

// Warning is a line that was read and then not trusted.
type Warning struct {
	File    string
	Line    int
	Message string
}

// String renders a warning as file:line: message.
func (w Warning) String() string { return fmt.Sprintf("%s:%d: %s", w.File, w.Line, w.Message) }

// File is one allowed_signers file.
type File struct {
	Path     string
	Entries  []Entry
	Warnings []Warning
}

// Load reads an allowed_signers file.
func Load(path string) (File, error) {
	text, err := os.ReadFile(path)
	if err != nil {
		return File{}, err
	}
	return Parse(path, string(text)), nil
}

// Parse reads the lines of an allowed_signers file. A line that cannot be
// trusted as written becomes a warning instead of an entry, so nothing is
// ever half-honoured.
func Parse(path, text string) File {
	file := File{Path: path}
	for i, line := range strings.Split(text, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		entry, message := entryOf(trimmed, i+1)
		if message != "" {
			file.Warnings = append(file.Warnings, Warning{File: path, Line: i + 1, Message: message})
			continue
		}
		file.Entries = append(file.Entries, entry)
	}
	return file
}

func entryOf(line string, number int) (Entry, string) {
	fields := tokens(line)
	if len(fields) < 2 {
		return Entry{}, fmt.Sprintf("%q is not PRINCIPALS [OPTIONS] KEYTYPE KEY", line)
	}
	entry := Entry{Line: number, Principals: strings.Split(fields[0], ",")}
	rest := fields[1:]
	if !isKeyType(rest[0]) {
		namespaces, message := optionsOf(rest[0])
		if message != "" {
			return Entry{}, message
		}
		entry.Namespaces = namespaces
		rest = rest[1:]
	}
	if len(rest) < 2 || !isKeyType(rest[0]) {
		return Entry{}, fmt.Sprintf("%q does not name a key type and a key", line)
	}
	entry.Type = rest[0]
	if entry.Type != sshsig.KeyType {
		return Entry{}, fmt.Sprintf("the key is %s, and a record is signed with an %s key", entry.Type, sshsig.KeyType)
	}
	key, err := base64.StdEncoding.DecodeString(rest[1])
	if err != nil {
		return Entry{}, fmt.Sprintf("the key does not decode as base64: %v", err)
	}
	if kind := sshsig.BlobType(key); kind != entry.Type {
		return Entry{}, fmt.Sprintf("the line says %s and the key blob says %q", entry.Type, kind)
	}
	for _, principal := range entry.Principals {
		if principal == "" || strings.ContainsAny(principal, "*?!") {
			return Entry{}, fmt.Sprintf("the principal %q is a pattern, and only an exact principal is trusted", principal)
		}
	}
	entry.Key = key
	entry.Fingerprint = sshsig.Fingerprint(key)
	entry.Comment = strings.Join(rest[2:], " ")
	return entry, ""
}

// optionsOf reads the comma-separated options of a line. An option this tool
// does not honour makes the whole line untrusted rather than part of it.
func optionsOf(field string) ([]string, string) {
	var namespaces []string
	for _, option := range commas(field) {
		name, value, _ := strings.Cut(option, "=")
		name = strings.ToLower(name)
		for _, refusal := range refused {
			if name == refusal {
				return nil, fmt.Sprintf("the line carries %s, which this tool does not honour, so it is not trusted", refusal)
			}
		}
		if name != "namespaces" {
			return nil, fmt.Sprintf("%q is an option this tool does not honour, so the line is not trusted", name)
		}
		namespaces = strings.Split(strings.Trim(value, `"`), ",")
	}
	return namespaces, ""
}

// Match reports the line that trusts one principal with one key under one
// namespace. The principal is matched exactly, and a line carrying a pattern
// was dropped at parse time, so nothing here widens what a line says.
func (f File) Match(principal, namespace string, key []byte) (Entry, error) {
	named, blocked := false, Entry{}
	for _, entry := range f.Entries {
		if !entry.names(principal) {
			continue
		}
		named = true
		if !bytes.Equal(entry.Key, key) {
			continue
		}
		if !entry.allows(namespace) {
			blocked = entry
			continue
		}
		return entry, nil
	}
	switch {
	case blocked.Line > 0:
		return Entry{}, fmt.Errorf("%w: line %d of %s allows only %s",
			ErrNamespace, blocked.Line, f.Path, strings.Join(blocked.Namespaces, ", "))
	case named:
		return Entry{}, fmt.Errorf("%w: %s names %q with %s",
			ErrNoKey, f.Path, principal, strings.Join(f.fingerprints(principal), ", "))
	}
	return Entry{}, fmt.Errorf("%w: %s names no line for %q", ErrNoPrincipal, f.Path, principal)
}

func (e Entry) names(principal string) bool {
	for _, named := range e.Principals {
		if named == principal {
			return true
		}
	}
	return false
}

// allows reports whether a line permits a namespace. A line with no
// namespaces= option permits any, the way OpenSSH reads it.
func (e Entry) allows(namespace string) bool {
	if len(e.Namespaces) == 0 {
		return true
	}
	for _, allowed := range e.Namespaces {
		if allowed == namespace || allowed == "*" {
			return true
		}
	}
	return false
}

func (f File) fingerprints(principal string) []string {
	var out []string
	for _, entry := range f.Entries {
		if entry.names(principal) {
			out = append(out, entry.Fingerprint)
		}
	}
	return out
}

// tokens splits a line on whitespace and keeps a double-quoted value whole, so
// namespaces="a,b" stays one field.
func tokens(line string) []string {
	var out []string
	var current strings.Builder
	quoted, started := false, false
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case c == '"':
			quoted = !quoted
			started = true
			current.WriteByte(c)
		case (c == ' ' || c == '\t') && !quoted:
			if started {
				out = append(out, current.String())
				current.Reset()
				started = false
			}
		default:
			started = true
			current.WriteByte(c)
		}
	}
	if started {
		out = append(out, current.String())
	}
	return out
}

func commas(field string) []string {
	var out []string
	var current strings.Builder
	quoted := false
	for i := 0; i < len(field); i++ {
		switch c := field[i]; {
		case c == '"':
			quoted = !quoted
			current.WriteByte(c)
		case c == ',' && !quoted:
			out = append(out, current.String())
			current.Reset()
		default:
			current.WriteByte(c)
		}
	}
	return append(out, current.String())
}

func isKeyType(token string) bool {
	return strings.HasPrefix(token, "ssh-") ||
		strings.HasPrefix(token, "ecdsa-") ||
		strings.HasPrefix(token, "sk-")
}
