package keys

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/polycratia/srcproof/internal/sshsig"
)

const user = "octocat"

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

// signing is one key as the signing keys endpoint publishes it.
func signing(t *testing.T, comment string) string {
	t.Helper()
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return sshsig.KeyType + " " + base64.StdEncoding.EncodeToString(blobOf(sshsig.KeyType, public)) + " " + comment
}

func foreign() string {
	return "ssh-rsa " + base64.StdEncoding.EncodeToString(blobOf("ssh-rsa", []byte{1}, []byte{2}))
}

func wantLine(key string) string {
	return user + ` namespaces="` + sshsig.Namespace + `" ` + sshsig.KeyType + " " + strings.Fields(key)[1]
}

func answer(w http.ResponseWriter, keys []string) {
	var body []map[string]string
	for _, key := range keys {
		body = append(body, map[string]string{"key": key, "title": "a key"})
	}
	text, _ := json.Marshal(body)
	w.Header().Set("Content-Type", "application/json")
	w.Write(text)
}

func TestOnlyTheEd25519SigningKeysOfTheAccountBecomeLines(t *testing.T) {
	first, second := signing(t, "laptop"), signing(t, "desk")
	var asked []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.URL.Path)
		if size := r.URL.Query().Get("per_page"); size != "100" {
			t.Errorf("per_page %q, want 100", size)
		}
		if r.URL.Query().Get("page") == "2" {
			answer(w, []string{second, first})
			return
		}
		w.Header().Set("Link", "<http://"+r.Host+r.URL.Path+"?per_page=100&page=2>; rel=\"next\"")
		answer(w, []string{first, foreign()})
	}))
	defer server.Close()

	result, err := Fetch(Request{User: user, Base: server.URL, Client: server.Client()})
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if len(asked) != 2 {
		t.Fatalf("the fetch read %d page(s) %q, want 2", len(asked), asked)
	}
	for _, path := range asked {
		if path != "/users/"+user+"/ssh_signing_keys" {
			t.Errorf("it asked for %q, and signing keys are listed at /users/USER/ssh_signing_keys", path)
		}
	}
	want := []string{wantLine(first), wantLine(second)}
	sort.Strings(want)
	if len(result.Lines) != 2 || result.Lines[0] != want[0] || result.Lines[1] != want[1] {
		t.Fatalf("lines %q, want %q sorted and deduplicated", result.Lines, want)
	}
	if result.Listed != 4 || result.Skipped != 1 {
		t.Errorf("listed %d and skipped %d, want 4 listed and 1 skipped", result.Listed, result.Skipped)
	}
	if result.Refused != "" {
		t.Errorf("a fetch that followed every page records %q as refused", result.Refused)
	}
	for _, line := range result.Lines {
		if strings.Contains(line, "ssh-rsa") {
			t.Errorf("a key of another type became a line: %q", line)
		}
		if !strings.Contains(line, `namespaces="`+sshsig.Namespace+`"`) {
			t.Errorf("%q does not hold the namespace a record is signed under", line)
		}
	}

	path := filepath.Join(t.TempDir(), "allowed_signers")
	if err := Write(path, result.Lines); err != nil {
		t.Fatalf("Write: %v", err)
	}
	text, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(text) != want[0]+"\n"+want[1]+"\n" {
		t.Errorf("the file holds %q, want the two lines", text)
	}
}

func TestANextLinkOffTheHostFailsTheFetch(t *testing.T) {
	elsewhere := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("the fetch left its host and asked for %q", r.URL.String())
	}))
	defer elsewhere.Close()
	next := elsewhere.URL + "/users/" + user + "/ssh_signing_keys?per_page=100&page=2"
	key := signing(t, "laptop")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Link", "<"+next+">; rel=\"next\"")
		answer(w, []string{key})
	}))
	defer server.Close()

	result, err := Fetch(Request{User: user, Base: server.URL, Client: server.Client()})
	if !errors.Is(err, ErrNext) {
		t.Fatalf("Fetch: %v, want ErrNext", err)
	}
	if !strings.Contains(err.Error(), next) {
		t.Errorf("%q does not name the link it refused", err)
	}
	if result.Refused != next {
		t.Errorf("the result records %q as refused, want %q", result.Refused, next)
	}
	if len(result.Lines) != 0 {
		t.Errorf("a refused fetch came to %q", result.Lines)
	}
}

func TestARefusedNextLinkIsToldApartFromNoNextLink(t *testing.T) {
	const current = "https://api.github.com/users/octocat/ssh_signing_keys?per_page=100"
	const second = current + "&page=2"
	cases := []struct {
		name   string
		header string
		want   string
		err    error
	}{
		{"no header", "", "", nil},
		{"no next among the links", "<https://example.com/?page=1>; rel=\"prev\"", "", nil},
		{"next on the same host", "<" + second + ">; rel=\"next\"", second, nil},
		{"next after another link", "<" + current + ">; rel=\"first\", <" + second + ">; rel=\"next\"", second, nil},
		{"next on another host", "<https://example.com/?page=2>; rel=\"next\"", "https://example.com/?page=2", ErrNext},
		{"next on another port", "<https://api.github.com:8443/?page=2>; rel=\"next\"", "https://api.github.com:8443/?page=2", ErrNext},
		{"next under another scheme", "<http://api.github.com/?page=2>; rel=\"next\"", "http://api.github.com/?page=2", ErrNext},
		{"next that is not a URL", "<https://api.github.com/%zz>; rel=\"next\"", "https://api.github.com/%zz", ErrNext},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := nextOf(current, c.header)
			if !errors.Is(err, c.err) {
				t.Fatalf("nextOf: %v, want %v", err, c.err)
			}
			if got != c.want {
				t.Errorf("nextOf = %q, want %q", got, c.want)
			}
		})
	}
}

func TestAnAnswerThatIsNot200IsAnErrorAndWritesNothing(t *testing.T) {
	cases := map[string]func(w http.ResponseWriter){
		"403": func(w http.ResponseWriter) {
			w.Header().Set("X-RateLimit-Remaining", "0")
			w.WriteHeader(http.StatusForbidden)
			w.Write([]byte(`{"message":"API rate limit exceeded"}`))
		},
		"404": func(w http.ResponseWriter) {
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte(`{"message":"Not Found"}`))
		},
	}
	const before = "hey@polycratia.com ssh-ed25519 AAAA\n"
	for status, write := range cases {
		t.Run(status, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				write(w)
			}))
			defer server.Close()
			path := filepath.Join(t.TempDir(), "allowed_signers")
			if err := os.WriteFile(path, []byte(before), 0o644); err != nil {
				t.Fatal(err)
			}
			result, err := Fetch(Request{User: user, Base: server.URL, Client: server.Client()})
			if !errors.Is(err, ErrStatus) {
				t.Fatalf("Fetch: %v, want ErrStatus", err)
			}
			if !strings.Contains(err.Error(), status) {
				t.Errorf("%q does not name the status", err)
			}
			if status == "403" && !strings.Contains(err.Error(), "rate limit") {
				t.Errorf("%q does not say the rate limit is exhausted", err)
			}
			if len(result.Lines) != 0 {
				t.Errorf("a refused fetch came to %q", result.Lines)
			}
			text, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if string(text) != before {
				t.Errorf("the file holds %q, want %q", text, before)
			}
		})
	}
}

func TestWhatIsNotALoginIsRefusedBeforeAnythingIsAsked(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("the fetch asked for %q", r.URL.String())
	}))
	defer server.Close()
	names := []string{"", "-octocat", "octocat-", "octo cat", "octocat/keys", "../octocat", "octo.cat", strings.Repeat("a", MaxLogin+1)}
	for _, name := range names {
		if _, err := Fetch(Request{User: name, Base: server.URL, Client: server.Client()}); !errors.Is(err, ErrUser) {
			t.Errorf("Fetch(%q): %v, want ErrUser", name, err)
		}
	}
}

func TestWriteReplacesTheFileWholeAndLeavesNoTemporary(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "allowed_signers")
	if err := os.WriteFile(path, []byte("an older file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Write(path, []string{"first line", "second line"}); err != nil {
		t.Fatalf("Write: %v", err)
	}
	text, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(text) != "first line\nsecond line\n" {
		t.Errorf("the file holds %q", text)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Errorf("the directory holds %d file(s), want only the one that was written", len(entries))
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o644 {
		t.Errorf("mode %v, want -rw-r--r--", info.Mode().Perm())
	}
}
