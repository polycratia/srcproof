package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/polycratia/srcproof/internal/sshsig"
)

// answer stands in for the network: every request gets the same page and the
// same Link header.
type answer struct {
	body  string
	link  string
	asked []string
}

func (a *answer) RoundTrip(request *http.Request) (*http.Response, error) {
	a.asked = append(a.asked, request.URL.String())
	header := make(http.Header)
	if a.link != "" {
		header.Set("Link", a.link)
	}
	return &http.Response{
		Status:     "200 OK",
		StatusCode: http.StatusOK,
		Header:     header,
		Body:       io.NopCloser(strings.NewReader(a.body)),
		Request:    request,
	}, nil
}

func publishedKey(t *testing.T) string {
	t.Helper()
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var blob []byte
	for _, field := range [][]byte{[]byte(sshsig.KeyType), public} {
		blob = binary.BigEndian.AppendUint32(blob, uint32(len(field)))
		blob = append(blob, field...)
	}
	return sshsig.KeyType + " " + base64.StdEncoding.EncodeToString(blob)
}

// fetchKeys runs keys fetch against a stand-in for the API and returns its
// exit code with what it wrote to stderr.
func fetchKeys(t *testing.T, api *answer, path string) (int, string) {
	t.Helper()
	captured, err := os.Create(filepath.Join(t.TempDir(), "stderr"))
	if err != nil {
		t.Fatal(err)
	}
	defer captured.Close()
	transport, stderr := http.DefaultTransport, os.Stderr
	defer func() { http.DefaultTransport, os.Stderr = transport, stderr }()
	http.DefaultTransport, os.Stderr = api, captured

	code := runKeys([]string{"fetch", "octocat", "-o", path})

	text, err := os.ReadFile(captured.Name())
	if err != nil {
		t.Fatal(err)
	}
	return code, string(text)
}

func TestKeysFetchKeepsTheFileWhenANextPageIsRefused(t *testing.T) {
	const existing = "octocat ssh-ed25519 the-line-that-was-there\n"
	cases := map[string]string{
		"another host": `<https://elsewhere.example/keys?page=2>; rel="next"`,
		"not a URL":    `<https://api.github.com/%zz>; rel="next"`,
	}
	for name, link := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "allowed_signers")
			if err := os.WriteFile(path, []byte(existing), 0o644); err != nil {
				t.Fatal(err)
			}
			api := &answer{body: `[{"key":"` + publishedKey(t) + `"}]`, link: link}

			code, message := fetchKeys(t, api, path)
			if code != 2 {
				t.Errorf("exit code %d, want 2", code)
			}
			if !strings.Contains(message, path+" was not written") {
				t.Errorf("%q does not say the file was not written", message)
			}
			if len(api.asked) != 1 {
				t.Errorf("asked for %v, want the first page only", api.asked)
			}
			kept, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if string(kept) != existing {
				t.Errorf("the file now holds %q, want %q", kept, existing)
			}
			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 1 {
				t.Errorf("%d files are left in the directory, want 1", len(entries))
			}
		})
	}
}

func TestKeysFetchReplacesTheFileWhenEveryPageWasRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "allowed_signers")
	if err := os.WriteFile(path, []byte("an older line\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	key := publishedKey(t)

	code, message := fetchKeys(t, &answer{body: `[{"key":"` + key + `"}]`}, path)
	if code != 0 {
		t.Fatalf("exit code %d, want 0: %s", code, message)
	}
	written, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	want := `octocat namespaces="` + sshsig.Namespace + `" ` + key + "\n"
	if string(written) != want {
		t.Errorf("the file holds %q, want %q", written, want)
	}
}
