// Package keys reads the signing keys a GitHub account publishes and renders
// them as allowed_signers lines. Only the signing keys are read: the keys
// github.com/USER.keys lists are what authenticates an ssh session, and an
// authentication key says nothing about what an account signs with.
package keys

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/polycratia/srcproof/internal/sshsig"
)

// API is the host an account's signing keys are listed by, PerPage is the page
// size asked for, and MaxPages bounds how far the pagination is followed.
const (
	API      = "https://api.github.com"
	PerPage  = 100
	MaxPages = 100
)

// MaxLogin is the longest GitHub login, and MaxBody the most that is read of
// one answer.
const (
	MaxLogin = 39
	MaxBody  = 8 << 20
)

// Timeout bounds one fetch.
const Timeout = 30 * time.Second

// The ways a fetch is refused.
var (
	ErrUser   = errors.New("not a GitHub login")
	ErrStatus = errors.New("the GitHub API did not answer 200")
	ErrBody   = errors.New("the GitHub API answered something that is not a list of keys")
	ErrNext   = errors.New("the GitHub API offered a next page that is not followed")
)

// Result is what one account's keys came to: the lines to write, how many keys
// were listed and how many were of another type. Refused is the next link a
// fetch failed on with ErrNext, as the answer wrote it, and is empty otherwise.
type Result struct {
	Lines   []string
	Listed  int
	Skipped int
	Refused string
}

// Request is one account to read.
type Request struct {
	User   string
	Base   string
	Client *http.Client
}

// listed is one entry of the signing keys endpoint. Only the key itself is
// read; the title and the id say nothing about who may sign.
type listed struct {
	Key string `json:"key"`
}

// Endpoint is where the signing keys of one account are listed.
func Endpoint(base, user string) string {
	return strings.TrimSuffix(base, "/") + "/users/" + user + "/ssh_signing_keys?per_page=" + strconv.Itoa(PerPage)
}

// CheckUser refuses anything that is not a GitHub login, so nothing but a
// login ever reaches the URL.
func CheckUser(user string) error {
	if user == "" || len(user) > MaxLogin {
		return fmt.Errorf("%w: %q is %d character(s), and a login is 1 to %d", ErrUser, user, len(user), MaxLogin)
	}
	if strings.HasPrefix(user, "-") || strings.HasSuffix(user, "-") {
		return fmt.Errorf("%w: %q begins or ends with a hyphen", ErrUser, user)
	}
	for _, c := range user {
		letter := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
		if !letter && !(c >= '0' && c <= '9') && c != '-' {
			return fmt.Errorf("%w: %q holds %q, and a login is letters, digits and hyphens", ErrUser, user, c)
		}
	}
	return nil
}

// Fetch reads every page of an account's signing keys and renders the
// ssh-ed25519 ones as allowed_signers lines, sorted and deduplicated. A next
// page that is refused fails the fetch, so a list that was cut short is never
// taken for a whole one; the result then holds the refused link and no lines.
func Fetch(req Request) (Result, error) {
	if err := CheckUser(req.User); err != nil {
		return Result{}, err
	}
	base := req.Base
	if base == "" {
		base = API
	}
	client := req.Client
	if client == nil {
		client = &http.Client{Timeout: Timeout}
	}
	var result Result
	written := make(map[string]bool)
	next := Endpoint(base, req.User)
	for page := 1; next != ""; page++ {
		if page > MaxPages {
			return Result{}, fmt.Errorf("%w: it offered more than %d page(s)", ErrBody, MaxPages)
		}
		keys, link, err := get(client, next)
		if err != nil {
			return Result{}, err
		}
		result.Listed += len(keys)
		for _, key := range keys {
			line, ok := lineOf(req.User, key.Key)
			if !ok {
				result.Skipped++
				continue
			}
			if written[line] {
				continue
			}
			written[line] = true
			result.Lines = append(result.Lines, line)
		}
		next, err = nextOf(next, link)
		if err != nil {
			return Result{Refused: next}, err
		}
	}
	sort.Strings(result.Lines)
	return result, nil
}

func get(client *http.Client, target string) ([]listed, string, error) {
	request, err := http.NewRequest(http.MethodGet, target, nil)
	if err != nil {
		return nil, "", err
	}
	request.Header.Set("Accept", "application/vnd.github+json")
	request.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	response, err := client.Do(request)
	if err != nil {
		return nil, "", err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, "", statusError(target, response)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, MaxBody))
	if err != nil {
		return nil, "", err
	}
	var keys []listed
	if err := json.Unmarshal(body, &keys); err != nil {
		return nil, "", fmt.Errorf("%w: %v", ErrBody, err)
	}
	return keys, response.Header.Get("Link"), nil
}

// statusError names the status an answer carried. A 403 with the rate limit at
// zero is named as that, because it is the one a reader is most likely to hit
// and the one that is worth waiting out.
func statusError(target string, response *http.Response) error {
	note := ""
	if response.StatusCode == http.StatusForbidden && response.Header.Get("X-RateLimit-Remaining") == "0" {
		note = "; its rate limit is exhausted"
	}
	return fmt.Errorf("%w: GET %s answered %s%s", ErrStatus, target, response.Status, note)
}

// lineOf renders one published key as an allowed_signers line under the one
// namespace a record is signed in. A key that is not ssh-ed25519, and one
// whose blob does not say what its type says, is no line at all.
func lineOf(principal, key string) (string, bool) {
	fields := strings.Fields(key)
	if len(fields) < 2 || fields[0] != sshsig.KeyType {
		return "", false
	}
	blob, err := base64.StdEncoding.DecodeString(fields[1])
	if err != nil || sshsig.BlobType(blob) != sshsig.KeyType {
		return "", false
	}
	if len(blob) != 4+len(sshsig.KeyType)+4+ed25519.PublicKeySize {
		return "", false
	}
	return principal + ` namespaces="` + sshsig.Namespace + `" ` + sshsig.KeyType + " " + fields[1], true
}

// nextOf reads the rel="next" link of a paginated answer. An answer without
// one is the last page and comes to an empty string. A link that leaves the
// host the fetch started on, or that is not a URL, is refused with ErrNext and
// returned beside it as the header wrote it.
func nextOf(current, header string) (string, error) {
	here, err := url.Parse(current)
	if err != nil {
		return "", err
	}
	for _, part := range strings.Split(header, ",") {
		fields := strings.Split(strings.TrimSpace(part), ";")
		if len(fields) < 2 {
			continue
		}
		target := strings.TrimSpace(fields[0])
		if !strings.HasPrefix(target, "<") || !strings.HasSuffix(target, ">") || !names(fields[1:], "next") {
			continue
		}
		offered := strings.Trim(target, "<>")
		link, err := here.Parse(offered)
		if err != nil {
			return offered, fmt.Errorf("%w: %v", ErrNext, err)
		}
		if link.Scheme != here.Scheme || link.Host != here.Host {
			return offered, fmt.Errorf("%w: %q is not on %s://%s", ErrNext, link.String(), here.Scheme, here.Host)
		}
		return link.String(), nil
	}
	return "", nil
}

func names(parameters []string, rel string) bool {
	for _, parameter := range parameters {
		name, value, _ := strings.Cut(strings.TrimSpace(parameter), "=")
		if strings.EqualFold(name, "rel") && strings.Trim(value, `"`) == rel {
			return true
		}
	}
	return false
}

// Write writes the lines to path through a temporary file in the same
// directory and a rename, so a file that is already there is either replaced
// whole or left exactly as it was.
func Write(path string, lines []string) error {
	temp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(temp.Name())
	var out strings.Builder
	for _, line := range lines {
		out.WriteString(line + "\n")
	}
	if _, err := temp.WriteString(out.String()); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Chmod(0o644); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	return os.Rename(temp.Name(), path)
}
