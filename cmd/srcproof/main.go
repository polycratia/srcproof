package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/polycratia/srcproof/internal/agent"
	"github.com/polycratia/srcproof/internal/allowed"
	"github.com/polycratia/srcproof/internal/commitsig"
	"github.com/polycratia/srcproof/internal/drift"
	"github.com/polycratia/srcproof/internal/gitrepo"
	"github.com/polycratia/srcproof/internal/ident"
	"github.com/polycratia/srcproof/internal/keys"
	"github.com/polycratia/srcproof/internal/links"
	"github.com/polycratia/srcproof/internal/lock"
	"github.com/polycratia/srcproof/internal/pin"
	"github.com/polycratia/srcproof/internal/quote"
	"github.com/polycratia/srcproof/internal/record"
	"github.com/polycratia/srcproof/internal/sshsig"
)

const usage = `srcproof - prose must pin the code it cites

Usage:
  srcproof check [--repo owner/name=PATH]... <file.md>...
  srcproof pin <file.md> [--repo owner/name=PATH]... [--write] [--tabs N]
  srcproof drift <file.md> [--against REF] [--repo owner/name=PATH]...
  srcproof record <file.md> --url URL [--repo owner/name=PATH]...
  srcproof sign <file.srcproof.jsonld> --key SHA256:...
  srcproof verify <file.srcproof.jsonld> --signers FILE --principal NAME [--recheck] [--require-signed-commits]
  srcproof keys fetch USER -o FILE

check reads the given Markdown files and reports every github.com blob, tree or
commit link, and every raw.githubusercontent.com link, whose ref is not exactly
40 lowercase hex characters. Where srcproof.lock sits beside an article, every
fenced code block anchored by a line-range permalink is compared byte for byte
against those lines of the blob at the pinned commit; a block with no permalink
beside it is listed as unanchored and is neither checked nor claimed. Every code
span shaped like a Go name or like a repository path is checked against the Go
code and the tree of the commits the article pins, and a name that is not there
is reported with the nearest existing names.

pin resolves the branch and tag links of one article to the commit each ref
reaches in the named clone and records the quotes of that article. By default it
only prints the link rewrites and the lock lines it would make; --write
rewrites the links to the 40-hex commit and writes srcproof.lock beside the
article. A ref with slashes makes blob/feature/x/path ambiguous, so pin takes
the longest prefix that exists as a ref and refuses a name that is both a
branch and a tag.

drift compares the quotes srcproof.lock records for one article against another
commit, HEAD by default. A quote is unchanged when the blob at its path is the
same or its bytes still sit at the same lines; it moved when its bytes are
found exactly once elsewhere, searched for in the same file, then in the rename
target, then in the files added between the two commits; it changed when the
path is there but the bytes are missing or at more than one place; it was
deleted when the path is gone and nothing matches. Moved quotes are written to
srcproof.lock.proposed and srcproof.lock itself is never touched. Code spans
that name something at the pinned commit and nothing at the other one are
listed.

record writes FILE.srcproof.jsonld beside one article: a schema.org TechArticle
in JSON-LD whose identifier is the sha256 of the article bytes, whose isBasedOn
holds one SoftwareSourceCode per checked quote with the repository, the commit,
the permalink and the sha256 of the quote, and whose citation holds the pinned
links the article does not quote. It is written only after the checks check
makes pass, and an article that quotes nothing and pins nothing is refused. The
document carries no timestamp and its arrays are sorted, so the same inputs
write the same bytes.

sign signs a record with the key the agent SSH_AUTH_SOCK names holds under one
SHA256 fingerprint and writes FILE.sig beside it, armored as BEGIN SSH
SIGNATURE the way ssh-keygen -Y sign writes it. The key is always named: a
fingerprint the agent does not hold and a key that is not ssh-ed25519 are
refused, and no private key file is ever opened. What is signed is the sha512
of the record under the namespace srcproof-article-v1, so the same record signs
to the same bytes.

verify checks the signature beside a record in this process with
crypto/ed25519 and never touches the network. The key has to be ssh-ed25519,
the hash sha256 or sha512 and the namespace srcproof-article-v1: a signature
made under the git or the file namespace is refused by name, so a commit
signature cannot be replayed as an article signature. The key is then looked up
in an allowed_signers file by exact principal, honouring namespaces=; a line
that carries cert-authority, valid-after, valid-before or a wildcard principal
is reported and never trusted. --recheck runs the checks check makes against
the named clones, builds the record again and requires it to be the bytes that
were signed. --require-signed-commits reads every commit the record pins out of
a named clone, takes the gpgsig header off, rebuilds the bytes git signed and
requires the signature under the namespace git to be made by the key that
signed the record; an unsigned commit, a PGP signature and a signature by
another key are each an error naming the commit. Without the flag the pinned
commits are not inspected.

keys fetch reads the signing keys GitHub publishes for one account and writes
them to FILE as allowed_signers lines, one per key, as
USER namespaces="srcproof-article-v1" ssh-ed25519 KEY, sorted and
deduplicated. They are read from /users/USER/ssh_signing_keys with
per_page=100 and every rel="next" page that stays on the same host is
followed; github.com/USER.keys is never read, because it lists what
authenticates an ssh session and says nothing about what an account signs
with. Only ssh-ed25519 keys become lines. An answer that is not 200, an
exhausted rate limit included, is an error that names the status, and FILE is
left as it was: the lines go through a temporary file beside it and a rename.
A next page that is refused is an error too, and FILE is left as it was rather
than replaced by a list that was cut short.

--repo names a local clone of a repository and may be repeated. A pinned link
     into a named repository is looked up in that clone, with replace refs off.
--tabs N records in the lock file that a tab expands to N columns, 1 to 16.
--against names the ref drift compares with.
--url names where the article is published.
--key names the agent key a record is signed with, by its SHA256 fingerprint.
--signers names the allowed_signers file a principal is looked up in.
--principal names the signer a signature has to be trusted for.
--recheck builds the record again from local clones and requires the signed
     bytes.
--require-signed-commits requires every commit the record pins to carry an SSH
     signature by the key that signed the record.
-o names the allowed_signers file keys fetch writes.

Exit codes:
  0  every link names a commit, every quote is the code it pins, and every code
     span names something at that commit
  1  a link does not name a full commit, a quote is not that code, or a code
     span names nothing
  2  something could not be decided, or the command was used wrongly
`

func main() {
	args := os.Args[1:]
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	switch args[0] {
	case "check":
		os.Exit(check(args[1:]))
	case "pin":
		os.Exit(runPin(args[1:]))
	case "drift":
		os.Exit(runDrift(args[1:]))
	case "record":
		os.Exit(runRecord(args[1:]))
	case "sign":
		os.Exit(runSign(args[1:]))
	case "verify":
		os.Exit(runVerify(args[1:]))
	case "keys":
		os.Exit(runKeys(args[1:]))
	case "help", "-h", "--help":
		fmt.Fprint(os.Stdout, usage)
	default:
		fmt.Fprintf(os.Stderr, "srcproof: unknown subcommand %q\n\n%s", args[0], usage)
		os.Exit(2)
	}
}

// verdict is what check decided about one article: the counts it reports and
// the quote results a record is built from.
type verdict struct {
	Source    string
	Quotes    []quote.Result
	Refused   int
	Drifted   int
	Unnamed   int
	Undecided int
}

func (v verdict) failed() int { return v.Refused + v.Drifted + v.Unnamed }

// checkArticle checks one article and prints what it found. An error is
// something that could not be read at all, not a claim that does not hold.
func checkArticle(path string, clones map[string]*gitrepo.Repo) (verdict, error) {
	source, err := os.ReadFile(path)
	if err != nil {
		return verdict{}, err
	}
	text := string(source)
	decided := verdict{Source: text}
	for _, refusal := range links.Check(path, text) {
		fmt.Fprintln(os.Stdout, refusal.String())
		decided.Refused++
	}
	for _, link := range links.Extract(path, text) {
		clone, named := clones[strings.ToLower(link.Owner+"/"+link.Name)]
		if !named || !link.Pinned() {
			continue
		}
		if err := clone.RequireCommit(link.Ref); err != nil {
			fmt.Fprintf(os.Stdout, "%s:%d: cannot decide: %v\n", link.File, link.Line, err)
			decided.Undecided++
		}
	}
	file, found, err := pin.Load(pin.LockPath(path))
	if err != nil {
		return verdict{}, err
	}
	// Without a lock file beside the article nothing was ever pinned, so no
	// block is claimed and none is reported.
	if found {
		results, err := quote.Check(quote.Request{
			Article: path, Source: text, Lock: file, Clones: blobsOf(clones),
		})
		if err != nil {
			return verdict{}, err
		}
		decided.Quotes = results
		for _, result := range results {
			switch result.Severity() {
			case quote.Pass:
				continue
			case quote.Fail:
				decided.Drifted++
			case quote.Undecided:
				decided.Undecided++
			}
			fmt.Fprintln(os.Stdout, result.String())
		}
	}
	spans, err := ident.Check(ident.Request{
		Article: path, Source: text, Lock: file, Trees: treesOf(clones),
	})
	if err != nil {
		return verdict{}, err
	}
	for _, result := range spans {
		switch result.Severity() {
		case ident.Pass:
			continue
		case ident.Fail:
			decided.Unnamed++
		case ident.Undecided:
			decided.Undecided++
		}
		fmt.Fprintln(os.Stdout, result.String())
	}
	return decided, nil
}

func check(args []string) int {
	named := newClones()
	flags := flag.NewFlagSet("check", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	flags.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	flags.Var(named, "repo", "local clone of a repository, as owner/name=PATH; repeatable")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	paths := flags.Args()
	if len(paths) == 0 {
		fmt.Fprint(os.Stderr, "srcproof check: no Markdown files given\n\n"+usage)
		return 2
	}
	clones, err := named.open()
	if err != nil {
		fmt.Fprintf(os.Stderr, "srcproof: %v\n", err)
		return 2
	}
	defer func() {
		for _, clone := range clones {
			clone.Close()
		}
	}()

	refused, drifted, unnamed, undecided, unreadable := 0, 0, 0, 0, 0
	for _, path := range paths {
		decided, err := checkArticle(path, clones)
		if err != nil {
			fmt.Fprintf(os.Stderr, "srcproof: %v\n", err)
			unreadable++
			continue
		}
		refused += decided.Refused
		drifted += decided.Drifted
		unnamed += decided.Unnamed
		undecided += decided.Undecided
	}
	if refused > 0 {
		fmt.Fprintf(os.Stderr, "srcproof: %d repository link(s) do not name a full commit\n", refused)
	}
	if drifted > 0 {
		fmt.Fprintf(os.Stderr, "srcproof: %d quoted block(s) are not the code they pin\n", drifted)
	}
	if unnamed > 0 {
		fmt.Fprintf(os.Stderr, "srcproof: %d code span(s) name nothing at the commit they pin\n", unnamed)
	}
	if undecided > 0 {
		fmt.Fprintf(os.Stderr, "srcproof: %d claim(s) could not be decided\n", undecided)
		return 2
	}
	if refused > 0 || drifted > 0 || unnamed > 0 || unreadable > 0 {
		return 1
	}
	return 0
}

func blobsOf(clones map[string]*gitrepo.Repo) map[string]quote.Blobs {
	blobs := make(map[string]quote.Blobs, len(clones))
	for key, clone := range clones {
		blobs[key] = clone
	}
	return blobs
}

func treesOf(clones map[string]*gitrepo.Repo) map[string]ident.Tree {
	trees := make(map[string]ident.Tree, len(clones))
	for key, clone := range clones {
		trees[key] = clone
	}
	return trees
}

func reposOf(clones map[string]*gitrepo.Repo) map[string]drift.Repo {
	repos := make(map[string]drift.Repo, len(clones))
	for key, clone := range clones {
		repos[key] = clone
	}
	return repos
}

func runPin(args []string) int {
	named := newClones()
	flags := flag.NewFlagSet("pin", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	flags.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	flags.Var(named, "repo", "local clone of a repository, as owner/name=PATH; repeatable")
	write := flags.Bool("write", false, "rewrite the links and write srcproof.lock")
	tabs := flags.Int("tabs", 0, "record that a tab expands to N columns, 1 to 16")
	paths, err := parseInterleaved(flags, args)
	if err != nil {
		return 2
	}
	if len(paths) != 1 {
		fmt.Fprint(os.Stderr, "srcproof pin: name exactly one Markdown file\n\n"+usage)
		return 2
	}
	article := paths[0]
	normalize, err := lock.NewNormalize(*tabs)
	if err != nil {
		fmt.Fprintf(os.Stderr, "srcproof: %v\n", err)
		return 2
	}
	base, found, err := pin.Load(pin.LockPath(article))
	if err != nil {
		fmt.Fprintf(os.Stderr, "srcproof: %v\n", err)
		return 2
	}
	// A lock file keeps the normalization it was written with unless --tabs
	// says otherwise, so pinning one article does not change how the quotes of
	// another are compared.
	if found && !isSet(flags, "tabs") {
		normalize = base.Normalize
	}
	source, err := os.ReadFile(article)
	if err != nil {
		fmt.Fprintf(os.Stderr, "srcproof: %v\n", err)
		return 2
	}
	clones, err := named.open()
	if err != nil {
		fmt.Fprintf(os.Stderr, "srcproof: %v\n", err)
		return 2
	}
	defer func() {
		for _, clone := range clones {
			clone.Close()
		}
	}()
	resolvers := make(map[string]pin.Resolver, len(clones))
	for key, clone := range clones {
		resolvers[key] = clone
	}

	plan, err := pin.Resolve(pin.Request{
		Article:   article,
		Source:    string(source),
		Clones:    resolvers,
		Base:      base,
		Normalize: normalize,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "srcproof: %v\n", err)
		return 2
	}
	for _, rewrite := range plan.Rewrites {
		fmt.Fprintf(os.Stdout, "%s:%d: %s -> %s\n", article, rewrite.Line, rewrite.Ref, rewrite.SHA)
	}
	for _, line := range plan.LockLines() {
		fmt.Fprintf(os.Stdout, "%s: %s\n", plan.LockPath, line)
	}
	for _, problem := range plan.Problems {
		fmt.Fprintln(os.Stdout, problem.Error())
	}
	if len(plan.Problems) > 0 {
		fmt.Fprintf(os.Stderr, "srcproof: %d claim(s) could not be pinned; nothing was written\n", len(plan.Problems))
		return 2
	}
	if !*write {
		fmt.Fprintf(os.Stderr, "srcproof: %d link(s) would be rewritten and %d quote(s) recorded; run again with --write\n",
			len(plan.Rewrites), len(plan.Quotes))
		return 0
	}
	if err := plan.Write(); err != nil {
		fmt.Fprintf(os.Stderr, "srcproof: %v\n", err)
		return 2
	}
	fmt.Fprintf(os.Stderr, "srcproof: rewrote %d link(s) in %s, recorded %d quote(s), wrote %s\n",
		len(plan.Rewrites), article, len(plan.Quotes), plan.LockPath)
	return 0
}

func runDrift(args []string) int {
	named := newClones()
	flags := flag.NewFlagSet("drift", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	flags.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	flags.Var(named, "repo", "local clone of a repository, as owner/name=PATH; repeatable")
	against := flags.String("against", "HEAD", "the ref the pinned quotes are compared with")
	paths, err := parseInterleaved(flags, args)
	if err != nil {
		return 2
	}
	if len(paths) != 1 {
		fmt.Fprint(os.Stderr, "srcproof drift: name exactly one Markdown file\n\n"+usage)
		return 2
	}
	article := paths[0]
	lockPath := pin.LockPath(article)
	file, found, err := pin.Load(lockPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "srcproof: %v\n", err)
		return 2
	}
	if !found {
		fmt.Fprintf(os.Stderr, "srcproof: no %s sits beside %s; nothing was pinned to compare\n", pin.LockName, article)
		return 2
	}
	source, err := os.ReadFile(article)
	if err != nil {
		fmt.Fprintf(os.Stderr, "srcproof: %v\n", err)
		return 2
	}
	clones, err := named.open()
	if err != nil {
		fmt.Fprintf(os.Stderr, "srcproof: %v\n", err)
		return 2
	}
	defer func() {
		for _, clone := range clones {
			clone.Close()
		}
	}()
	report, err := drift.Check(drift.Request{
		Article:  article,
		Source:   string(source),
		Lock:     file,
		LockPath: lockPath,
		Against:  *against,
		Clones:   reposOf(clones),
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "srcproof: %v\n", err)
		return 2
	}
	for _, result := range report.Results {
		fmt.Fprintln(os.Stdout, result.String())
	}
	for _, name := range report.Gone {
		fmt.Fprintln(os.Stdout, name.String())
	}
	if moved := report.Count(drift.Moved); moved > 0 {
		if err := report.Write(); err != nil {
			fmt.Fprintf(os.Stderr, "srcproof: %v\n", err)
			return 2
		}
		fmt.Fprintf(os.Stderr, "srcproof: %d quote(s) moved; wrote %s and left %s as it is\n",
			moved, report.ProposedPath, lockPath)
	}
	if undecided := report.Count(drift.Undecided); undecided > 0 {
		fmt.Fprintf(os.Stderr, "srcproof: %d quote(s) could not be decided\n", undecided)
		return 2
	}
	if gone := report.Count(drift.Changed) + report.Count(drift.Deleted); gone > 0 {
		fmt.Fprintf(os.Stderr, "srcproof: %d quote(s) are not the code they pin at %s\n", gone, *against)
		return 1
	}
	return 0
}

func runRecord(args []string) int {
	named := newClones()
	flags := flag.NewFlagSet("record", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	flags.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	flags.Var(named, "repo", "local clone of a repository, as owner/name=PATH; repeatable")
	url := flags.String("url", "", "the URL the article is published at")
	paths, err := parseInterleaved(flags, args)
	if err != nil {
		return 2
	}
	if len(paths) != 1 {
		fmt.Fprint(os.Stderr, "srcproof record: name exactly one Markdown file\n\n"+usage)
		return 2
	}
	if *url == "" {
		fmt.Fprint(os.Stderr, "srcproof record: name where the article is published as --url URL\n\n"+usage)
		return 2
	}
	article := paths[0]
	clones, err := named.open()
	if err != nil {
		fmt.Fprintf(os.Stderr, "srcproof: %v\n", err)
		return 2
	}
	defer func() {
		for _, clone := range clones {
			clone.Close()
		}
	}()
	// The record states what was checked, so it is built from the checks
	// themselves and written only once every one of them has passed.
	decided, err := checkArticle(article, clones)
	if err != nil {
		fmt.Fprintf(os.Stderr, "srcproof: %v\n", err)
		return 2
	}
	if decided.Undecided > 0 {
		fmt.Fprintf(os.Stderr, "srcproof: %d claim(s) could not be decided; nothing was written\n", decided.Undecided)
		return 2
	}
	if failed := decided.failed(); failed > 0 {
		fmt.Fprintf(os.Stderr, "srcproof: %d claim(s) of %s do not hold; nothing was written\n", failed, article)
		return 1
	}
	rec, err := record.Build(record.Request{
		Article: article,
		Source:  decided.Source,
		URL:     *url,
		Quotes:  decided.Quotes,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "srcproof: %v\n", err)
		return 2
	}
	path := record.Path(article)
	if err := os.WriteFile(path, []byte(rec.Text), 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "srcproof: %v\n", err)
		return 2
	}
	fmt.Fprintf(os.Stderr, "srcproof: wrote %s with %d quote(s) and %d citation(s)\n",
		path, len(rec.Document.IsBasedOn), len(rec.Document.Citation))
	return 0
}

// held signs through the agent: the public key blob names what the signature
// is read under and the private half never leaves the agent.
type held struct {
	conn *agent.Conn
	key  agent.Key
}

func (h held) PublicKey() []byte { return h.key.Blob }

func (h held) Sign(data []byte) ([]byte, error) { return h.conn.Sign(h.key, data) }

func runSign(args []string) int {
	flags := flag.NewFlagSet("sign", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	flags.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	key := flags.String("key", "", "the agent key to sign with, by its SHA256 fingerprint")
	paths, err := parseInterleaved(flags, args)
	if err != nil {
		return 2
	}
	if len(paths) != 1 {
		fmt.Fprint(os.Stderr, "srcproof sign: name exactly one record\n\n"+usage)
		return 2
	}
	// The key is named explicitly: with no fingerprint there is no telling
	// which of the agent's identities a reader is being asked to trust.
	if *key == "" {
		fmt.Fprint(os.Stderr, "srcproof sign: name the key to sign with as --key SHA256:...\n\n"+usage)
		return 2
	}
	if err := agent.CheckFingerprint(*key); err != nil {
		fmt.Fprintf(os.Stderr, "srcproof: %v\n", err)
		return 2
	}
	path := paths[0]
	message, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "srcproof: %v\n", err)
		return 2
	}
	conn, err := agent.Dial()
	if err != nil {
		fmt.Fprintf(os.Stderr, "srcproof: %v\n", err)
		return 2
	}
	defer conn.Close()
	identity, err := conn.Find(*key)
	if err != nil {
		fmt.Fprintf(os.Stderr, "srcproof: %v\n", err)
		return 2
	}
	signature, err := sshsig.Sign(held{conn: conn, key: identity}, message)
	if err != nil {
		fmt.Fprintf(os.Stderr, "srcproof: %v\n", err)
		return 2
	}
	out := path + sshsig.Suffix
	if err := os.WriteFile(out, []byte(signature.Armored), 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "srcproof: %v\n", err)
		return 2
	}
	fmt.Fprintf(os.Stderr, "srcproof: signed %s with %s under %s; wrote %s\n",
		path, identity.Fingerprint, sshsig.Namespace, out)
	return 0
}

func runVerify(args []string) int {
	named := newClones()
	flags := flag.NewFlagSet("verify", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	flags.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	flags.Var(named, "repo", "local clone of a repository, as owner/name=PATH; repeatable")
	signers := flags.String("signers", "", "the allowed_signers file the principal is looked up in")
	principal := flags.String("principal", "", "the principal the signature has to be trusted for")
	recheck := flags.Bool("recheck", false, "build the record again from local clones and require the signed bytes")
	requireSigned := flags.Bool("require-signed-commits", false, "require every pinned commit to be signed by the key that signed the record")
	paths, err := parseInterleaved(flags, args)
	if err != nil {
		return 2
	}
	if len(paths) != 1 {
		fmt.Fprint(os.Stderr, "srcproof verify: name exactly one record\n\n"+usage)
		return 2
	}
	// Both the file and the principal are named: a signature is trusted for
	// someone, and a reader who does not say for whom is not asking anything.
	if *signers == "" || *principal == "" {
		fmt.Fprint(os.Stderr, "srcproof verify: name the allowed_signers file as --signers FILE and the signer as --principal NAME\n\n"+usage)
		return 2
	}
	path := paths[0]
	message, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "srcproof: %v\n", err)
		return 2
	}
	armored, err := os.ReadFile(path + sshsig.Suffix)
	if err != nil {
		fmt.Fprintf(os.Stderr, "srcproof: %v\n", err)
		return 2
	}
	trusted, err := allowed.Load(*signers)
	if err != nil {
		fmt.Fprintf(os.Stderr, "srcproof: %v\n", err)
		return 2
	}
	for _, warning := range trusted.Warnings {
		fmt.Fprintln(os.Stdout, warning.String())
	}
	parsed, err := sshsig.Parse(string(armored))
	if err != nil {
		fmt.Fprintf(os.Stderr, "srcproof: %v\n", err)
		return 1
	}
	if err := parsed.Verify(message); err != nil {
		fmt.Fprintf(os.Stderr, "srcproof: %v\n", err)
		return 1
	}
	entry, err := trusted.Match(*principal, sshsig.Namespace, parsed.PublicKey)
	if err != nil {
		fmt.Fprintf(os.Stderr, "srcproof: %v\n", err)
		return 1
	}
	fmt.Fprintf(os.Stderr, "srcproof: %s is signed under %s with %s, trusted for %q by line %d of %s\n",
		path, sshsig.Namespace, parsed.Fingerprint, *principal, entry.Line, *signers)
	if !*recheck && !*requireSigned {
		return 0
	}
	// Both further questions are asked about the record that was just
	// verified, so the document is read out of the signed bytes: a URL or a
	// commit asked for again would say nothing about what was signed.
	doc, err := record.Parse(string(message))
	if err != nil {
		fmt.Fprintf(os.Stderr, "srcproof: %s: %v\n", path, err)
		return 2
	}
	clones, err := named.open()
	if err != nil {
		fmt.Fprintf(os.Stderr, "srcproof: %v\n", err)
		return 2
	}
	defer func() {
		for _, clone := range clones {
			clone.Close()
		}
	}()
	if *requireSigned {
		if code := requireSignedCommits(doc, parsed.Fingerprint, clones); code != 0 {
			return code
		}
	}
	if *recheck {
		return recheckRecord(path, message, doc.URL, clones)
	}
	return 0
}

// pinnedCommit is one commit a record names, with the repository it is read
// out of.
type pinnedCommit struct {
	Repo string
	SHA  string
}

// pinnedCommits reads every commit the signed record names, both the ones its
// quotes are based on and the ones it only cites, once each and in the order
// the record carries them.
func pinnedCommits(doc record.Document) []pinnedCommit {
	seen := make(map[pinnedCommit]bool)
	var out []pinnedCommit
	add := func(repo, sha string) {
		one := pinnedCommit{Repo: repo, SHA: sha}
		if repo == "" || sha == "" || seen[one] {
			return
		}
		seen[one] = true
		out = append(out, one)
	}
	for _, source := range doc.IsBasedOn {
		add(strings.TrimPrefix(source.CodeRepository, "https://github.com/"), source.Version)
	}
	for _, cited := range doc.Citation {
		for _, link := range links.Extract("citation", cited.URL+"\n") {
			if link.Pinned() {
				add(link.Owner+"/"+link.Name, link.Ref)
			}
		}
	}
	return out
}

// requireSignedCommits decides every commit the record pins against the key
// that signed the record: the commit object is read out of a named clone, the
// gpgsig header is taken off and the signature under the namespace git has to
// be made by that key. An unsigned commit, a PGP signature and a signature by
// another key are refusals naming the commit, never a pass; a commit no clone
// holds is undecided.
func requireSignedCommits(doc record.Document, fingerprint string, clones map[string]*gitrepo.Repo) int {
	signed, refused, undecided := 0, 0, 0
	for _, commit := range pinnedCommits(doc) {
		clone, named := clones[strings.ToLower(commit.Repo)]
		if !named {
			fmt.Fprintf(os.Stderr, "srcproof: cannot decide commit %s: no clone of %s was named with --repo\n", commit.SHA, commit.Repo)
			undecided++
			continue
		}
		object, err := clone.CommitObject(commit.SHA)
		if err != nil {
			fmt.Fprintf(os.Stderr, "srcproof: cannot decide: %v\n", err)
			undecided++
			continue
		}
		if err := commitsig.Check(commit.SHA, object, fingerprint); err != nil {
			fmt.Fprintf(os.Stderr, "srcproof: %v\n", err)
			refused++
			continue
		}
		signed++
	}
	if undecided > 0 {
		fmt.Fprintf(os.Stderr, "srcproof: %d pinned commit(s) could not be decided\n", undecided)
		return 2
	}
	if refused > 0 {
		fmt.Fprintf(os.Stderr, "srcproof: %d pinned commit(s) are not signed with %s\n", refused, fingerprint)
		return 1
	}
	fmt.Fprintf(os.Stderr, "srcproof: %d pinned commit(s) are signed under %s with %s\n",
		signed, sshsig.GitNamespace, fingerprint)
	return 0
}

// recheckRecord builds the record of the article again and requires it to be
// the bytes the signature was made over: a signature says who wrote a record,
// and the rebuild says the record is still what the article and the code it
// pins make.
func recheckRecord(path string, signed []byte, url string, clones map[string]*gitrepo.Repo) int {
	article := strings.TrimSuffix(path, record.Suffix)
	if article == path {
		fmt.Fprintf(os.Stderr, "srcproof: %s does not end in %s, so the article it records cannot be named\n", path, record.Suffix)
		return 2
	}
	decided, err := checkArticle(article, clones)
	if err != nil {
		fmt.Fprintf(os.Stderr, "srcproof: %v\n", err)
		return 2
	}
	if decided.Undecided > 0 {
		fmt.Fprintf(os.Stderr, "srcproof: %d claim(s) of %s could not be decided; the record was not rebuilt\n", decided.Undecided, article)
		return 2
	}
	if failed := decided.failed(); failed > 0 {
		fmt.Fprintf(os.Stderr, "srcproof: %d claim(s) of %s do not hold, so the signed record is not what it says now\n", failed, article)
		return 1
	}
	rebuilt, err := record.Build(record.Request{
		Article: article,
		Source:  decided.Source,
		URL:     url,
		Quotes:  decided.Quotes,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "srcproof: %v\n", err)
		return 2
	}
	if rebuilt.Text != string(signed) {
		fmt.Fprintf(os.Stderr, "srcproof: the record built from %s is not the bytes that were signed; the signature covers %s as it was, not as it is now\n", article, path)
		return 1
	}
	fmt.Fprintf(os.Stderr, "srcproof: the record built from %s again is the bytes that were signed\n", article)
	return 0
}

func runKeys(args []string) int {
	if len(args) == 0 || args[0] != "fetch" {
		fmt.Fprint(os.Stderr, "srcproof keys: the only command is fetch\n\n"+usage)
		return 2
	}
	flags := flag.NewFlagSet("keys fetch", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	flags.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	out := flags.String("o", "", "the allowed_signers file the lines are written to")
	operands, err := parseInterleaved(flags, args[1:])
	if err != nil {
		return 2
	}
	if len(operands) != 1 {
		fmt.Fprint(os.Stderr, "srcproof keys fetch: name exactly one GitHub login\n\n"+usage)
		return 2
	}
	if *out == "" {
		fmt.Fprint(os.Stderr, "srcproof keys fetch: name the file to write as -o FILE\n\n"+usage)
		return 2
	}
	user := operands[0]
	result, err := keys.Fetch(keys.Request{User: user})
	// A refused next page means the list was cut short, and replacing the file
	// with part of a list would silently drop keys it already trusts.
	if result.Refused != "" {
		fmt.Fprintf(os.Stderr, "srcproof: %v; the keys of %s were not all read, so %s was not written\n", err, user, *out)
		return 2
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "srcproof: %v\n", err)
		return 2
	}
	// An account with no ed25519 signing key cannot be trusted with an article
	// signature, and an empty file would say it was.
	if len(result.Lines) == 0 {
		fmt.Fprintf(os.Stderr, "srcproof: %s publishes no %s signing key, and the %d key(s) of another type say nothing about what it signs; %s was not written\n",
			user, sshsig.KeyType, result.Skipped, *out)
		return 1
	}
	if err := keys.Write(*out, result.Lines); err != nil {
		fmt.Fprintf(os.Stderr, "srcproof: %v\n", err)
		return 2
	}
	fmt.Fprintf(os.Stderr, "srcproof: wrote %d line(s) to %s from the %d signing key(s) %s publishes, skipping %d of another type\n",
		len(result.Lines), *out, result.Listed, user, result.Skipped)
	return 0
}

// parseInterleaved reads flags written after the file name too, so
// "pin FILE --repo owner/name=PATH" works the way it is documented.
func parseInterleaved(flags *flag.FlagSet, args []string) ([]string, error) {
	var operands []string
	for {
		if err := flags.Parse(args); err != nil {
			return nil, err
		}
		args = flags.Args()
		if len(args) == 0 {
			return operands, nil
		}
		operands = append(operands, args[0])
		args = args[1:]
	}
}

func isSet(flags *flag.FlagSet, name string) bool {
	set := false
	flags.Visit(func(f *flag.Flag) {
		if f.Name == name {
			set = true
		}
	})
	return set
}

// clones collects the --repo flags: one local clone per owner/name.
type clones struct {
	paths map[string]string
	given []string
}

func newClones() *clones {
	return &clones{paths: make(map[string]string)}
}

func (c *clones) String() string { return strings.Join(c.given, ",") }

func (c *clones) Set(value string) error {
	spec, path, ok := strings.Cut(value, "=")
	if !ok {
		return fmt.Errorf("%q is not owner/name=PATH", value)
	}
	owner, name, ok := strings.Cut(spec, "/")
	if !ok || owner == "" || name == "" || strings.Contains(name, "/") {
		return fmt.Errorf("%q does not name a repository as owner/name", spec)
	}
	if path == "" {
		return fmt.Errorf("%q names no directory for %s", value, spec)
	}
	key := strings.ToLower(spec)
	if _, taken := c.paths[key]; taken {
		return fmt.Errorf("repository %s is named more than once", spec)
	}
	c.paths[key] = path
	c.given = append(c.given, spec+"="+path)
	return nil
}

func (c *clones) open() (map[string]*gitrepo.Repo, error) {
	opened := make(map[string]*gitrepo.Repo, len(c.paths))
	for key, path := range c.paths {
		repo, err := gitrepo.Open(path)
		if err != nil {
			for _, done := range opened {
				done.Close()
			}
			return nil, err
		}
		opened[key] = repo
	}
	return opened, nil
}
