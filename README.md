# srcproof

A lockfile and gate for prose that cites code. A link into a repository is only
worth reading if it points at code that cannot move underneath it, so srcproof
requires every repository link in Markdown to name a commit, and every quoted
block to be the code that commit holds.

`check` enforces the pin. Every `github.com` blob, tree or commit link, and
every `raw.githubusercontent.com` link, must name a ref that is exactly 40
lowercase hex characters. A branch name, a tag, an abbreviated sha and an
uppercase sha are each refused with their own message and a `file:line`.
`pin` is how a branch link becomes a pinned one, `drift` is how a pinned
article is read against newer code, `record` is how a checked article publishes
what it pins, `sign` signs that record with a key an `ssh-agent` holds,
`verify` decides that signature offline against an `allowed_signers` file, and
`keys fetch` builds that file from the signing keys a GitHub account
publishes.

## Scope

srcproof is for documentation and articles that quote code, from any source. It
does not ask who or what wrote the text; it asks whether what the text says
about the code holds at the commits it pins. The answer is one of three exit
codes: 0 pass, 1 a claim failed or is stale, 2 cannot decide. What each command
means by them is under [Exit codes](#exit-codes), and what is left out on
purpose is under [Non-goals](#non-goals).

## Usage

```
go build -o dist/srcproof ./cmd/srcproof
dist/srcproof check README.md docs/design.md
```

## What is refused

| Ref in the link | Verdict |
| --- | --- |
| `main`, `v1.4.0`, `refs/heads/main` | branch or tag name |
| `0123456` | abbreviated sha |
| `0123456789ABCDEF...01234567` | uppercase sha |
| `0123456789abcdef...01234567` | accepted, `#L10-L20` and other fragments included |

Inline links, autolinks and bare URLs are all read. Links inside fenced code
blocks and code spans are left alone, so documentation can still show the form
it is warning against.

## Reading a local clone

A pinned link is only checked against real objects when the repository it names
is given as a local clone:

```
dist/srcproof check --repo polycratia/srcproof=. README.md
```

`--repo owner/name=PATH` may be repeated. Objects are read by running the git
binary with replace refs off and with no system or user configuration, and a
commit reaches git only after it is known to be 40 lowercase hex characters.
Symlink and submodule entries are refused rather than quoted.

A commit the clone does not have is never a pass: `check` says it cannot decide
and exits 2, with a different message when the clone is shallow and its history
was truncated.

## Pinning a branch link

`pin` resolves the branch and tag links of one article, records what it
resolved, and records the quotes of the article:

```
dist/srcproof pin docs/article.md --repo polycratia/srcproof=.
dist/srcproof pin docs/article.md --repo polycratia/srcproof=. --write
```

Without `--write` nothing is touched: the link rewrites and the lock lines are
printed and that is all. With `--write` every resolved link is rewritten to its
40-hex commit and `srcproof.lock` is written beside the article.

Each ref is resolved with `git rev-parse --verify --end-of-options REF^{commit}`
in the named clone. A ref with slashes makes `blob/feature/x/path` ambiguous,
so the longest prefix that exists as a ref wins: with a branch `feature/x`, the
link `blob/feature/x/go.mod` records `feature/x` and not `feature`. A name that
is both a branch and a tag is refused instead of guessed, because a reader
following the other ref would arrive at a different commit; name it as
`refs/heads/x` or `refs/tags/x`. A ref that is nowhere in the clone, and a link
whose repository was not named with `--repo`, are reported and nothing is
written.

## Quoting code

A fenced code block is a quote when the paragraph directly before or after it
holds a permalink with a line range, `#L10` or `#L10-L20`. `pin` records one
directive per quote, `quote ARTICLE SHA256 REPO COMMIT PATH START-END`, where
the sha256 is taken over the block after normalization. Quotes are read out of
the pinned article, so a block anchored by a branch link is recorded at the
commit that link was just resolved to.

`check` slices those lines out of the blob at that commit and compares them
byte for byte, after only the normalizations the `normalize` line names. The
range has to hold exactly as many lines as the block, so a widened range fails
instead of matching loosely, and an elision such as `// ...` fails until the
quote is split into two blocks with a permalink each.

A block that hashes to no record in the lock was edited since it was pinned and
is reported as such; a looser match is never looked for. A block with no
permalink beside it is listed as unanchored and is neither checked nor claimed,
and a permalink inside a code block anchors nothing.

Quotes are compared where `srcproof.lock` sits beside the article and the
repository is named with `--repo`. A commit the clone does not have is
undecided, never a pass.

## Names in code spans

A code span that is shaped like a Go name — it holds a dot, an underscore, a
capital letter or a trailing `()` — has to exist in the Go code of a commit the
article pins. The symbol table is built with `go/parser` from every `.go` file
outside `vendor/` and `testdata/`: package names, top-level funcs, types,
consts and vars, methods as `Type.Method` and struct fields as `Type.Field`. A
generic receiver is read under its own name, so a method on `Stack[T]` is
`Stack.Push`, and a name is recorded both on its own and under its package, so
both `Header` and `lock.Header` are found.

A code span shaped like a repository path is looked up in the tree instead and
has to be a file or a directory at one of those commits.

```
dist/srcproof check --repo polycratia/srcproof=. docs/article.md
```

Names are searched in the union of every commit the article pins, so prose that
pins two commits may name what either of them holds. Go predeclared names pass,
and so does a word on an `allow` line of the lock. A name that is nowhere is
reported with up to three nearest existing names by edit distance, so a renamed
function points at what it was renamed to. A qualifier that is a package
imported from outside the repository is listed as `external, not checked`:
nothing in the clone decides it. If a `.go` file did not parse and a name is
not in what was read, the name is undecided and the exit code is 2, never 1.

Spans inside a fenced code block are left alone, the same way links are. Without
a clone for the repository nothing is read and nothing is reported: a code span
is prose until there is something to check it against.

## Drift against another commit

`check` asks whether an article is still true at the commit it pins. `drift`
asks the next question: what has the code done since. It compares the quotes
`srcproof.lock` records for one article against another commit, `HEAD` by
default:

```
dist/srcproof drift docs/article.md --repo polycratia/srcproof=.
dist/srcproof drift docs/article.md --against v1.4.0 --repo polycratia/srcproof=.
```

Every recorded quote falls in one class:

| Class | What it means |
| --- | --- |
| unchanged | the blob at the path is the same object, or those lines still read the same |
| moved | the bytes are found exactly once somewhere else |
| changed | the path is still there, but the bytes are missing or at more than one place |
| deleted | the path is gone and nothing matches |

The search for bytes that moved goes in one order: the shifted lines of the
same file, then the rename target `git diff -M --name-status -z` names, then the
files added between the two commits. It is bounded to 200 blobs or 8 MiB read
through `git cat-file --batch`, and a search that stopped at the bound says so
instead of claiming the bytes are gone. Bytes found at more than one place are
`changed` and never moved: no one range is the quote, so none is proposed.

Moved quotes are written to `srcproof.lock.proposed` beside the lock, each with
its new commit, path and line range, and with the records of every other
article carried over as they are. `srcproof.lock` itself is never opened for
writing: what moved is offered, not applied. Read the proposal, then put it in
place yourself or run `pin --write` again.

Code spans that name something in the Go code at the pinned commit and nothing
at the commit the comparison is made against are listed with the commit they
are missing from.

## The JSON-LD record

`record` writes what an article has been checked to claim, as
`FILE.srcproof.jsonld` beside it: a schema.org `TechArticle` in JSON-LD.

```
dist/srcproof record docs/article.md --url https://example.com/article --repo polycratia/srcproof=.
```

`identifier` is the sha256 of the article bytes. `isBasedOn` holds one
`SoftwareSourceCode` per checked quote, with `codeRepository`, `version` set to
the commit, `url` set to the permalink with its line range, and `identifier`
set to the sha256 of the quote. `citation` holds the pinned links the article
does not quote. Every digest rides on a `PropertyValue` with `propertyID`
`sha256`, because schema.org puts the `sha256` property on `MediaObject` and
these digests are of an article and of a quoted block.

The document is built from structs, carries no timestamp, and has its arrays
sorted by repository, commit, path and start line; HTML escaping is off, the
indent is two spaces and there is one trailing newline. The same inputs write
the same bytes, so a published record can be compared with a freshly built one.

The record is written only after the checks `check` makes pass: a link that
names no commit, a block that is not the code it pins, or a code span that
names nothing leaves nothing written. An article that quotes nothing and pins
nothing is refused too, because there is no claim to record.

## Signing a record

`sign` signs a record with a key a running `ssh-agent` holds, named by its
SHA256 fingerprint:

```
ssh-add -l
dist/srcproof sign docs/article.md.srcproof.jsonld --key SHA256:0123456789abcdefghijklmnopqrstuvwxyzABCDEFG
```

The armored signature is written as `FILE.srcproof.jsonld.sig` beside the
record, in the form `ssh-keygen -Y sign` writes, so the tool it is meant for
reads it back:

```
ssh-keygen -Y check-novalidate -n srcproof-article-v1 \
  -s docs/article.md.srcproof.jsonld.sig < docs/article.md.srcproof.jsonld
```

The key stays in the agent: `srcproof` asks the socket `SSH_AUTH_SOCK` names
for its identities and then asks it to sign, and no private key file is ever
opened and no passphrase ever read. `--key` is required and takes nothing but a
fingerprint — `SHA256:` and 43 base64 characters — so a comment or a file name
is never taken for the name of a key. A fingerprint the agent does not hold is
refused with the fingerprints it does hold, and a key that is not
`ssh-ed25519` is refused with the type it is.

What the key signs is the preamble of OpenSSH's `PROTOCOL.sshsig` — the
`SSHSIG` magic, the namespace, an empty reserved field and the sha512 of the
record — never the record bytes themselves. The namespace is fixed to
`srcproof-article-v1`, so a signature made here is worth nothing elsewhere and
one made elsewhere is worth nothing here. ed25519 is deterministic and nothing
in the blob carries a timestamp or a nonce, so signing the same record twice
writes the same bytes.

## What a signature means

A signature on a record is one statement and no more:

> published by the holder of this key; code claims check against these commits

The first half is what `verify` decides: the key signed these record bytes, and
the `allowed_signers` file trusts the principal with that key. The second half
is what the record names, commit by commit, and a reader does not have to take
it on trust: `verify --recheck` makes the checks again.

It never asserts who wrote the text. The holder of the key may have written the
article, edited it, commissioned it or generated it, and the signature reads
the same in every case. Nor does it say that the prose around the code is
right, only that the quotes, links and names in it were checked.

## Verifying a record

`verify` reads the signature beside a record and decides it offline:

```
dist/srcproof verify docs/article.md.srcproof.jsonld \
  --signers ~/.ssh/allowed_signers --principal hey@polycratia.com
```

The signature is checked in this process with `crypto/ed25519`: nothing is
fetched, no key is looked up anywhere but in the file `--signers` names, and no
agent is needed. The key has to be `ssh-ed25519` — an RSA or an ECDSA key is
refused with the type it is — the hash has to be `sha256` or `sha512`, and the
namespace has to be `srcproof-article-v1`. A signature made under `git` or
under `file` is refused by name, so a commit signature cannot be replayed as an
article signature.

`--principal` is matched exactly against the principals of each
`allowed_signers` line, and `namespaces="..."` on a line is honoured: a line
that allows only `git` does not trust an article signature. A line that says
more than can be honoured is never half-trusted — `cert-authority`,
`valid-after`, `valid-before`, an option this tool does not know and a wildcard
principal each turn the line into a warning with its `file:line` and nothing
else. The principal named with a key is told apart from the principal named
with another key, and the fingerprints it is named with are printed.

`--recheck` asks the next question: are the signed bytes still the record the
article makes?

```
dist/srcproof verify docs/article.md.srcproof.jsonld \
  --signers ~/.ssh/allowed_signers --principal hey@polycratia.com \
  --recheck --repo polycratia/srcproof=.
```

It runs the checks `check` makes against the named clones, builds the record of
the article again with the `url` the signed record carries, and requires it to
equal the signed bytes. Because the record carries no timestamp and its arrays
are sorted, the rebuild is the same bytes whenever the article and the code it
pins are the same; anything else and the signature covers a record that is no
longer true.

## Requiring the pinned commits to be signed too

A signature says who published a record. `--require-signed-commits` asks
whether the code it pins was signed by that same key:

```
dist/srcproof verify docs/article.md.srcproof.jsonld \
  --signers ~/.ssh/allowed_signers --principal hey@polycratia.com \
  --require-signed-commits --repo polycratia/srcproof=.
```

Every commit the signed record names — the commit each `isBasedOn` quote was
taken at and the commit each `citation` link pins — is read once out of a named
clone with `git cat-file commit`. Its `gpgsig` header is taken off with the
continuation lines that belong to it, the remaining headers and the message are
put back together, and those bytes are the payload git signed. The signature
out of the header then has to be an SSH signature made under the namespace
`git` by the key that signed the record, compared by SHA256 fingerprint.

An unsigned commit, a commit signed with PGP and a commit signed with another
key are each an error naming the commit, never a pass. A commit that is in no
clone named with `--repo` is undecided rather than refused: nothing was read,
so nothing can be said about it. Without the flag the pinned commits are not
inspected at all, which is what makes the question opt-in and the answer
fail-closed.

## Fetching the keys an account signs with

`verify` needs an `allowed_signers` file. `keys fetch` writes one from the keys
a GitHub account publishes for signing:

```
dist/srcproof keys fetch octocat -o ~/.ssh/allowed_signers
```

Every key becomes one line, `USER namespaces="srcproof-article-v1`
`ssh-ed25519 KEY`, sorted and deduplicated, so the file trusts the account for
article signatures and for nothing else. The keys are read from
`https://api.github.com/users/USER/ssh_signing_keys` with `per_page=100`, and
every `rel="next"` page is followed as long as it stays on the host the fetch
started on.

The signing keys are the only ones read. `github.com/USER.keys` is never asked
for: it lists the keys that authenticate an ssh session, and an authentication
key says nothing about what an account signs with. A key of another type is
counted and skipped, so only `ssh-ed25519` reaches the file, and the login is
checked before any URL is built — 1 to 39 letters, digits and inner hyphens and
nothing else.

An answer that is not 200 is an error that names the status, with an exhausted
rate limit named as that, and `FILE` is left exactly as it was. What is written
goes to a temporary file in the same directory and is renamed over the target,
so the file is either replaced whole or untouched, never half-written.

## The lock file

`srcproof.lock` is format v1: the header, a `normalize` line, then sorted
one-line directives.

```
srcproof-lock v1
normalize trailing-space
allow article.md ctsafe
link article.md polycratia/srcproof 0123456789abcdef0123456789abcdef01234567 feature/x
quote article.md 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef polycratia/srcproof 0123456789abcdef0123456789abcdef01234567 internal/lock/lock.go 10-20
```

Normalization is `trailing-space` on its own by default; `--tabs N` adds
`tabs=N` for an N between 1 and 16, and an existing lock keeps the
normalization it was written with unless `--tabs` says otherwise. The parser
refuses an unknown directive, a duplicate key, hex of the wrong length and
lines out of order, so `format(parse(x)) == x` for every file it accepts.
Records of other articles are carried over as they are.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | pass: every link names a commit, every quote is the code it pins, and every code span names something there |
| 1 | a claim failed or is stale: a link does not name a full commit, a quote is not that code or no longer is, or a code span names nothing |
| 2 | cannot decide: a commit, a clone or a file that is needed is missing, or the command was used wrongly |

`pin` uses the same codes: 0 when every link resolved and every quote was
recorded, whether or not it was asked to write, and 2 when a ref could not be
resolved or a quote could not be recorded.

`drift` exits 1 when any quote changed or was deleted, and 2 when a commit is
not in the clone or no repository was named for it. A quote that only moved is
not a failure: the proposal is written and the exit code stays 0.

`record` uses the codes of the checks it makes first, and exits 2 when the
article has no claim to record or no `--url` was given.

`sign` exits 2 when no `--key` was given, when what was given is not a SHA256
fingerprint, when no agent is reachable, and when the agent holds no such key
or holds it under another key type.

`verify` exits 1 when the armor or the blob is not a signature, when the
signature does not verify over the record, when it was made under another
namespace or with another key type, when no `allowed_signers` line trusts the
principal with that key, when `--recheck` builds other bytes, and when
`--require-signed-commits` finds a pinned commit that carries no signature, a
PGP signature or a signature by another key. It exits 2 when the record or the
signature cannot be read, when `--signers` or `--principal` is missing, when a
recheck could not be decided, and when a pinned commit is in no clone that was
named with `--repo`.

`keys fetch` exits 1 when the account publishes no `ssh-ed25519` signing key,
and 2 when no `-o` was given, when what was named is not a GitHub login, when
the API answered anything but 200, and when the file could not be written. In
every one of those the file it was told to write is left as it was.

## Non-goals

- **Identifiers outside Go.** Names in code spans are looked up in Go code and
  nowhere else. A quoted block may be in any language, because it is compared
  as bytes.
- **SSH certificates.** A record is signed and verified with a plain
  `ssh-ed25519` key, and a `cert-authority` line is skipped with a warning.
- **Private key files.** Signing goes through `ssh-agent`; there is no option
  that takes the path of a private key.
- **Network access during verify.** `verify` reads the record, its signature,
  the `allowed_signers` file and, when asked to, the article and local clones.
  `keys fetch` is a separate command so that fetching keys is never part of
  deciding a signature.

## Prior art

srcproof builds on ideas that other tools had first:

- **docpin** pins line ranges by hash, so a document notices when the lines it
  refers to are no longer the same.
- **embedmd** embeds files into Markdown, so a listing comes from the code
  instead of from a copy made by hand.
- **up2code** checks the listings of a document against the code on GitHub.
- **Docverity** checks that the symbols a document names exist.

What srcproof adds:

- **Commit pinning.** Every repository link has to name a full commit, and
  quotes and names are both decided at the commits the article pins.
- **Drift classes that separate moved from changed.** Code that only moved gets
  a proposed new pin and is not a failure; code that changed is.
- **A deterministic JSON-LD record** of what was checked, which anyone with the
  article and the clones can rebuild to the same bytes.
- **An SSHSIG signature** over that record, which `ssh-keygen` verifies without
  srcproof installed.

## Development

```
make test
```

The tests for `internal/gitrepo` build throwaway clones with the git binary and
skip when git is unavailable. The tests for `internal/pin`, `internal/quote`,
`internal/ident`, `internal/drift` and `internal/record` resolve refs and read
trees and blobs through stand-ins and need no git; the drift stand-in counts the
blobs it was asked for, so the search bound is covered too, and the record test
builds the document twice and from reordered claims and compares the bytes. The
tests for `internal/agent` run an agent of their own on a unix socket in the
test directory, holding one generated ed25519 key and one key of another type,
and read the armored signature back with `ssh-keygen -Y check-novalidate` when
`ssh-keygen` is on `PATH`. The tests for `internal/sshsig` build signature
blobs by hand, so a namespace and a hash the package refuses can still be
presented to it, and check both directions of the interop — a signature
`ssh-keygen -Y sign` made verifies here, and `ssh-keygen -Y verify` accepts one
made here — skipping when `ssh-keygen` is not installed. The tests for
`internal/commitsig` split commit objects written by hand, and build real
commits in a clone under `gpg.format=ssh` with a throwaway key generated in the
test directory — one signed commit, one unsigned commit and one signed by a
second key — skipping when git or `ssh-keygen` is unavailable. The tests for
`internal/keys` answer from an `httptest` server instead of the network: two
pages that the pagination has to follow, one of them carrying an RSA key that
has to be skipped, and a 403 with the rate limit at zero that has to leave an
existing file as it was.

---

Made by [polycratia](https://polycratia.com).
