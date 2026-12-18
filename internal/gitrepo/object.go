package gitrepo

import "fmt"

// CommitObject is the bytes of a commit object as git stores them: every
// header with its continuation lines and the message under them. A signature
// rides in one of those headers, so it is read out of the object itself and
// not out of what git prints about it.
func (r *Repo) CommitObject(commit string) ([]byte, error) {
	if !objectName.MatchString(commit) {
		return nil, fmt.Errorf("%q: %w", commit, ErrObjectName)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	object, found, err := r.read(commit)
	if err != nil {
		return nil, err
	}
	if !found || object.typ != "commit" {
		return nil, &MissingHistoryError{Commit: commit, Dir: r.dir, Shallow: r.isShallow()}
	}
	return object.data, nil
}
