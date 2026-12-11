package approval

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"unicode/utf8"

	"github.com/nikicat/secrets-dispatcher/internal/texttmpl"
)

const RequestTypeGPGSign RequestType = "gpg_sign"

// The kind of git object that a gpg_sign request signs. git hands commits,
// annotated tags and push certificates to the same gpg.program, so the signed
// bytes are not always a commit (ADR 0008).
type GPGSignKind string

const (
	GPGSignCommit GPGSignKind = "commit"
	GPGSignTag    GPGSignKind = "tag"
	GPGSignPush   GPGSignKind = "push"
)

// The key that git names for gpg's -u option.
type GPGKeyID string

// The hex hash that names a git object.
type ObjectHash string

// Returns s as an object hash, or false when s is not a SHA-1 or SHA-256
// hash in lowercase hex.
func ParseObjectHash(s string) (ObjectHash, bool) {
	_, err := hex.DecodeString(s)
	ok := err == nil && (len(s) == 40 || len(s) == 64) && s == strings.ToLower(s)
	return ObjectHash(s), ok
}

type TagName string

// A git remote as a pushee header spells it, such as git@host:repo.git.
type RemoteURL string

// What a signed object's bytes say about it: a SignedCommit, a SignedTag or a
// SignedPush (ADR 0008). No other package can add a kind.
type SignedPayload interface {
	Kind() GPGSignKind
	// Returns the first line of the message, which git calls the subject. A
	// push certificate's subject lists the refs that the push updates.
	Subject() string
	toWire(*gpgSignInfoWire)
	// Returns the operation of signing the object, such as gpg.sign.commit
	// (ADR 0024).
	operation() OperationName
	// Returns the values that the operation's templates read.
	textValues() texttmpl.Values
	// Returns the object with the change staged in the working tree, which only
	// a commit keeps. Errors when a commit's staged change cannot be listed.
	withStaged(staged Staged) (SignedPayload, error)
}

type SignedCommit struct {
	Message   string
	Author    string
	Committer string
	// The first parent. A merge commit has more.
	ParentHash ObjectHash
	// The change staged in the working tree. The signed bytes do not hold it
	// (ADR 0008).
	Staged StagedChange
}

type SignedTag struct {
	Message string
	Tagger  string
	Name    TagName
	// The object that the tag points at.
	Target ObjectHash
}

type SignedPush struct {
	Pusher string
	// The URL that the push certificate pushes to.
	Pushee RemoteURL
	// One "old new ref" line per ref that the push updates.
	RefUpdates string
}

func (SignedCommit) Kind() GPGSignKind { return GPGSignCommit }
func (SignedTag) Kind() GPGSignKind    { return GPGSignTag }
func (SignedPush) Kind() GPGSignKind   { return GPGSignPush }

func (SignedCommit) operation() OperationName { return OperationGPGSignCommit }
func (SignedTag) operation() OperationName    { return OperationGPGSignTag }
func (SignedPush) operation() OperationName   { return OperationGPGSignPush }

func (c SignedCommit) Subject() string { return firstLine(c.Message) }
func (t SignedTag) Subject() string    { return firstLine(t.Message) }

func (p SignedPush) Subject() string {
	var refs []string
	for update := range strings.Lines(p.RefUpdates) {
		if fields := strings.Fields(update); len(fields) > 0 {
			refs = append(refs, fields[len(fields)-1])
		}
	}
	return strings.Join(refs, ", ")
}

func firstLine(text string) string {
	line, _, _ := strings.Cut(text, "\n")
	return line
}

// The wire form keeps its commit names for every kind: commit_msg holds a tag's
// message or a push's ref updates, and author its tagger or pusher.
func (c SignedCommit) toWire(w *gpgSignInfoWire) {
	w.CommitMsg, w.Author, w.Committer, w.ParentHash = c.Message, c.Author, c.Committer, c.ParentHash
	w.ChangedFiles, w.Insertions, w.Deletions = c.Staged.Files, c.Staged.Stat.Insertions, c.Staged.Stat.Deletions
}

func (t SignedTag) toWire(w *gpgSignInfoWire) {
	w.CommitMsg, w.Author, w.TagName, w.Target = t.Message, t.Tagger, t.Name, t.Target
}

func (p SignedPush) toWire(w *gpgSignInfoWire) {
	w.CommitMsg, w.Author, w.Pushee = p.RefUpdates, p.Pusher, p.Pushee
}

func (c SignedCommit) withStaged(staged Staged) (SignedPayload, error) {
	change, err := staged.Staged()
	if err != nil {
		return nil, fmt.Errorf("list the staged change: %w", err)
	}
	c.Staged = change
	return c, nil
}

func (t SignedTag) withStaged(Staged) (SignedPayload, error)  { return t, nil }
func (p SignedPush) withStaged(Staged) (SignedPayload, error) { return p, nil }

// The name of a repository's top-level directory, as the gpg thin client
// reports it (ADR 0008).
type RepoName string

// A path relative to a repository's top level, as git lists staged files.
type RepoPath string

// Reads the change staged in the working tree.
type Staged interface {
	Staged() (StagedChange, error)
}

// The change staged in a working tree, as git diff --cached --numstat lists it.
type StagedChange struct {
	// Relative to the working tree's top level.
	Files []RepoPath
	Stat  DiffStat
}

// A change that is already read.
func (c StagedChange) Staged() (StagedChange, error) { return c, nil }

// The lines that a change adds and removes. A binary file counts none.
type DiffStat struct{ Insertions, Deletions int }

var _ Payload = (*GPGSignInfo)(nil)

// RepoName describes the working tree, not the signed object (ADR 0008).
type GPGSignInfo struct {
	RepoName RepoName
	KeyID    GPGKeyID
	object   SignedObject
	signed   SignedPayload
}

// Returns the bytes that gpg signs.
func (i *GPGSignInfo) SignedObject() SignedObject { return i.object }

// Returns what SignedObject says.
func (i *GPGSignInfo) Signed() SignedPayload { return i.signed }

// Returns the sign info of the given object, with the display fields read from
// its bytes. Only a commit gets the staged change. Errors as SignedObject.Parse
// does, and when a commit's staged change cannot be listed.
func NewGPGSignInfo(object SignedObject, repo RepoName, key GPGKeyID, staged Staged) (*GPGSignInfo, error) {
	signed, err := object.Parse()
	if err != nil {
		return nil, err
	}
	if signed, err = signed.withStaged(staged); err != nil {
		return nil, err
	}
	return &GPGSignInfo{RepoName: repo, KeyID: key, object: object, signed: signed}, nil
}

// The JSON form of GPGSignInfo. Its display keys keep their commit names for
// every kind.
type gpgSignInfoWire struct {
	RepoName     RepoName    `json:"repo_name"`
	Kind         GPGSignKind `json:"kind"`
	CommitMsg    string      `json:"commit_msg"`
	Author       string      `json:"author"`
	Committer    string      `json:"committer"`
	KeyID        GPGKeyID    `json:"key_id"`
	ChangedFiles []RepoPath  `json:"changed_files,omitempty"`
	Insertions   int         `json:"insertions,omitempty"`
	Deletions    int         `json:"deletions,omitempty"`
	ParentHash   ObjectHash  `json:"parent_hash,omitempty"`
	TagName      TagName     `json:"tag_name,omitempty"`
	Target       ObjectHash  `json:"target,omitempty"`
	Pushee       RemoteURL   `json:"pushee,omitempty"`
	CommitObject string      `json:"commit_object,omitempty"`
}

// Errors when SignedObject is not valid UTF-8, since commit_object is a JSON
// string and cannot carry such bytes unchanged.
func (i GPGSignInfo) MarshalJSON() ([]byte, error) {
	if !utf8.Valid(i.object) {
		return nil, errors.New("gpg sign info: the object to sign is not valid UTF-8, and the daemon API carries it as a JSON string")
	}
	w := gpgSignInfoWire{
		RepoName:     i.RepoName,
		Kind:         i.signed.Kind(),
		KeyID:        i.KeyID,
		CommitObject: string(i.object),
	}
	i.signed.toWire(&w)
	return json.Marshal(w)
}

// Reads the display fields from commit_object, not from the client's copies, so
// the prompt shows what the daemon signs (ADR 0008). Errors when commit_object
// is missing, or as NewGPGSignInfo does.
func (i *GPGSignInfo) UnmarshalJSON(data []byte) error {
	var w gpgSignInfoWire
	if err := json.Unmarshal(data, &w); err != nil {
		return err
	}
	if w.CommitObject == "" {
		return errors.New("gpg sign info: commit_object is required")
	}
	info, err := NewGPGSignInfo(SignedObject(w.CommitObject), w.RepoName, w.KeyID, StagedChange{w.ChangedFiles, DiffStat{w.Insertions, w.Deletions}})
	if err != nil {
		return fmt.Errorf("gpg sign info: %w", err)
	}
	*i = *info
	return nil
}

func (*GPGSignInfo) Type() RequestType { return RequestTypeGPGSign }

func (*GPGSignInfo) shown() ShownFields { return nil }

func (i *GPGSignInfo) Operation() OperationName { return i.signed.operation() }

// Returns the repository.
func (i *GPGSignInfo) Params() Params {
	return Params{{Name: ParamRepo, Values: []string{string(i.RepoName)}}}
}

// A gpg_sign request: the object to sign and the sender that asks.
type GPGSignRequest struct {
	Sign   *GPGSignInfo
	Sender SenderInfo
}

// Returns the request as the Manager takes it.
func (r GPGSignRequest) Info() RequestInfo {
	return RequestInfo{SenderInfo: r.Sender, Payload: r.Sign}
}

// Returns the log attributes that name the request's repo, invoker and
// subject, as a group that log handlers inline.
func (r GPGSignRequest) LogAttrs() slog.Attr {
	pid, _ := r.Sender.DisplayPID()
	return slog.GroupAttrs("",
		slog.String("repo", string(r.Sign.RepoName)),
		slog.String("process", string(r.Sender.InvokerName())),
		slog.Uint64("pid", uint64(pid)),
		slog.String("commit", r.Sign.Signed().Subject()),
	)
}
