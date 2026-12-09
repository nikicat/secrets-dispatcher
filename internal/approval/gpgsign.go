package approval

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"
	"unicode/utf8"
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
	// Writes the lines of the request's description that the object's kind
	// decides.
	describe(d *description)
	// Returns the object with the files staged in the working tree, which only
	// a commit keeps. Errors when a commit's staged files cannot be listed.
	withStagedFiles(staged StagedFiles) (SignedPayload, error)
	// Checks whether every staged file lies under the given prefix. Only a
	// commit has staged files, so a tag or a push never does (ADR 0008).
	stagedUnder(prefix RepoPath) bool
}

type SignedCommit struct {
	Message   string
	Author    string
	Committer string
	// The first parent. A merge commit has more.
	ParentHash ObjectHash
	// The files staged in the working tree, relative to its top level. The
	// signed bytes do not hold them (ADR 0008).
	ChangedFiles []RepoPath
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
	w.CommitMsg, w.Author, w.Committer, w.ParentHash, w.ChangedFiles = c.Message, c.Author, c.Committer, c.ParentHash, c.ChangedFiles
}

func (t SignedTag) toWire(w *gpgSignInfoWire) {
	w.CommitMsg, w.Author, w.TagName, w.Target = t.Message, t.Tagger, t.Name, t.Target
}

func (p SignedPush) toWire(w *gpgSignInfoWire) {
	w.CommitMsg, w.Author, w.Pushee = p.RefUpdates, p.Pusher, p.Pushee
}

func (c SignedCommit) withStagedFiles(staged StagedFiles) (SignedPayload, error) {
	files, err := staged.List()
	if err != nil {
		return nil, fmt.Errorf("list the staged files: %w", err)
	}
	c.ChangedFiles = files
	return c, nil
}

func (t SignedTag) withStagedFiles(StagedFiles) (SignedPayload, error)  { return t, nil }
func (p SignedPush) withStagedFiles(StagedFiles) (SignedPayload, error) { return p, nil }

func (c SignedCommit) stagedUnder(prefix RepoPath) bool {
	return !slices.ContainsFunc(c.ChangedFiles, func(f RepoPath) bool { return !f.HasPrefix(prefix) })
}

func (SignedTag) stagedUnder(RepoPath) bool  { return false }
func (SignedPush) stagedUnder(RepoPath) bool { return false }

// A path relative to a repository's top level, as git lists staged files.
type RepoPath string

// Checks whether the path starts with the given prefix. The test is on the
// string, so the prefix "src" covers "src2/main.go" too.
func (p RepoPath) HasPrefix(prefix RepoPath) bool {
	return strings.HasPrefix(string(p), string(prefix))
}

// Lists the files staged in the working tree, as SignedCommit.ChangedFiles
// holds them.
type StagedFiles interface {
	List() ([]RepoPath, error)
}

// Staged files that are already listed.
type ListedFiles []RepoPath

func (f ListedFiles) List() ([]RepoPath, error) { return f, nil }

// A gpg_sign request's object and its context. RepoName describes the working
// tree, not the signed object (ADR 0008).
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
// its bytes. Only a commit gets the given staged files. Errors as
// SignedObject.Parse does, and when a commit's staged files cannot be listed.
func NewGPGSignInfo(object SignedObject, repo RepoName, key GPGKeyID, staged StagedFiles) (*GPGSignInfo, error) {
	signed, err := object.Parse()
	if err != nil {
		return nil, err
	}
	if signed, err = signed.withStagedFiles(staged); err != nil {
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
	info, err := NewGPGSignInfo(SignedObject(w.CommitObject), w.RepoName, w.KeyID, ListedFiles(w.ChangedFiles))
	if err != nil {
		return fmt.Errorf("gpg sign info: %w", err)
	}
	*i = *info
	return nil
}

// What the daemon got for one approved gpg_sign request: gpg's output
// (GPGRan), or why gpg did not run (GPGNotRun).
type GPGResult interface {
	// Checks whether gpg ran and produced a signature.
	Succeeded() bool
	// Writes what git reads from gpg (ADR 0008): the status lines to stderr
	// and, on success, the signature to stdout. Returns the exit status for
	// git.
	ForGit(stdout, stderr io.Writer) int
	// Returns the result as messages carry it.
	JSON() GPGResultJSON
	slog.LogValuer
	isGPGResult()
}

// What gpg produced when it ran.
type GPGRan struct {
	Signature []byte
	Status    []byte
	// gpg's own exit code.
	ExitCode int
}

func (r GPGRan) Succeeded() bool { return r.ExitCode == 0 }

func (r GPGRan) ForGit(stdout, stderr io.Writer) int {
	stderr.Write(r.Status) //nolint:errcheck
	if r.Succeeded() {
		stdout.Write(r.Signature) //nolint:errcheck
	}
	return r.ExitCode
}

func (r GPGRan) JSON() GPGResultJSON {
	return GPGResultJSON{Signature: r.Signature, Status: r.Status, ExitCode: &r.ExitCode}
}

func (r GPGRan) LogValue() slog.Value { return slog.IntValue(r.ExitCode) }

func (GPGRan) isGPGResult() {}

// Why the daemon could not run gpg.
type GPGNotRunReason string

const (
	GPGNotFound   GPGNotRunReason = "not_found"
	GPGNotStarted GPGNotRunReason = "not_started"
)

// The daemon could not run gpg.
type GPGNotRun struct {
	Reason GPGNotRunReason
	// What went wrong, for the daemon's log.
	Err error
}

func (GPGNotRun) Succeeded() bool { return false }

// The exit status of a thin client that gets no signature through no fault of
// gpg's. A thin client that predates GPGNotRun reads it as gpg's exit code.
const gpgNotRunExitStatus = 2

func (r GPGNotRun) ForGit(_, stderr io.Writer) int {
	fmt.Fprintf(stderr, "[secrets-dispatcher] the daemon could not run gpg: %s\n", r.Reason)
	return gpgNotRunExitStatus
}

func (r GPGNotRun) JSON() GPGResultJSON {
	code := gpgNotRunExitStatus
	return GPGResultJSON{NotRun: r.Reason, ExitCode: &code}
}

func (r GPGNotRun) LogValue() slog.Value {
	return slog.GroupValue(slog.String("not_run", string(r.Reason)), slog.Any("error", r.Err))
}

func (GPGNotRun) isGPGResult() {}

// A GPGResult as messages carry it, flat so that it sits beside a message's
// other fields. ExitCode is set exactly when the message carries a result.
type GPGResultJSON struct {
	Signature []byte          `json:"signature,omitempty"`
	Status    []byte          `json:"gpg_status,omitempty"`
	ExitCode  *int            `json:"exit_code,omitempty"`
	NotRun    GPGNotRunReason `json:"not_run,omitempty"`
}

// Returns the result that j carries, or false when it carries none.
func (j GPGResultJSON) Result() (GPGResult, bool) {
	switch {
	case j.ExitCode == nil:
		return nil, false
	case j.NotRun != "":
		return GPGNotRun{Reason: j.NotRun}, true
	}
	return GPGRan{Signature: j.Signature, Status: j.Status, ExitCode: *j.ExitCode}, true
}

// Returns what gpg produced for an approved or auto-approved gpg_sign request,
// and nil for any other request or resolution.
func (e HistoryEntry) GPGOutput() GPGResult { return e.gpgResult }

func (*GPGSignInfo) Type() RequestType { return RequestTypeGPGSign }

func (*GPGSignInfo) shown() ShownFields { return nil }

func (i *GPGSignInfo) Summary() string { return summaryLine(i.summaryText()) }

// Returns the repository name and the object's subject.
func (i *GPGSignInfo) summaryText() string {
	if subject := i.signed.Subject(); subject != "" {
		return string(i.RepoName) + ": " + subject
	}
	return string(i.RepoName)
}

func (*GPGSignInfo) Operation() OperationName { return OperationGPGSign }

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

// Records the gpg_sign request as d settled it without a prompt, and stores the
// given gpg result on it. Returns the request's ID.
func (m *Manager) RecordAutoApprovedGPGSign(info RequestInfo, res GPGResult, d Decision) RequestID {
	entry := m.newRequest(info).historyEntry(d)
	entry.gpgResult = res
	m.publishEnd(entry)
	return entry.Request.ID
}
