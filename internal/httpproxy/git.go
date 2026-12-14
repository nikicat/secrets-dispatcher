package httpproxy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/texttmpl"
)

var _ protocol = (*gitProtocol)(nil)
var _ urlMatcher = gitOperation{}
var _ requestPattern = gitService("")

// git's smart HTTP protocol (gitprotocol-http(5)). An operation names a git
// service, push or fetch (ADR 0019).
type gitProtocol struct {
	ops []gitOperation
}

type gitOperation struct {
	servedOperation
	service gitService
}

func (gitService) checkURL(urlPattern) error { return nil }

func (g gitService) addTo(s protocolSet, o servedOperation) {
	s.git.ops = append(s.git.ops, gitOperation{o, g})
}

func (g gitService) setIn(w *requestWire) { w.Git = &g }

func (g gitService) describe() string { return "git " + string(g) }

// Returns the field's bare name, since the daemon, not the request, names a
// push's ref updates (ADR 0019).
func (g gitService) shownName(f approval.FieldPath) texttmpl.Name { return texttmpl.Name(f) }

// Returns what the git request runs. A push has its refs as the ref parameter
// and shows its ref updates (ADR 0019).
func (p *gitProtocol) invocations(r httpRequest) ([]invocation, bool, error) {
	service, ok := gitServiceOf(r)
	if !ok {
		return nil, false, nil
	}
	var pushParams approval.Params
	var shown approval.ShownFields
	if service == gitPushService {
		push, err := readPush(r)
		if err != nil {
			return nil, true, fmt.Errorf("reading the git push: %w", err)
		}
		pushParams, shown = push.params(), push.shown()
	}
	o, params, ok := firstOperation(p.ops, r, func(o gitOperation) bool { return o.service == service })
	if !ok {
		return nil, true, r.noOperation(service)
	}
	return []invocation{{o.servedOperation, append(params, pushParams...), shown}}, true, nil
}

// Returns the git service that the HTTP request runs, or false.
func gitServiceOf(r httpRequest) (gitService, bool) {
	for service, suffix := range gitServicePaths {
		if r.postsTo(suffix) {
			return service, true
		}
	}
	return "", false
}

// The refs that a git push updates.
type refUpdates []refUpdate

// Returns the refs as the ref parameter, one value per ref (ADR 0019).
func (u refUpdates) params() approval.Params {
	refs := make([]string, len(u))
	for i, r := range u {
		refs[i] = string(r.Ref)
	}
	return approval.Params{{Name: approval.ParamRef, Values: refs}}
}

// The shown field that holds a push's ref updates.
const refUpdatesField approval.FieldPath = "ref updates"

// Returns the ref updates with their old and new objects (ADR 0019).
func (u refUpdates) shown() approval.ShownFields {
	data, _ := json.Marshal(u) // only strings, which always marshal
	return approval.ShownFields{{Path: refUpdatesField, Value: data}}
}

// The full name of a git ref, such as refs/heads/main.
type gitRefName string

// Returns s as a full ref name, or false when it does not start with refs/ or
// holds a space.
func parseGitRefName(s string) (gitRefName, bool) {
	if !strings.HasPrefix(s, "refs/") || strings.Contains(s, " ") {
		return "", false
	}
	return gitRefName(s), true
}

// One ref that a git push updates. An all-zero Old creates the ref, and an
// all-zero New deletes it.
type refUpdate struct {
	Ref gitRefName          `json:"ref"`
	Old approval.ObjectHash `json:"old"`
	New approval.ObjectHash `json:"new"`
}

// The git service that a request runs (gitprotocol-http(5)).
type gitService string

const (
	gitPushService  gitService = "push"
	gitFetchService gitService = "fetch"
)

// The path suffix that each git service's requests are known by (ADR 0014).
var gitServicePaths = map[gitService]requestPath{
	gitPushService:  {"git-receive-pack"},
	gitFetchService: {"git-upload-pack"},
}

// Errors when the text names no git service.
func (s *gitService) UnmarshalText(text []byte) (err error) {
	*s, err = oneOf("git service", text, slices.Collect(maps.Keys(gitServicePaths)))
	return err
}

// Returns the refs that the HTTP request's push updates. Errors as
// httpRequest.decodedBody and readRefUpdates do.
func readPush(r httpRequest) (refUpdates, error) {
	body, err := r.decodedBody()
	if err != nil {
		return nil, err
	}
	return readRefUpdates(body)
}

// Returns the refs that a git-receive-pack body updates (gitprotocol-pack(5)).
// Errors when the body is not a list of ref update commands, which refuses a
// signed push.
func readRefUpdates(body io.Reader) (refUpdates, error) {
	cmds, err := readCommands(body)
	if err != nil {
		return nil, err
	}
	var push refUpdates
	for _, line := range cmds {
		if bytes.HasPrefix(line, []byte("shallow ")) {
			continue
		}
		// The first command carries the capabilities after a NUL.
		cmd, _, _ := bytes.Cut(bytes.TrimSuffix(line, []byte("\n")), []byte{0})
		update, ok := parseRefUpdate(string(cmd))
		if !ok {
			return nil, fmt.Errorf("command %q is no ref update", cmd)
		}
		push = append(push, update)
	}
	if len(push) == 0 {
		return nil, errors.New("no command")
	}
	return push, nil
}

// Returns the update that a command spells as "<old> <new> <ref>", or false.
func parseRefUpdate(cmd string) (refUpdate, bool) {
	oldHash, rest, _ := strings.Cut(cmd, " ")
	newHash, ref, _ := strings.Cut(rest, " ")
	from, fromOK := approval.ParseObjectHash(oldHash)
	to, toOK := approval.ParseObjectHash(newHash)
	name, nameOK := parseGitRefName(ref)
	if !fromOK || !toOK || !nameOK {
		return refUpdate{}, false
	}
	return refUpdate{Ref: name, Old: from, New: to}, true
}

// Returns the data of each pkt-line up to the flush-pkt
// (gitprotocol-common(5)). Errors when the input ends first or holds a bad
// pkt-line length.
func readCommands(r io.Reader) ([][]byte, error) {
	var cmds [][]byte
	for {
		var size [4]byte
		if _, err := io.ReadFull(r, size[:]); err != nil {
			return nil, io.ErrUnexpectedEOF
		}
		n, err := strconv.ParseUint(string(size[:]), 16, 16)
		switch {
		case err != nil || n > 0 && n <= 4:
			return nil, fmt.Errorf("bad pkt-line length %q", size[:])
		case n == 0:
			return cmds, nil
		}
		data := make([]byte, n-4)
		if _, err := io.ReadFull(r, data); err != nil {
			return nil, io.ErrUnexpectedEOF
		}
		cmds = append(cmds, data)
	}
}
