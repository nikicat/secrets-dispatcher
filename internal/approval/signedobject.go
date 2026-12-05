package approval

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"strings"
)

// The bytes that gpg signs: a commit, an annotated tag or a push certificate
// (ADR 0008).
type SignedObject []byte

// Reports bytes that are not one of the kinds of object git signs, so the
// approver could not be shown what they sign (ADR 0008).
var ErrNotSignable = errors.New("signed object is not a commit, an annotated tag or a push certificate")

// The longest line of a signed object that Parse reads.
const maxSignedLine = 1 << 20

// Errors with ErrNotSignable when the bytes are not a commit, an annotated tag or
// a push certificate, and with another error when a line is longer than
// maxSignedLine.
func (o SignedObject) Parse() (SignedPayload, error) {
	scanner := bufio.NewScanner(bytes.NewReader(o))
	scanner.Buffer(make([]byte, 0, 64*1024), maxSignedLine)

	var headers, bodyLines []string
	inBody := false
	for scanner.Scan() {
		line := scanner.Text()
		if inBody {
			bodyLines = append(bodyLines, line)
			continue
		}
		if line == "" {
			inBody = true
			continue
		}
		headers = append(headers, line)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("signed object has a line longer than %d bytes: %w", maxSignedLine, err)
	}

	if len(headers) == 0 {
		return nil, ErrNotSignable
	}
	message := strings.TrimRight(strings.Join(bodyLines, "\n"), "\n")

	// Returns the value of the first header with the given key, as git reads
	// a header that appears twice.
	first := func(key string) string {
		for _, h := range headers {
			if k, value, _ := strings.Cut(h, " "); k == key {
				return value
			}
		}
		return ""
	}

	// The first header names the kind of object (gitformat-signature(5)).
	switch key, value, _ := strings.Cut(headers[0], " "); {
	case key == "tree":
		return SignedCommit{
			Message: message, Author: first("author"), Committer: first("committer"),
			ParentHash: ObjectHash(first("parent")),
		}, nil
	case key == "object":
		return SignedTag{Message: message, Tagger: first("tagger"), Name: TagName(first("tag")), Target: ObjectHash(value)}, nil
	case key == "certificate" && strings.HasPrefix(value, "version "):
		return SignedPush{RefUpdates: message, Pusher: first("pusher"), Pushee: RemoteURL(first("pushee"))}, nil
	}
	return nil, ErrNotSignable
}
