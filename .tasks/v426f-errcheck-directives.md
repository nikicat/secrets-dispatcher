---
status: todo
tags: [repo, refactor, speculative-generality]
---
# 15 //nolint:errcheck directives suppress a linter that does not run

## Goal
errcheck does not run in this repo (`make check-go` is gofmt, vet,
staticcheck and gopls), so each `//nolint:errcheck` marks an ignored error and
suppresses nothing. Done when each is gone: the error is handled, joined into
the returned error, or the call stays plain where no caller acts on it.

Sites: internal/api/gpgsign_test.go, internal/api/remote_test.go,
internal/approval/manager.go, internal/gpgsign/daemon_test.go,
internal/gpgsign/result.go, internal/httpproxy/git_test.go,
internal/keyringrelay/relay.go, internal/keyringrelay/relay_test.go,
internal/secretservice/client.go, internal/unixsock/unixsock.go.

Found in review of unsmell run 20261213-211334.

## Next
Tests close through `testutil.Close`. In production code, check each error
path for an error to join (as `netns.spawn` does with the handoff's close).
