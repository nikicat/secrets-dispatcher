---
status: todo
tags: [gpg, refactor, compressed-doc]
---
# SignOutcome's doc has to be read twice

## Goal
`internal/gpgsign/outcome.go:23-24` documents SignOutcome as "How the daemon
ended one request: signed, with what it got for the request from gpg, or ended
without a signature." The colon and the appositives join three ideas into one
sentence (unsmell run 20261210-222626, finding b1-9).

## Next
- rewrite it in plain sentences, e.g. "How the daemon ended one gpg_sign
  request. A signed request carries what the daemon got from gpg; any other
  ends without a signature."
