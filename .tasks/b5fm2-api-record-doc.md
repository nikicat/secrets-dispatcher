---
status: todo
tags: [api, refactor, compressed-doc]
---
# The API's Record doc is compressed

## Goal
The doc of `Record` (`internal/api/types.go`) joins a second idea with a colon
("D holds the data: the daemon has it as …"), and its sentence about Pending
restates that type. Done when it reads as plain sentences: what a Record is,
with ADR 0016 cited, and why D varies (the daemon holds an `approval.Payload`;
a client that only passes data on keeps `json.RawMessage`, which also holds a
type it does not know).

Found by unsmell run 20261209-191115 (finding b3-12).
