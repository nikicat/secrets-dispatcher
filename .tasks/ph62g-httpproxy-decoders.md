---
status: todo
deps: [T96fpt]
tags: [proxy, adr-0019]
---
# The GraphQL and git decoders feed operations

part of Tjk1e0

## Goal
ADR 0019. The GraphQL decoder gives an operation's type and the root fields its document selects, one operation per root field; the git decoder gives the refs a push updates as the `ref` parameter. Operations match on them (`graphql: {mutation: addComment}`, `git: push`); trust rules never see them directly.

## Decisions
- Decoders know a request as a POST whose path ends in /graphql or /git-receive-pack; a recognised request whose body does not decode is refused with 400 (fail closed, ADR 0005): signed pushes, deflate/br pushes, batched GraphQL arrays, application/graphql bodies, empty command lists.
- github.com/vektah/gqlparser/v2 parses GraphQL; the body is read into map[string]json.RawMessage because a struct would accept "Query".

## Ruled out
- Matching protocol fields in trust rules (`http: {graphql: {operation: query}}`, `git: {ref: …}`): rules match operations only (ADR 0019).

## State
The working tree holds a first version (uncommitted): decode.go/decode_test.go, `HTTPRequestPayload.GraphQL`/`GitPush`, `HTTPMatcher.GraphQL`/`Git`, web rendering, docs. It predates ADR 0019. /unsmell run 20261207-120911 (.git/unsmell/) found the decoders' smells: c1 (POST check, 400 refusal, doc fixes), c2 (payload and matcher as sum types, one every/any helper), c3 (ref-update line parsed and written in approval, ParseGitRefName, validated ObjectHash), c4 (gzip helper, readCommands, test helper); findings and design-links.md are there. Its web patch fixes/c5.patch still applies on its own.

## Next
After T96fpt: keep decode.go's parsing, return root fields instead of one operation, feed operation matching; drop the HTTPMatcher protocol fields.
