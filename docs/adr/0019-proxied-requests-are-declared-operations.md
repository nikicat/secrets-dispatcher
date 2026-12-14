# ADR 0019: proxied requests are decoded to declared operations

Date: 2026-12-07 · Status: accepted, amended by
[ADR 0023](0023-presets-ship-in-the-binary.md)

Amends [ADR 0014](0014-http-credential-proxy.md).

## Context

ADR 0014 shows a request that no decoder reads as its method, URL and body.
The approver then has to work out what the request does. A trust rule matches
globs on the method, the host and the path, which cannot tell what a request
does either: a GraphQL query and a mutation are both `POST /graphql`. Every
request should reach the approver with its meaning, or not reach the API at
all.

## Decision

- **An API declares its operations.** An operation has a name, the requests it
  covers, and the body fields that its approval shows. A request is described
  by its host, a path template whose `{name}` segments are the operation's
  parameters, and exactly one protocol key. The key is `method` for a plain
  HTTP request, `graphql` for a GraphQL root field with its operation type, or
  `git` for a git fetch or push.

  ```yaml
  operations:
    - name: issues.comment
      request: {method: POST, host: api.github.com, path: "/repos/{owner}/{repo}/issues/{number}/comments"}
      show: [body]
    - name: issues.addComment
      request: {host: api.github.com, graphql: {mutation: addComment}}
      show: [input.body]
    - name: git.push
      request: {host: github.com, path: "/{owner}/{repo}/git-receive-pack", git: push}
  ```

- **The first operation that matches a request decides.** (Amended
  2026-12-14.) An API's operations are tried in the order the config declares
  them. The first one that matches a request decides what the request is. A
  preset's operations come before the config's own.
- **A `{name}` parameter is one segment, unescaped.** A `{name}` segment
  matches one segment of the request's escaped path, and the parameter holds
  that segment unescaped. A git ref that a client sends as `heads%2Ffix%2Fy`
  is then one parameter, `heads/fix/y`. This is how an operation at
  `/repos/{owner}/{repo}/git/refs/{ref}` names a whole ref.
- **A `{name*}` parameter takes one or more segments, or none at the end of a
  path.** Each segment it takes is non-empty. The parameter holds them
  unescaped and joined with slashes. It serves APIs that take a file path or
  a ref unescaped, such as `/repos/{owner}/{repo}/contents/{path*}`. (Amended
  2026-12-13.) When it takes several segments, a segment that holds an
  escaped slash does not match.
  Otherwise `a%2Fb/c` would give the same value as `a/b/c`, and a request
  built from the parameter would name another resource.
  (Amended 2026-12-14.) A path may hold one `{name*}` anywhere, which takes
  the segments between those before and after it, as GitHub routes a ref
  that holds slashes in `/repos/{owner}/{repo}/commits/{ref*}/status`. A
  `{name*}` that takes one segment accepts an escaped slash in it, as `{name}`
  does, so a client that escapes a ref is not refused. A single segment is not
  joined to another, so its value is not ambiguous. A request filled from it
  spells the slash plain, and GitHub routes that to the same ref.
  (Amended 2026-12-14.) A `{name*}` at the end of a path also matches no
  segment, with or without a trailing slash, and its value is then empty.
  GitHub reads an empty file path or ref as the repo's root or default
  branch, as in `/repos/{owner}/{repo}/contents/`. One in the middle still
  takes at least one segment. Since the first match decides, an operation at
  the bare prefix, such as `/repos/{owner}/{repo}/commits`, must come before
  the one that ends in `/{ref*}`.
- **An alias reads one path prefix as another.** (Amended 2026-12-14.) An
  API's `aliases` map a prefix, such as `/repositories/{repository_id}`, to a
  path that a lookup answers for the prefix's parameters, such as
  `/repos/alice/app`. GitHub's pagination links name a repo by its id. An
  alias lets those requests match the same operations as
  `/repos/{owner}/{repo}`, so the same rules decide them and the approval
  shows the same target. The new path is used only to match operations. The
  request goes upstream unchanged. When the lookup fails, or answers a path
  that the alias's `as` does not match, the proxy refuses the request with
  502 and asks nobody, since it cannot tell what the request does.
- **The protocol decoders feed operations, not rules.** The GraphQL decoder
  gives the operation type and the root fields that a document selects. A
  document that selects several root fields is one operation per root field.
  The git decoder gives the refs that a push updates, as the `ref` parameter
  with one value per ref. A push also shows each ref's old and new object as a
  shown field, since the `ref` parameter cannot tell a new ref, a deleted one
  or a forced update.
- **A request whose body does not decode is refused.** When a protocol claims
  an HTTP request but cannot decode its body, the proxy answers 400. It fails
  closed, so no request reaches the API without its meaning.
- **The approval shows the API, the operation, its parameters, its `show`
  fields and any field that a protocol decoder adds.** There is no generic
  view of a request. (Amended 2026-12-14.) A GitHub REST write or generated
  mutation in the preset shows fields of its body or input, which
  `scripts/check-presets.py --write` takes from the spec or the schema. It
  never shows a secret or bulk field, such as a token or a file's content,
  since a shown value reaches the prompt and the daemon log. A field is hidden
  when the last word of its name, in snake_case or camelCase, is a secret word,
  or when its name is listed. `SECRET_WORDS` and `HIDDEN_FIELDS` in
  `scripts/presets/github/fields.py` hold the words and the names. A field whose
  spec lists its allowed values stays shown, such as a reaction's `content`.
- **An operation may set its approval's summary and description.** (Amended
  2026-12-09. Amended 2026-12-10: they are now its `action`, `target` and
  `description` templates, as
  [ADR 0021](0021-a-request-is-subject-action-target-description.md) says.) Each is a Go text/template over the operation's parameters and
  its `show` fields. Task Tbej8r records why: a notification should show "what
  the user needs to decide on a request and [leave] out the rest", and without
  an operation's own text it "shows low-value details and misses the ones that
  matter".
- **Templates read a plain request's shown fields under `body.`** (Amended
  2026-12-14.) They read the path's parameters by their bare names, such as
  `{{.owner}}`, and a plain request's shown body fields under `body.`, such as
  `{{.body.title}}`. A GraphQL field's shown arguments keep their names, such
  as `{{.input.body}}`. A git push's shown ref updates keep their bare name
  too, since the daemon names that field, not the request. No shown field may
  replace a path parameter in the action or the target, whatever the protocol.
  An operation fails to load when the first segment of a shown field's name
  in its templates is a path parameter's name.
- **A request that matches no operation is refused unasked.** The daemon shows
  a desktop notification about the refusal. The web UI shows the request as a
  draft operation and rule to fill in. Finding out what the request means may
  use any source, the service's published specs included, and the
  `secrets-rule` skill can do it.
- **The services' specs fill the catalog and refine it.** OpenAPI descriptions
  and GraphQL schemas give the first operations and are checked again from
  time to time. The catalog lives in the user's config for now. It is later
  split into a distributed part with prefilled operations and a part that the
  user writes. (Amended 2026-12-14.) `scripts/check-presets.py --write` also
  declares each GitHub mutation whose input has a required ID field. The first
  such field names the node that the mutation acts on. The target names that
  node through the preset's lookup for that field, such as `repository` for
  `repositoryId`, or else through its `node` lookup, which names any node
  ([ADR 0021](0021-a-request-is-subject-action-target-description.md)). An
  optional ID can name something else, such as an organization when a user
  changes their own status. So a mutation whose ID fields are all optional, or
  that has none, is declared by hand.
- **A trust rule matches an `http_request` by API, operation and parameters
  only.** It no longer matches the method, the host, the path or a protocol
  field. A parameter with several values, such as the refs of a push or the
  root fields of a document, follows
  [ADR 0005](0005-trust-rules-on-the-process-chain.md): an approve rule needs
  every value to match, and a deny rule any one.
- **Every trust rule states its action.** A rule without an action fails to
  load.
- **A matcher field may list several values.** A rule matches when any of them
  matches, for example `client: [remote:laptop, remote:ci]` or
  `operation: [repos.get, issues.list]`.

## Consequences

- A request to an endpoint that nobody has declared is refused until someone
  declares it, so a new client feature can fail until its operation exists.
- A config whose trust rules leave out the action no longer loads.
- ADR 0014's generic view and its rules on method, host and path are replaced.
  Its routes still say how a request authenticates.
