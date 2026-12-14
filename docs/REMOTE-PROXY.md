# Remote secret access over SSH

Use secrets stored on your trusted laptop from an untrusted server **without
forwarding your gpg-agent** — which would hand the server blanket power to
decrypt *any* secret with no per-secret control. Instead, the server's apps talk
to a standard Secret Service over an SSH tunnel, and every request surfaces on
your laptop for approval.

```
SERVER (untrusted)                         LAPTOP (trusted)
┌─────────────────────────┐               ┌─────────────────────────────────┐
│                         │               │                                 │
│  App ──► local D-Bus ───┼── SSH ───────►│ secrets-dispatcher              │
│          (libsecret)    │   tunnel      │        │                        │
│                         │               │        ▼                        │
│  No secrets stored here │               │  Local Secret Service           │
│                         │               │  (gopass / gnome-keyring / …)   │
└─────────────────────────┘               └─────────────────────────────────┘
```

```bash
# 1. SSH with a tunnel (from the laptop)
ssh -L /run/user/1000/secrets-dispatcher/myserver.sock:/run/user/1001/bus user@server

# 2. Run the dispatcher against the tunneled bus (laptop)
secrets-dispatcher serve --downstream socket:/run/user/1000/secrets-dispatcher/myserver.sock

# 3. On the server — no app changes; standard libsecret / D-Bus
secret-tool lookup service myapp
```

Each secret request from the server appears on your laptop for approval, tagged
with the requesting client. Rules (see
[TRUST-RULES.md](TRUST-RULES.md)) let you pre-authorize known-good patterns
(e.g. a deploy script → deploy secrets) and prompt for everything else.

See [ADR 0003](adr/0003-remote-clients-identified-by-their-tunnel.md) for why a
remote is identified by its tunnel, and why client pairing is deferred.

## Signing git commits on a remote host

The remote host's git signs through your laptop's dispatcher, so the signing key
and gpg-agent never leave the laptop and every commit is shown to you first
([ADR 0011](adr/0011-remote-signing-through-per-remote-sockets.md)).

```yaml
# 1. ~/.config/secrets-dispatcher/config.yaml on the laptop, then restart
serve:
  remotes:
    - name: myserver   # served at $XDG_RUNTIME_DIR/secrets-dispatcher/remote/myserver.sock
```

```bash
# 2. Forward that socket to the server (from the laptop)
ssh -R /run/user/1001/secrets-dispatcher-remote.sock:/run/user/1000/secrets-dispatcher/remote/myserver.sock user@server
# The server's sshd needs StreamLocalBindUnlink yes, or a reconnect fails while the old socket file exists

# 3. On the server: point git's gpg.program at a wrapper that signs through the forwarded socket
secrets-dispatcher gpg-sign setup --remote-socket /run/user/1001/secrets-dispatcher-remote.sock
```

Requests show up as `remote:myserver`. The socket accepts signing requests and
nothing else, so the server can ask for a signature but cannot approve it or
see your other requests. Don't forward gpg-agent to the same host, or anything
there can sign without asking.

## Calling HTTPS APIs with a credential the remote never holds

The remote host's gh, git or curl sends its requests through an HTTP proxy that
the dispatcher serves for it. The remote holds only a client secret that works
at this proxy, and the proxy sends each request on with the API's real token,
its upstream secret, after a rule or you approve it
([ADR 0014](adr/0014-http-credential-proxy.md)).

```yaml
# 1. ~/.config/secrets-dispatcher/config.yaml on the laptop, then restart
serve:
  remotes:
    - name: myserver   # proxy at $XDG_RUNTIME_DIR/secrets-dispatcher/http-proxy/myserver.sock
  http_apis:
    - name: github
      hosts: [github.com, api.github.com]
      secret: {service: "gh:github.com"}   # the item `gh auth login` keeps; omit to use the dispatcher's own
      routes:                              # the first match decides; an unmatched request is refused
        - {host: api.github.com, auth: token}               # gh
        - {host: github.com, path: "/*/*/git-*", auth: basic}  # git fetch and push
        - {host: github.com, path: "/*/*/info/refs", auth: basic}
        - {host: github.com, auth: none}                    # web pages and downloads
      operations:                          # the first match names a request; an unmatched one is refused
        - {name: user.get, request: {method: GET, host: api.github.com, path: /user}}
        - name: issues.comment
          request: {method: POST, host: api.github.com, path: "/repos/{owner}/{repo}/issues/{number}/comments"}
          show: [body]                     # body fields the approval shows
          action: "Comment"                # Go text/template over the path's parameters and shown fields
          target: "{{.owner}}/{{.repo}}#{{.number}}"
          description: "{{.body.body}}"    # shown body fields sit under body.
        - name: issues.addComment          # one root field of a GraphQL document
          request: {host: api.github.com, graphql: {mutation: addComment}}
          show: [input.body]               # read from the field's arguments
        - {name: graphql.read, request: {host: api.github.com, graphql: {query: "*"}}}
        - {name: git.fetch, request: {host: github.com, path: "/{owner}/{repo}/git-upload-pack", git: fetch}}
        - {name: git.push, request: {host: github.com, path: "/{owner}/{repo}/git-receive-pack", git: push}}
        - {name: git.refs, request: {method: GET, host: github.com, path: "/{owner}/{repo}/info/refs"}}
```

Without `secret:`, store the API's token once in the dispatcher's own item:

```bash
secret-tool store --label="github API token" application secrets-dispatcher purpose http-proxy-upstream api github
```

```bash
# 2. Forward the proxy socket to a port on the server (from the laptop)
ssh -R 127.0.0.1:3128:/run/user/1000/secrets-dispatcher/http-proxy/myserver.sock user@server

# 3. On the server: trust the APIs' CAs next to the system's, and use the proxy
curl -s http://127.0.0.1:3128/ca.pem | cat /etc/ssl/certs/ca-certificates.crt - > ~/proxy-roots.pem
export HTTPS_PROXY=http://127.0.0.1:3128 SSL_CERT_FILE=~/proxy-roots.pem GIT_SSL_CAINFO=~/proxy-roots.pem
```

The remote's first request to its proxy, such as the CA download in step 3,
makes the remote's client secret for each API, and the daemon logs how to read
it. Read it on the laptop. The read waits for your approval, unless a rule you
wrote approves it
([ADR 0022](adr/0022-the-credential-proxy-serves-local-processes.md)):

```bash
secrets-dispatcher client-secret remote:myserver github
```

```bash
# 4. On the server: send the client secret
export GH_TOKEN=<the client secret>
git config --global credential.https://github.com.helper '!f() { echo username=x-access-token; echo password=$GH_TOKEN; }; f'
gh api user
```

Keep the client secret as private as a token. Anyone on the server who reaches
the forwarded port and has it can make requests that you or a rule may approve.
To revoke it, delete its item in your keyring and restart the daemon, which
makes a new one. The item is the one whose label the daemon logs, such as
`secrets-dispatcher HTTP proxy client secret: remote:myserver, github`.

Each HTTP request is named by the first of its API's operations that it
matches ([ADR 0019](adr/0019-proxied-requests-are-declared-operations.md)). A
path segment written `{name}` is a parameter and matches one whole segment. A
slash that the client escapes as `%2F` stays inside the parameter, and the
parameter holds the unescaped value. So `/repos/{owner}/{repo}/git/refs/{ref}`
matches a ref such as `heads/fix/y` sent as `heads%2Ffix%2Fy`. A path may
hold one segment written `{name*}`, which takes one or more segments, slashes
included, between those before and after it. So
`/repos/{owner}/{repo}/contents/{path*}` matches
`/repos/alice/x/contents/app/package.json`, and its `path` parameter holds
`app/package.json`. A rule names that parameter `path`, without the star. A
`{name*}` at the end of the path also matches no segment, with or without a
trailing slash, and then holds an empty value, so `/repos/alice/x/contents`
matches too. An operation at the bare prefix, such as
`/repos/{owner}/{repo}/commits`, must come before the one at
`/repos/{owner}/{repo}/commits/{ref*}`. Otherwise the later one never matches
the bare path. A POST to a path that ends in `/graphql`, `/git-upload-pack` or
`/git-receive-pack` matches only operations with a `graphql` or `git` key. If
its GraphQL document or its push commands do not parse, the proxy refuses it
with 400. Each root field that a GraphQL document selects is its own operation,
with its own approval. A push has the refs that it updates as the `ref`
parameter. Its approval also shows each ref's old and new object.

Each approval shows up as an `http_request` from `remote:myserver`, with the
operation, its parameters and the fields that the operation shows. Its action,
target and description are the operation's `action`, `target` and
`description` templates (ADR 0021). Without them, the action is the
operation's full name, `<api>.<operation>`, the target its path parameters'
values joined by slashes, and the description one line per shown field. A
template that renders only whitespace, or fails, is replaced by the default.
Besides the Go template builtins, a template may call these functions:

- `cut N s` shortens a text s to N characters, and ends a text it shortens in
  an ellipsis;
- `oneLine s` joins the lines of s;
- `plural n one many` returns one when n is 1, and many otherwise;
- `lookup name args` returns what the API's named lookup answers, as below.
  Only an HTTP operation's template may call it.

A template that names a parameter or field the operation does not declare, or
calls a function or template wrongly, stops the config from loading. The
template reads a record of those names, not a map, so `index`, `len` and
`range` do not apply to it. It reads the path's parameters by their names. When
the operation has a `method` key, it reads the shown fields under `body.`, such
as `{{.body.text}}` ([ADR 0019](adr/0019-proxied-requests-are-declared-operations.md)).
A GraphQL field's shown arguments and a git push's ref updates keep their
names, such as `{{.input.body}}`. A shown field that a template would read
under a path parameter's name stops the config from loading. A shown field
that the body lacks renders as empty.

Some requests name what they act on only by an id, such as a GraphQL node id or
a Slack channel id. An API's `lookups` turn such an id into a name. A template
calls `{{lookup "channel" .body.channel}}`, and the proxy sends the lookup's request
upstream with the API's secret before a rule or you decide. The lookup's
`format` template renders the JSON answer, and that text is what `lookup`
returns to the template. Added to the Slack API of
[presets/slack.yaml](presets/slack.yaml), this lookup names a channel:

```yaml
      lookups:
        channel:
          params: [channel]                # what a call passes, in order
          request: {method: POST, path: /api/conversations.info, query: [channel]}
          format: "#{{.channel.name}}"
```

A GraphQL lookup gives `graphql` in place of the method and query, as the
`repository` lookup of [presets/github.yaml](presets/github.yaml) does. Its
document holds one query, which declares the params as its variables. A
parameter's value goes into the request only as a whole path segment, a query
value or a GraphQL variable. The request must run one of the API's operations.
The `host` may be left out when the API has only one host. A lookup returns its
arguments, so that the approval shows the id, when it fails, takes over 2
seconds, or its format fails. Answers are kept for 10 minutes. Each lookup that
the proxy sends is in the audit log. Rules never match a target, so a lookup
changes only what the approval says.
[ADR 0021](adr/0021-a-request-is-subject-action-target-description.md) gives
the reasons.

An API's `aliases` read one path prefix as another before the operations
match, so that one operation serves both. GitHub's pagination links name a repo
by its numeric id, and [presets/github.yaml](presets/github.yaml) reads them as
`/repos/{owner}/{repo}`:

```yaml
      aliases:
        - {host: api.github.com, prefix: "/repositories/{repository_id}", lookup: repositoryPath, as: "/repos/{owner}/{repo}"}
      lookups:
        repositoryPath:
          params: [repository_id]          # the prefix's parameters, in order
          request: {method: GET, host: api.github.com, path: "/repositories/{repository_id}"}
          format: "/repos/{{.full_name}}"  # the path the prefix stands for
```

`GET /repositories/123/commits` then runs `github.repos.listCommits` with the
owner and repo that the lookup names, and the same rules decide it. The request
still goes upstream to `/repositories/123/commits`. The first alias whose
`prefix` matches reads the request. Its prefix may not hold a `{name*}`, and
its `host` may be left out to match every host of the API. When the lookup
fails, or answers a path that `as` does not match, the proxy refuses the
request with 502 and asks nobody
([ADR 0019](adr/0019-proxied-requests-are-declared-operations.md)).

A rule can match the operation and its parameters, naming the operation as
`<api>.<operation>` ([TRUST-RULES.md](TRUST-RULES.md)). For example, these
rules let fetches through and ask about comments outside your own
repositories:

```yaml
serve:
  rules:
    - client: "remote:myserver"
      action: approve
      operation: [github.git.fetch, github.git.refs]
    - client: "remote:myserver"
      action: approve
      operation: github.issues.comment
      params: {owner: alice}
```

On a route with auth, a request without the right client secret gets 401
unasked. A request that no route matches is refused unasked, with no
notification. A request that runs none of the API's operations is refused
unasked too ([ADR 0019](adr/0019-proxied-requests-are-declared-operations.md)).
For such a request, the daemon also shows a desktop notification, and clicking
it opens the request's entry in the web UI's history. The entry drafts the
operation to declare and a rule that approves it. The operation's name is the
placeholder `TODO`, and the rule names it `<api>.TODO`. The `secrets-rule`
skill, a Claude Code skill in this repo (`.claude/skills/secrets-rule`), can
find out what the request does and fill in the draft. Requests to other hosts
pass through the proxy unasked. After you change an API's hosts and restart the
daemon, it makes a new CA for that API, so run step 3 on the server again.

### GitHub, Slack and Grafana presets

[presets/github.yaml](presets/github.yaml),
[presets/slack.yaml](presets/slack.yaml) and
[presets/grafana.yaml](presets/grafana.yaml) declare a GitHub API for gh and
git, a Slack API for its Web API and a Grafana API for gcx, with rules. Reads
pass unasked, and writes wait for your approval. The endpoints that make or
reveal a token, or change how an enterprise's members sign in, are denied. In
the GitHub preset, secret scanning is denied whole, because its alerts hold the
leaked secret values. The presets ship in the binary, so a config names one
rather than copying it ([ADR 0023](adr/0023-presets-ship-in-the-binary.md)):

```yaml
serve:
  http_apis:
    - preset: github
    - preset: grafana
      hosts: [grafana.example.org]   # your Grafana's host
      secret: {service: gcx}         # where the token is, when not in the dispatcher's own item
```

An entry's `hosts`, `routes` and `secret` replace the preset's, and its
`operations` and `lookups` are added to the preset's. An operation or lookup
with a name that the preset already uses is an error. To drop one of the
preset's operations, deny it with a rule. A preset's deny rules come before
your rules, and its other rules after them. `secrets-dispatcher config show --defaults` prints the merged config.
gcx takes the client secret as `GRAFANA_TOKEN` and your Grafana's URL as
`GRAFANA_SERVER`.

The GitHub preset declares every operation of GitHub's REST spec and every
mutation of its GraphQL schema, and the Slack and Grafana presets a hand-picked
set. A GitHub REST operation is named by its operation id in GitHub's REST
spec, so `repos/get-latest-release` is `repos.getLatestRelease`, and a mutation
by its field, so `addStar` is `graphql.addStar`. A Slack operation is named by its Web API method. A
Grafana operation is named by its API area and what it does, since Grafana's
Kubernetes-style `/apis` paths are declared once for every resource.
To add an operation, take it from a refused request's draft in the web UI's
history. To add it to a preset, put it in the preset's file in `docs/presets/`.
Then run `scripts/check-presets.py` to check it against the services' published
specs. It checks the GitHub and Slack presets, and reports the GitHub REST
operations and mutations that the preset lacks. `scripts/check-presets.py --write`
adds them, except a mutation whose input has no required ID, which you declare
by hand.
To add an operation only for your config, put it under the entry's `operations`.

## Local tools through the same proxy

A tool on the laptop itself, such as `gh`, can go through the proxy too, so
that it holds only a client secret and its writes wait for approval
([ADR 0022](adr/0022-the-credential-proxy-serves-local-processes.md)). Each
local profile gets a network namespace of its own, with only a loopback in it,
and the proxy listens there. A tool in the namespace reaches only the proxy, so
git over ssh and DNS lookups fail. Two profiles of one tool, such as `gh` for
personal and for work repositories, get separate client secrets and separate
rules.

```yaml
# ~/.config/secrets-dispatcher/config.yaml, then restart
serve:
  profiles:
    - name: work       # its requests show up as profile:work
  http_apis:
    - preset: github
```

The presets' read rules approve reads from every client, profiles and
remotes alike. Writes wait for approval.

```bash
# Run gh in the profile's namespace, with its client secret in GH_TOKEN
secrets-dispatcher run --profile work --secret-env GH_TOKEN=github -- gh api user
```

`run` does what step 3 above does by hand on a remote. It sets `HTTPS_PROXY`,
removes the other proxy variables, and writes the proxy's CAs to a directory
that `SSL_CERT_DIR` and `GIT_SSL_CAPATH` name. A directory adds to the system's roots, where
`SSL_CERT_FILE` would replace them. It reads each `--secret-env` secret from
`$XDG_STATE_HOME/secrets-dispatcher/profile/<profile>/<api>.token`. When that
file is missing, it reads the secret from the Secret Service and writes the
file. The read waits for your approval, as a remote's does
([ADR 0022](adr/0022-the-credential-proxy-serves-local-processes.md)). To
revoke a profile's client secret, delete its item and that file too, then
restart the daemon.

A shim named `gh` earlier in `PATH` can send every `gh` call through the
profile. It must name the real `gh` by its full path, because `run` looks its
command up in `PATH` and would find the shim again:

```bash
#!/bin/sh
exec secrets-dispatcher run --profile work --secret-env GH_TOKEN=github -- /usr/bin/gh "$@"
```

`run` needs `nsenter` from util-linux, and the kernel must allow unprivileged
user namespaces.
