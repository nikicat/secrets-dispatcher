# ADR 0022: local tools reach the credential proxy from a network namespace per profile

Date: 2026-12-10 · Status: accepted · Revised 2026-12-14

Amends [ADR 0014](0014-http-credential-proxy.md).

## Context

The credential proxy serves only remotes, one socket each (ADR 0014). A tool on
the daemon's own host, such as `gh`, still reads the real token from the
keyring. The read is approved, but after it the token sits in the tool's
process, and the dispatcher never sees what the tool does with it. That is the
problem ADR 0014 solved for remotes.

Three things are wanted:

- a local tool's requests go through the proxy and its rules;
- one tool run in different environments, such as `gh` with a personal and a
  work config, is told apart, and each gets its own rules;
- a tool that goes through the proxy cannot also reach the internet or other
  hosts around it.

A local tool cannot use a remote's socket: `HTTPS_PROXY` takes a TCP address,
not a unix socket. On a single host, rules gate trusted agents and are not a
security control (ADR 0026).

## Decision

**Each local profile gets a network namespace that the daemon creates at start.
The daemon listens on loopback inside it, and a tool joins it to reach the
proxy. A profile is a client of the proxy as a remote is.**

- **A profile is configured like a remote.** It has one client secret per API,
  made and kept as a remote's (ADR 0014). The tool sends that secret as its
  token, for example in `GH_TOKEN`. Two profiles of one tool have two secrets,
  so the proxy tells them apart.
- **The daemon creates each profile's namespace at start, through a helper.**
  - The daemon cannot create a user namespace itself, because the kernel
    refuses that to a multithreaded process. It starts its own binary as a
    helper in a new user and network namespace instead. The namespace maps the
    daemon's uid to itself.
  - The helper brings `lo` up, listens on a loopback port, and sends the
    listener and its namespace files back with `SCM_RIGHTS`, over a socket pair
    it inherited. Then it exits.
  - The daemon accepts on that listener and keeps the namespace files open.
- **A tool joins the profile's namespace with a launcher,**
  `secrets-dispatcher run`.
  - The daemon links each profile's namespace files (user and net) into
    `profile/<name>/` under its runtime directory. The launcher keeps the
    profile's CA directory there too, in `certs/`.
  - The launcher runs `nsenter` on those files with `--preserve-credentials`,
    so the tool keeps its own uid and gets no capabilities there.
  - Under `nsenter`, the launcher runs itself again. A process inside the
    namespace cannot read the daemon's `/proc`, where the namespace files
    point. So the launcher passes the ID of the namespace it joined in an
    environment variable.
  - It sets `HTTPS_PROXY` to the loopback port, and removes the other proxy
    variables. curl reads `https_proxy` before `HTTPS_PROXY`, and `NO_PROXY`
    would send a host around the proxy. It puts each requested client secret in
    the tool's environment.
  - It points `DBUS_SESSION_BUS_ADDRESS` at an address that no D-Bus library
    connects to. (Amended 2026-12-14.) A tool in a profile needs no keyring,
    since the proxy adds its token. A tool that reads the real token from the
    keyring could print it. `gh auth status`, for one, reads it to check a
    stored login. Unsetting the variable would not hide the bus, because
    D-Bus libraries then connect to `$XDG_RUNTIME_DIR/bus`.
  - It fetches every API's CA from the proxy at once, at `/ca.pem`. It adds
    them to the tool's trust through a CA directory, named by `SSL_CERT_DIR`.
    It names the directory in `GIT_SSL_CAPATH` too, because git's curl sets its
    own CA path and ignores `SSL_CERT_DIR`. A directory adds to the system's
    roots.
- **A remote may fetch every API's CA at once too, at `/ca.pem`.** This amends
  ADR 0014, where `/ca/<api>.pem` was a remote's only path.
- **The namespace has no route out.** It holds only `lo`, so a request that
  does not go through the proxy fails. That covers DNS, ssh and any other port.
- **Rules name the profile as the client, and only the profile.** A request
  carries no process chain. What tells two tools apart is the client secret
  each holds, as for remotes: a tool that should be told apart gets a profile
  of its own.
- **A client secret is read once and then kept in a file.** `run` keeps a
  profile's in the state directory, and a remote keeps its own copy where its
  setup put it. The daemon adds no rule for these reads, so each one waits for
  your approval unless a rule you wrote approves it.
- **`secrets-dispatcher client-secret <client> <api>` reads a client secret.**
  A tool outside this repository reads a client secret with this command, and
  never names its item's attributes.

## Consequences

- A local tool gets the real token only when you approve its read. The proxy
  reads the item, such as `gh:github.com`, from the backend directly, so no
  rule needs to approve a read of it. A deny would break a tool that reads the
  item around a login.
- Every write from a local tool waits for approval, as a remote's does.
  Read-only operations can be approved by rule.
- A tool that ignores `HTTPS_PROXY` fails rather than going around the proxy.
  So does `git` over ssh.
- Every run of one profile shares its namespace and its `lo`.
- A tool that connects to the session bus socket by its path still reaches
  the keyring. Each secret it reads still goes through the rules and prompts.
- Any process of the daemon's user can join a namespace, and read a kept
  client secret from its file. A client secret grants nothing by itself: the
  proxy's rules and prompts still gate each request. As ADR 0026 says, that
  keeps trusted tools in their lane and does not contain a hostile one.
- The CA of each API the launcher trusts can mint certificates for that API's
  hosts only (ADR 0014), so trusting it widens nothing else.

## Alternatives

- **A loopback TCP port on the host, with the caller found by `sock_diag`.** It
  needs no namespace, but a tool could still reach the internet around the
  proxy, and the only thing that tells two configs of one tool apart is a
  secret.
- **A namespace per run, made by a launcher that forwards TCP to a unix
  socket per profile.** It gives each run its own `lo`, but needs a forwarding
  process per run, and a launcher in Go that creates the namespace.
- **A bundle of the CAs in `SSL_CERT_FILE`.** It replaces the system's roots
  instead of adding to them.
- **Rules that match the process chain, as a Secret Service call's do (ADR
  0005).** The daemon would find the peer in the namespace's socket table and
  its process by the socket's inode. That costs a scan of `/proc` per
  connection, and a remote's requests carry no chain either, since they arrive
  through ssh. Which tool made a call matters less than which API it called.
- **The host as one more remote, through a loopback port forwarded to its
  socket.** It needs no code, but a rule would see only "this host".
- **A built-in rule per client that lets it read its own client secrets
  unasked, read again at every run.** You would never approve which client
  reads which secret, and a profile's tools would not work as a remote's do,
  from a kept file.
