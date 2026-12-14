# ADR 0026: isolation is a VM boundary; on one host, rules only gate trusted agents

Date: 2026-12-11 · Status: accepted

Supersedes [ADR 0002](0002-visibility-not-isolation.md).

## Context

An agent that requests secrets may be untrusted: an AI agent, a build, a
dependency. Containing it needs a boundary it cannot cross.

Nothing inside one OS is such a boundary:

- **The same user** can ptrace any of its processes, read `/proc/<pid>/mem`,
  set `LD_PRELOAD`, edit its shell's startup files, read the backend's files
  and talk to gpg-agent directly.
- **Another user, a container or an LSM** shares the kernel, and kernel
  privilege escalations come every year, such as Dirty Pipe (CVE-2022-0847) and
  the nf_tables use-after-free (CVE-2024-1086). Container runtimes add their own
  escapes, such as runc's CVE-2019-5736 and CVE-2024-21626.
- **eBPF** has the same problem, because its verifier is part of the kernel's
  attack surface (CVE-2021-3490, CVE-2023-2163). SELinux and AppArmor policies
  are too hard for a user to write and to keep up to date.
- **A consent dialog** on the same host cannot honestly say who is asking,
  since the process's name, arguments and ancestry are its own to choose. Same-user
  malware can also answer the dialog, or take the password that authorises it.
- **A secret released to a process** can be read from that process by any
  other process of the same user, however well its release was guarded.

A VM has its own kernel. Hypervisor escapes exist too, such as VENOM
(CVE-2015-3456), but they are much rarer. The VM can also run on dedicated
hardware.

## Decision

**An untrusted agent runs in a VM, optionally in a container inside it. It asks
a dispatcher on another host, and the user approves on the dispatcher's host
or in a browser on another host. On a single host the dispatcher gates trusted agents,
and that is not a security control.**

- **Three roles:**
  - the requester, a VM that holds no secrets;
  - the dispatcher's host, which holds the secrets and the keys;
  - the approver, which is either the dispatcher's host itself, through its
    local surfaces ([ADR 0007](0007-approval-surfaces.md)), or a browser
    on another host, logged in as
    [ADR 0025](0025-the-web-ui-logs-in-browsers-on-other-hosts.md) describes.
    The dispatcher's host is trusted already.
- **The dispatcher's host is trusted.** It runs only trusted code as the
  dispatcher's user. Whoever controls that host controls every secret on it,
  and the dispatcher does not defend against them.
- **A request names who wants to do what on what.** Who is the channel that the
  request came in on: a remote's socket
  ([ADR 0003](0003-remote-clients-identified-by-their-tunnel.md),
  [ADR 0011](0011-remote-signing-through-per-remote-sockets.md)), or a session
  for the HTTP API. The dispatcher trusts whatever reaches that channel.
  - How the channel authenticates its other end is set up outside the
    dispatcher, with whatever each setup offers: an ssh host key, a secret
    inside the VM, a vTPM, or the hypervisor's host. The dispatcher does not
    enforce it.
  - Whether one channel stands for a VM, or for a host and its VMs, is also
    up to the setup.
- **The dispatcher does the work when it can.** It signs, and shows the
  approver what is being signed. It makes the proxied call and adds the
  credential itself ([ADR 0014](0014-http-credential-proxy.md)). Then the
  secret never reaches the requester. Handing out a secret is the supported
  fallback when the dispatcher cannot do the work. A secret handed out stays
  with the requester after the approval.
- **On a single host, rules gate trusted agents.**
  - A local agent that behaves asks before it does something that matters,
    such as signing or changing a remote resource, and the user sees it.
  - A malicious local process can go around the dispatcher.
  - Trust rules on the process chain
    ([ADR 0005](0005-trust-rules-on-the-process-chain.md)) are a convenience
    there, not a control.
- **Same-OS isolation is not pursued.** That covers a companion user, a
  privileged broker, Polkit, SELinux, AppArmor, eBPF and containers used as a
  boundary. The companion-user experiment that ADR 0002 mentions is dropped.

## Consequences

- Bypassing an approval through the dispatcher's own interfaces is still a
  vulnerability. Going around it on the dispatcher's host is not, since that
  host is trusted.
- `SECURITY.md` says what each setup protects against.
- The `companion` and `daemon` packages, the `provision` and `daemon` commands,
  and their PAM hook are removed (task Te41h0).
- How a requesting VM is enrolled is not designed yet (task Tr1wkt).
