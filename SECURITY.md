# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in secrets-dispatcher, please [open a GitHub issue](https://github.com/nikicat/secrets-dispatcher/issues/new).

Include:
- Description of the vulnerability
- Steps to reproduce
- Potential impact
- Suggested fix (if any)

## Scope

The following are in scope:
- A request through the dispatcher's own interfaces that uses a secret or a key when neither the user nor a rule approved it, or when a rule denies it
- Privilege escalation through the D-Bus proxy
- Audit log tampering or evasion
- Information disclosure through the web UI or API
- Spoofing the identity of a remote requester, that is, of its socket or HTTP session

## Security Model

What the dispatcher protects against depends on where the requester runs ([ADR 0026](docs/adr/0026-isolation-is-a-vm-boundary.md)):

- **A requester in a VM on another host** reaches the dispatcher only through its socket or its HTTP session, and the user approves on the dispatcher's host or on an enrolled device. This is the setup for untrusted agents. The dispatcher's host must be trusted, since whoever controls it controls every secret on it.
- **A requester on the dispatcher's own host** runs as the same user. The dispatcher makes its requests visible and asks before they are approved, so a trusted agent cannot sign or change a remote resource without the user seeing it. It is not a security control: a malicious local process can go around the dispatcher, forge what an approval dialog shows about it, and match any trust rule on the process chain.

Containers, separate users, SELinux, AppArmor and eBPF share the kernel, and the dispatcher does not treat any of them as a boundary.

See the [README](README.md) for the full architecture.

## Supported Versions

Only the latest release is supported with security updates.
