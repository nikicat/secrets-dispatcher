---
status: blocked
deps: [Tg1j87, Tmvk9e, Td9w60, T96fpt, T390d8, Tph62g, Thzwdb]
tags: [proxy, adr-0014]
---
# PoC: an HTTP proxy that attaches GitHub and Slack tokens after approval

## Goal
The proxy of ADR 0014, for two services. Done means a remote's socket serves the proxy, gh and git through it authenticate with the remote's client secret for github, and slackcli with its client secret for slack, and:
- GitHub GETs and `git-upload-pack` pass by rule; REST writes, GraphQL mutations and `git-receive-pack` wait for approval; endpoints that mint tokens are denied;
- Slack's `conversations.history` passes by rule and `chat.postMessage` waits for approval;
- the approval shows the request as a declared operation with its parameters (ADR 0019); a request that matches no operation is refused and reported;
- every host that no API lists gets a plain `CONNECT` tunnel.

## Notes
- elazarl/goproxy for the TLS interception and per-host certificates.
- New package `internal/httpproxy`; a `http_request` request type next to `gpg_sign`; an `HTTP` matcher on `TrustRule` next to `SecretMatcher`; a renderer in the notification, web UI and CLI.
- The CA key lives in the backend Secret Service.

## State
Umbrella. Steps: the request type and matcher (Tg1j87), then the proxy package (Tmvk9e), then serving it on remote sockets (Td9w60), then the operation catalog (T96fpt) with unknown-request handling (T390d8) and the decoders as operation sources (Tph62g), then GitHub and Slack operations and rules end to end (Thzwdb). Close after checking the Goal against all of them.
