---
status: todo
deps: [Td9w60, T96fpt, T390d8, Tph62g]
tags: [proxy, adr-0014]
---
# Rules and credentials for GitHub and Slack

part of Tjk1e0

## Goal
Shipped example config, tested end to end through the proxy: GitHub GETs and `git-upload-pack` pass by rule; REST writes, GraphQL mutations and `git-receive-pack` wait for approval; endpoints that mint tokens are denied. Slack's `conversations.history` passes by rule and `chat.postMessage` waits.

## Decisions
- No service is coded. A service is a preset: a documented, tested YAML snippet of its `http_apis` entry (hosts, routes, optionally the secret item) and its trust rules, which the user pastes into the config. A new service needs no release. A `preset: github` key that expands built-in YAML may come later if pasting proves tedious, and it stays data.
- The GitHub API names the item that desktop `gh auth login` keeps (`service: gh:github.com`), so provisioning is that login (ADR 0014).
- A preset is the API's `operations` plus its trust rules on those operations (ADR 0019); "pass reads, ask for mutations" becomes rules per GraphQL operation.
