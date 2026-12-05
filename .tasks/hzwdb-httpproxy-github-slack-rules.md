---
status: todo
deps: [Td9w60, Tph62g]
tags: [proxy, adr-0014]
---
# Rules and credentials for GitHub and Slack

part of Tjk1e0

## Goal
Shipped example config, tested end to end through the proxy: GitHub GETs and `git-upload-pack` pass by rule; REST writes, GraphQL mutations and `git-receive-pack` wait for approval; endpoints that mint tokens are denied. Slack's `conversations.history` passes by rule and `chat.postMessage` waits.
