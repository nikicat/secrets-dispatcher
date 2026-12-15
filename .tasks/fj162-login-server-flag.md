---
status: todo
tags: [cli, refactor, misleading-name]
---
# login names the API address --listen, other client commands --server

## Goal
`loginCmd` in `main.go` takes the address of the API it talks to as `--listen` (help "HTTP API listen address"), while every other client command names the same value `--server` through `apiFlags`. One value has two flag names. Done when login uses `--server` like the others, and `--listen` stays on serve only. This changes the CLI, so check the README and scripts for `login --listen`.

## Next
Embed `apiFlags` in `loginCmd`. Found by unsmell run 20261215-121042 (b4-10).
