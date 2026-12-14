---
status: todo
tags: [refactor, cli, split-protocol]
---
# client-secret's help spells the proxy-client prefixes

## Goal
`clientsecret.go:14`: the help text of `client-secret`'s client argument spells
the forms literally ("remote:NAME or profile:NAME"), while `ProxyClientName.UnmarshalText`'s
error builds the same forms from `remotePrefix` and `profilePrefix`
(`internal/approval/types.go:49-50`, `:67`). A change to a prefix leaves the help
wrong. Done when the help is built from approval's prefixes.
Found by unsmell run 20261214-020517 (b1-5).

## Next
Fill the help from a kong var (`helpVars` in `main.go:118-125` already supplies
some) built from approval's prefixes, or export one approval constant with the
forms that both the help and the error message use.
