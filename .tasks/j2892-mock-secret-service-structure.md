---
status: todo
tags: [refactor, tests]
---
# The mock Secret Service's structure: hand-rolled maps, split property names, temporal coupling

## Goal
In `internal/testutil/mockservice.go`:
- CreateItem's replace loop spells map equality by hand; Get and GetAll collect
  item paths by hand.
- GetSecrets and mockItem.GetSecret build the same Secret from an item and a
  session.
- Properties.Get answers bare names while tests read the qualified
  `dbustypes` names; "org.freedesktop.DBus.Error.UnknownProperty" is spelled
  three times and missing from `dbustypes.ErrorName`.
- `conn` is set by Register, so AddItem or a locked Unlock before Register
  dereferences nil; AddItem and newPrompt drop Export errors.

Done when lookups use `maps.Equal` and `slices.Collect(maps.Keys)`, one
`MockItem.secret(session)` builds the secret, an `UnknownProperty` ErrorName
and one per-object property table serve Get and GetAll, and one constructor
registers the mock and reports Export failures.

Part of Tv45jy. Found by the 2026-11-22 20:25 unsmell run (`.git/unsmell/20261122-202523`) (b13-9, b13-10, b13-11, b13-14).
