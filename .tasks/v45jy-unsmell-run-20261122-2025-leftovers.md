---
status: blocked
deps: [Twqxqx, T52y73, T52gyw, Tj19e5, T7gyz7, Tgyycm, T4thjf, Tv4yf1, Tq72xp, Tfpjqt, Tjk5c2, T3fsgr, T4k14p, Txrdak, Tfteax, Tkdgh2, T5jjvw, Tyzjnf, Tw875f, Tt1sba, T4r0yc, Tj2892, T7ppn3, T1eby4, Tgqg6a, T0tr3m, T09nr0, Te6371, T6zrhq, T8vhke, T212m9, Tc2exy, Tj3axk, Td8prv]
tags: [unsmell, refactor]
---
# Leftovers of the 2026-11-22 20:25 unsmell run

## Goal
Done when every task in deps is closed. Each sits on lines that
the run did not change, so the run planned it instead of fixing it.

## State
Split into one task per deliverable, listed below and in deps; findings
that were the same fix filed twice share one task. Each closes with its own
commit. This task closes once they are all done. b10-19 (CloseAll's map
copy) was already fixed and is dropped. Found by the 2026-11-22 20:25 unsmell run (`.git/unsmell/20261122-202523`).

- Twqxqx Repo-relative paths are plain strings
- T52y73 Two matchers spell the same exe-in-chain test
- T52gyw Split approval/manager.go by concept
- Tj19e5 The auto-approve duration has two owners, and ManagerConfig docs explain zero values
- T7gyz7 mustAddRule is written twice
- Tgyycm The exe-only rule match is stated in three places
- T4thjf api doc comments open with their names or use parameters as nouns
- Tv4yf1 cli mirrors the API's JSON types by hand
- Tq72xp cli.Formatter branches on asJSON in every method
- Tfpjqt cli's package doc is stale and its format tests repeat their setup
- Tjk5c2 The thin client reads its remote socket env var deep in sign
- T3fsgr The prompter bridge duplicates its unexport and carries a dead logger
- T4k14p Small proxy cleanups: dead context check, parameter-noun docs, restating comments
- Txrdak The proxy manager builds a socket client's info in three places
- Tfteax SenderInfoResolver.local's doc explains its nil state
- Tkdgh2 The systemd D-Bus protocol lives in package proxy
- T5jjvw NameOwnerChanged is parsed by position in two places
- Tyzjnf Tracker tests repeat their setup; two senderinfo tests test nothing
- Tw875f sshagent tests duplicate their setup; key lookup hashes blobs
- Tt1sba An ssh sign waiting for approval ignores shutdown
- T4r0yc The mock Secret Service's docs are tautologies
- Tj2892 The mock Secret Service's structure: hand-rolled maps, split property names, temporal coupling
- T7ppn3 Root proxy tests hand-write the approval table's shape four times
- T1eby4 companion.Check is one long function over a two-meaning result
- Tgqg6a daemon.Run mixes its steps with detail, and its bus name is spelled twice
- T0tr3m serveCmd.Run is 150 lines of mixed altitude
- T09nr0 The web labels request types in four places, and they disagree
- Te6371 HistoryEntry copies RequestCard's sender formatting
- T6zrhq App.svelte renders Recent Activity twice
- T8vhke onSnapshot takes nine positional values
- T212m9 The web socket hand-rolls its reconnect backoff
- Tc2exy gpg-sign e2e tests spell full commits and the deny cleanup inline
- Tj3axk A client can close or use another client's session
- Td8prv Search attribute dicts are map[string]string
