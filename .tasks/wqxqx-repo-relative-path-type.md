---
status: todo
tags: [refactor, approval]
---
# Repo-relative paths are plain strings

## Goal
`SignedCommit.ChangedFiles`, `StagedFiles.List`, `ListedFiles` and
`TrustedSigner.FilePrefix` (`internal/approval/gpgsign.go`) all hold paths
relative to the repository's top level as plain strings, so a prefix and the
files it filters are typed independently.

Done when a repo-relative path type (such as `RepoPath`) types the staged files
and the prefix, with the prefix test as its method.

Part of Tv45jy. Found by the 2026-11-22 20:25 unsmell run (`.git/unsmell/20261122-202523`) (b5-11).
