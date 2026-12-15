---
status: todo
deps: [Tkmcna, T10mcg]
tags: [web]
---
# The web card for a PR or a commit shows what the user decides on

## Goal
The web cards for a pull request operation and for a commit signature show
transport details and leave out what the user needs to decide.

- **PR operations** (merge, comment, review…, proxied HTTP requests):
  `HTTPRequestView.svelte` shows an "Operation" table from `httpRequestRows`
  (`web/src/lib/payload.ts`): the operation name, its path params, and
  `POST https://api.github.com/...`. It has no link to the PR on github.com and
  no PR title.
- **Commit signatures** (`GPGSignView.svelte`): the GPG key id is shown up
  front, but the repo, the branch, and where the commit is headed (a link to
  the repo or the PR it updates) are not.

Done when each card leads with a clickable link to the PR, commit or repo
plus the facts that tell the user what they are approving (PR title and number,
repo and branch, commit subject). The method, URL, key id and operation name
move under "More details" or go away.

## Next
List what each card shows today against what the user needs. Decide which
of the missing facts the daemon already has (the GitHub preset's lookups name
a PR, `repo_name` for a signature) and which it must fetch or derive, such as
the html URL from owner, repo and number. Builds on Tkmcna (subject, action,
target layout) and T10mcg (GPGSignInfo variants per kind).
