---
status: todo
tags: [ci]
---
# check.yml uses floating action tags

## Goal
`.github/workflows/check.yml` uses `actions/checkout@v6` and `actions/setup-go@v6`, which move with each release. Pin each to the full commit SHA of its latest release with a `# vX.Y.Z` comment, as its `astral-sh/setup-uv` step and `.github/actions/setup-frontend` already are. Check the other workflows for the same. Done when no workflow names an action by a floating tag.
