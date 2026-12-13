---
status: todo
tags: [refactor, api, narrating-doc]
---
# NewAuth's doc names the function that writes the token

## Goal
NewAuth's doc in internal/api/auth.go ends "writes it with
config.StateDir.WriteToken", which is the mechanism, not the contract. Found
by unsmell run 20261210-173200 (b5-10).

## Next
"Returns the Auth for the master token in dir, and creates and stores a new
token when dir holds none."
