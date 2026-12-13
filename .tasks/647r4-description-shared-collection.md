---
status: todo
tags: [approval, refactor, misplaced-rule]
---

# A request for several objects names the first one's collection for all

## Goal

`SecretObjects.description` (`internal/approval/text.go`) writes
"Collection: X" from the first object only. An unlock of objects in two
collections then shows one collection as if it held them all. Done when a
`SecretObjects` method returns the collection only when every object shares it,
and the description writes the line only then. A test covers objects in two
collections.

Found by unsmell run 20261209-191115 (finding b1-16).
