---
status: todo
tags: [presets, refactor, unnamed-tuple]
---
# check-presets.py builds its spec lookup key as a bare tuple, twice

## Goal
`scripts/check-presets.py` keys GitHub's REST operations by `tuple[str, str]`, a method and a path shape. It builds the key in `rest_operations` and again in `check_github`, and the two must agree. Done when one named key type (a NamedTuple, or a method on `TemplatePath` that takes the method) builds it at both sites.

## Next
Found by unsmell run 20261209-150726 (sweep-1-4).

## Related
- Tvmmvn: checking the presets against newer specs.
