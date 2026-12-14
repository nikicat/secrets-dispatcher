---
status: todo
tags: [proxy, presets, adr-0019]
---
# The Grafana preset is checked against and filled from Grafana's OpenAPI

## Goal
`docs/presets/grafana.yaml` is hand-picked from the calls gcx makes, and `scripts/check-presets.py` does not check it. So a refused gcx call is found one at a time, and a renamed or removed endpoint goes unnoticed. Done when the check reports Grafana operations that the spec lacks or names differently, and `--write` adds the ones the preset lacks, as it does for GitHub (Tvmmvn, done in 823db92).

## Next
- Grafana publishes its HTTP API spec in grafana/grafana (`public/openapi3.json`, `public/api-merged.json`). Check that it covers the `/apis` Kubernetes-style paths gcx uses; the preset names those by API area, not by operation id, so decide how their names map.
- Decide which reads grafana-reads approves. A GitHub-style rule ("every read unless it returns secret values") would cover datasource and service-account reads; check which of them return credentials.

## Related
- Tcf17y: GET /api/user is refused, a case this would have caught.
- Tqzhxn: a Grafana request's target names what its uid stands for.
