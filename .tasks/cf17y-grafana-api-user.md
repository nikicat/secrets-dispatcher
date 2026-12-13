---
status: todo
tags: [proxy, presets]
---
# The Grafana preset refuses GET /api/user

## Goal
On 2026-12-10 the symbiosis dev environment called `GET /api/user` on its
Grafana. No operation in `docs/presets/grafana.yaml` matched it, so the request
was refused unasked. The same client made two other calls just before it:
`/apis/iam.grafana.app/v0alpha1/whoami` passed as `apis.listClusterScoped`, and
`GET /bootdata` was refused with 401 because it carried no client secret. The
calls look like a client checking who it is signed in as. Done when the caller
is known and the preset declares `/api/user` (for example as
`users.getSignedIn`), with a row in `TestGrafanaPreset`.

## Next
Find the caller (gcx or another tool in the container), and check whether it
also needs `/bootdata`. The `/bootdata` request reached the daemon without the
client secret, so the client may not have been using the proxy's token at all.
