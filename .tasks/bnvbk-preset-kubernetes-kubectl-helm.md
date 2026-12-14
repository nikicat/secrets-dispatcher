---
status: todo
tags: [proxy, presets]
---
# A Kubernetes preset, so kubectl and helm run through the proxy

## Goal
A dev container runs `kubectl` and `helm` through the HTTP proxy with
placeholder credentials, as `gh` and `slackcli` already do (ADR 0014, 0019).
Done means `docs/presets/kubernetes.yaml` declares the API server's
operations, with reads approved by rule, and both tools work end to end from a
container.

## Open questions
- The API server's address and CA are per cluster, so the preset's `hosts`
  come from the user's config.
- Many kubeconfigs authenticate by client certificate or an exec plugin
  rather than a bearer token. The proxy injects only `Authorization` headers
  today (`none`, `bearer`, `token`, `basic`), so a client-certificate cluster
  needs a new upstream auth: the proxy holds the key and presents the
  certificate upstream.
- kubectl's paths are REST resources (`/api/v1/namespaces/{ns}/pods`,
  `/apis/{group}/{version}/...`). Declaring every resource by hand does not
  scale; the operations may come from the cluster's OpenAPI, as
  check-presets.py --write does for GitHub, or be generic per verb and
  resource. Watch requests (`?watch=1`) are
  long-lived and stream.
- helm stores releases as Secrets, so a helm read is a Secret read in the
  cluster. Decide whether that is approved like other reads.
- The container side: zxc-fleet's zxc-dev Feature needs a kubeconfig that
  points at the proxy and holds the placeholder.

## Next
Capture the requests `kubectl get` and `helm list` make against a real
cluster, and list their hosts, paths and auth.

If the operations are declared per resource, generate them from the
cluster's OpenAPI (`/openapi/v3`) with `scripts/check-presets.py --write`,
as it does for GitHub's REST spec. The preset then needs a check against
a newer cluster's spec, too.

## Related
- Trxgmz: the Grafana preset, also with per-user hosts and a zxc-dev Feature config.
