package config

import (
	"io/fs"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/nikicat/secrets-dispatcher/docs/presets"
	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/httpproxy"
)

// A config that names a preset gets its API, with the config's hosts, secret
// and operations, and its rules around the config's own (ADR 0023).
func TestPresetIsMerged(t *testing.T) {
	cfg, err := yamlFile(t, `
serve:
  http_apis:
    - preset: grafana
      hosts: [grafana.example.org]
      secret: {service: gcx}
      operations:
        - {name: extra.read, request: {method: GET, path: /api/extra}}
  rules:
    - {name: mine, action: approve, operation: grafana.extra.read}
`).Load()
	require.NoError(t, err)
	settings, err := cfg.Resolve()
	require.NoError(t, err)

	api := settings.Serve.HTTPAPIs[0]
	assert.Equal(t, approval.HTTPAPIName("grafana"), api.Name)
	assert.Equal(t, []approval.HTTPHost{approval.NewHTTPHost("grafana.example.org")}, api.Hosts)
	assert.Equal(t, "gcx", api.Secret["service"])
	assert.Equal(t, httpproxy.OperationName("extra.read"), api.Operations[len(api.Operations)-1].Name)
	var names []approval.RuleLabel
	for _, r := range settings.Serve.Rules {
		names = append(names, r.Name)
	}
	assert.Equal(t, []approval.RuleLabel{"grafana-new-tokens", "mine", "grafana-reads"}, names)

	assertRereads(t, settings)
}

// Every embedded preset declares one full API.
func TestEmbeddedPresetsLoad(t *testing.T) {
	files, err := fs.Glob(presets.Files, "*.yaml")
	require.NoError(t, err)
	require.NotEmpty(t, files)
	for _, f := range files {
		t.Run(f, func(t *testing.T) {
			_, err := loadPreset(PresetName(strings.TrimSuffix(f, ".yaml")))
			require.NoError(t, err)
		})
	}
}

// An entry fails the load when it names no preset that the binary has.
func TestPresetUnknown(t *testing.T) {
	for _, tc := range []struct{ entry, want string }{
		{`{preset: nope}`, `no preset "nope"`},
		{`{preset: }`, "preset: no name"},
	} {
		_, err := yamlFile(t, "serve:\n  http_apis:\n    - "+tc.entry+"\n").Load()
		assert.ErrorContains(t, err, tc.want, tc.entry)
	}
}

// An entry fails the load when it has a key that its variant lacks, at any depth.
func TestHTTPAPIEntryUnknownKey(t *testing.T) {
	for _, tc := range []struct{ name, entry, want string }{
		{"named preset", `{preset: github, name: gh}`, "field name not found in type config.presetEntry"},
		{"preset route", `{preset: github, routes: [{auth: none, colour: red}]}`, "field colour not found in type httpproxy.Route"},
		{"full API", `{name: gh, colour: red}`, "field colour not found in type config.fullAPI"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := yamlFile(t, "serve:\n  http_apis:\n    - "+tc.entry+"\n").Load()
			assert.ErrorContains(t, err, tc.want)
		})
	}
}

// A preset entry is written back as it was read.
func TestPresetEntryRereads(t *testing.T) {
	cfg, err := yamlFile(t, "serve:\n  http_apis:\n    - {preset: github, hosts: [ghe.example.org]}\n").Load()
	require.NoError(t, err)
	out, err := yaml.Marshal(cfg)
	require.NoError(t, err)
	assert.Contains(t, string(out), "preset: github")
	reread, err := parseStrict[Config](out)
	require.NoError(t, err)
	assert.Equal(t, cfg.Serve.HTTPAPIs, reread.Serve.HTTPAPIs)
}

func TestPresetErrors(t *testing.T) {
	for _, tc := range []struct{ name, entry, want string }{
		{"lookup clash", `{preset: github, lookups: {repository: {params: [id], request: {graphql: "query { viewer { login } }"}, format: x}}}`, "http_apis[0]: preset github: lookup repository: the preset has one"},
		{"operation clash", `{preset: github, operations: [{name: git.push, request: {method: GET, host: github.com, path: /x}}]}`, "http_apis[0]: preset github: operation git.push: the preset has one"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := yamlFile(t, "serve:\n  http_apis:\n    - "+tc.entry+"\n").Load()
			require.NoError(t, err)
			_, err = cfg.Resolve()
			assert.ErrorContains(t, err, tc.want)
		})
	}
}
