package config

import (
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/httpproxy"
	"github.com/nikicat/secrets-dispatcher/internal/testutil"
)

// Writes text to config.yaml in a new temporary directory.
func yamlFile(t *testing.T, text string) File {
	t.Helper()
	f := File{path: filepath.Join(t.TempDir(), "config.yaml")}
	require.NoError(t, os.WriteFile(f.path, []byte(text), 0o644))
	return f
}

// Writes a config.yaml whose only content is one rule.
func ruleFile(t *testing.T, rule string) File {
	t.Helper()
	return yamlFile(t, "serve:\n  rules:\n    - "+rule+"\n")
}

func topology(up Upstream, down ...Bus) TopologyConfig {
	topo := TopologyConfig{Upstream: UpstreamConfig{Bus: up}}
	for _, b := range down {
		topo.Downstream = append(topo.Downstream, BusConfig{Bus: b})
	}
	return topo
}

func TestLoadFullConfig(t *testing.T) {
	cfg, err := yamlFile(t, `
state_dir: /tmp/state
listen: 0.0.0.0:9090
serve:
  upstream:
    type: socket
    path: /run/upstream.sock
  downstream:
    - type: sockets
      path: /run/socks
  log_level: debug
  log_format: json
  timeout: 10m
  history_limit: 50
  notifications: false
`).Load()
	require.NoError(t, err)

	assert.Equal(t, StateDir("/tmp/state"), cfg.StateDir)
	assert.Equal(t, ListenAddr("0.0.0.0:9090"), cfg.Listen)
	assert.Equal(t, UpstreamConfig{Bus: Socket{Path: "/run/upstream.sock"}}, cfg.Serve.Upstream)
	assert.Equal(t, []BusConfig{{Bus: Sockets{Dir: "/run/socks"}}}, cfg.Serve.Downstream)
	assert.Equal(t, LogLevel("debug"), cfg.Serve.LogLevel)
	assert.Equal(t, LogFormat("json"), cfg.Serve.LogFormat)
	assert.Equal(t, 10*time.Minute, time.Duration(cfg.Serve.Timeout))
	assert.Equal(t, 50, cfg.Serve.HistoryLimit)
	assert.Equal(t, new(false), cfg.Serve.Notifications)
}

func TestLoadPartialConfig(t *testing.T) {
	cfg, err := yamlFile(t, `
listen: 127.0.0.1:5555
serve:
  log_level: warn
`).Load()
	require.NoError(t, err)

	assert.Equal(t, ListenAddr("127.0.0.1:5555"), cfg.Listen)
	assert.Equal(t, LogLevel("warn"), cfg.Serve.LogLevel)
	assert.Empty(t, cfg.StateDir)
	assert.Nil(t, cfg.Serve.Notifications)
	assert.Zero(t, cfg.Serve.HistoryLimit)
	assert.Nil(t, cfg.Serve.Upstream.Bus)
	assert.Empty(t, cfg.Serve.Downstream)
}

func TestLoadInvalidYAML(t *testing.T) {
	_, err := yamlFile(t, `{{{not yaml`).Load()
	assert.Error(t, err)
}

func TestLoadInvalidDuration(t *testing.T) {
	_, err := yamlFile(t, `
serve:
  timeout: not-a-duration
`).Load()
	assert.Error(t, err)
}

// The old keys load and are ignored, each with a warning.
func TestLoadIgnoresOldKeys(t *testing.T) {
	for _, tt := range []struct{ name, yaml, warning string }{
		{"auto_approve_duration", "serve:\n  auto_approve_duration: 5m\n", ignoredAutoApproveDurationMsg},
		{"trusted_signers list", "serve:\n  trusted_signers:\n    - exe_path: /usr/bin/nvim\n", ignoredTrustedSignersMsg},
		{"trusted_signers scalar", "serve:\n  trusted_signers: nvim\n", ignoredTrustedSignersMsg},
	} {
		t.Run(tt.name, func(t *testing.T) {
			logs := testutil.CaptureLogs(t, slog.LevelWarn)

			cfg, err := yamlFile(t, tt.yaml).Load()
			require.NoError(t, err)
			cfg.Serve.WarnIgnoredKeys()
			logs.Record(t, tt.warning, nil)
		})
	}
}

func TestDurationYAMLRoundTrip(t *testing.T) {
	in := ServeConfig{Timeout: Duration(90 * time.Second)}
	data, err := yaml.Marshal(in)
	require.NoError(t, err)
	assert.Contains(t, string(data), "timeout: 1m30s")

	var out ServeConfig
	require.NoError(t, yaml.Unmarshal(data, &out))
	assert.Equal(t, in.Timeout, out.Timeout)
}

func TestBusConfigYAMLRoundTrip(t *testing.T) {
	in := ServeConfig{TopologyConfig: topology(
		Socket{Path: "run/up.sock"},
		Sockets{Dir: "/run/socks"},
		SessionBus{},
		Socket{Path: "/run/vm.sock"},
	)}
	data, err := yaml.Marshal(in)
	require.NoError(t, err)
	assert.Contains(t, string(data), `upstream:
    type: socket
    path: run/up.sock
downstream:
    - type: sockets
      path: /run/socks
    - type: session_bus
    - type: socket
      path: /run/vm.sock
`)

	var out ServeConfig
	require.NoError(t, yaml.Unmarshal(data, &out))
	assert.Equal(t, in.TopologyConfig, out.TopologyConfig)
}

func TestLoadInvalidRemoteName(t *testing.T) {
	_, err := yamlFile(t, `
serve:
  remotes:
    - name: ../api
`).Load()
	assert.ErrorContains(t, err, `invalid remote name "../api"`)
}

func TestLoadHTTPAPI(t *testing.T) {
	cfg, err := yamlFile(t, `
serve:
  http_apis:
    - name: github
      hosts: [GitHub.com]
      routes:
        - {path: "/*/*/git-*", auth: basic}
        - {host: github.com, auth: none}
`).Load()
	require.NoError(t, err)
	assert.Equal(t, HTTPAPIEntries{{fullAPI(githubAPI)}}, cfg.Serve.HTTPAPIs)
}

// An API's name and a route's auth each fail the load when they are malformed.
func TestLoadRejectsInvalidHTTPAPI(t *testing.T) {
	for _, tc := range []struct{ name, auth, want string }{
		{"GitHub", "basic", `invalid API name "GitHub"`},
		{"github", "Basic", `unknown auth "Basic"`},
	} {
		_, err := yamlFile(t, `
serve:
  http_apis:
    - name: `+tc.name+`
      hosts: [github.com]
      routes: [{auth: `+tc.auth+`}]
`).Load()
		assert.ErrorContains(t, err, tc.want)
	}
}

// A malformed glob fails the load, wherever in a rule it is.
func TestLoadRejectsInvalidGlob(t *testing.T) {
	for _, field := range []string{
		"client: '['",
		"process: {args: '['}",
		"process: {cwd: '['}",
		"secret: {attributes: {service: '['}}",
		"search_attributes: {service: '['}",
	} {
		t.Run(field, func(t *testing.T) {
			_, err := ruleFile(t, field).Load()
			assert.ErrorIs(t, err, path.ErrBadPattern)
		})
	}
}

func TestLoadRejectsEmptyGlob(t *testing.T) {
	for _, field := range []string{
		"process: {unit: ''}",
		"secret: {label: ''}",
		"secret: {attributes: {service: ''}}",
		"search_attributes: {service: ''}",
	} {
		t.Run(field, func(t *testing.T) {
			_, err := ruleFile(t, field).Load()
			assert.ErrorContains(t, err, "empty glob; omit the key")
		})
	}
}

func TestLoadReadsNullScalarGlobAsOmitted(t *testing.T) {
	cfg, err := ruleFile(t, "process: {unit: , exe: null}").Load()
	require.NoError(t, err)
	assert.Equal(t, approval.ProcessMatcher{}, *cfg.Serve.Rules[0].Process)
}

func TestLoadRejectsUnknownEnumValues(t *testing.T) {
	for _, tc := range []struct {
		name, yaml, wantErr string
	}{
		{
			name: "rule action",
			yaml: `
serve:
  rules:
    - name: bad-rule
      action: block
`,
			wantErr: `action must be "approve", "ignore" or "deny", got "block"`,
		},
		{
			name: "upstream type",
			yaml: `
serve:
  upstream:
    type: tcp
`,
			wantErr: `bus type must be session_bus, socket or sockets, got "tcp"`,
		},
		{
			name: "sockets upstream",
			yaml: `
serve:
  upstream:
    type: sockets
    path: /run/socks
`,
			wantErr: `upstream type must be session_bus or socket, got "sockets"`,
		},
		{
			name: "downstream type",
			yaml: `
serve:
  downstream:
    - type: system_bus
`,
			wantErr: `got "system_bus"`,
		},
		{
			name:    "listen address",
			yaml:    "listen: \"8484\"\n",
			wantErr: `listen address "8484"`,
		},
		{
			name:    "log level",
			yaml:    "serve:\n  log_level: verbose\n",
			wantErr: `log level must be`,
		},
		{
			name:    "log format",
			yaml:    "serve:\n  log_format: logfmt\n",
			wantErr: `log format must be`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := yamlFile(t, tc.yaml).Load()
			assert.ErrorContains(t, err, tc.wantErr)
		})
	}
}

// A config whose rule has no action, or an empty client glob, loads but fails
// to resolve (ADR 0019).
func TestResolveRejectsRule(t *testing.T) {
	t.Setenv("XDG_RUNTIME_DIR", "/run/user/1000")
	for rule, wantErr := range map[string]string{
		"{name: no-action, process: {exe: /usr/bin/git}}": "rules[0]: action: required",
		"{name: empty-action, action: ''}":                "rules[0]: action: required",
		"{action: approve, client: ''}":                   "rules[0]: client: empty glob",
		"{action: approve, client: [local, '']}":          "rules[0]: client: empty glob",
	} {
		cfg, err := ruleFile(t, rule).Load()
		require.NoError(t, err, rule)
		_, err = cfg.Resolve()
		assert.ErrorContains(t, err, wantErr, rule)
	}
}

func TestWithDefaults(t *testing.T) {
	t.Setenv("XDG_RUNTIME_DIR", "/run/user/1000")

	cfg := &Config{}
	out, err := cfg.WithDefaults()
	require.NoError(t, err)

	assert.Equal(t, DefaultListenAddr, out.Listen)
	assert.Equal(t, DefaultLogLevel, out.Serve.LogLevel)
	assert.Equal(t, UpstreamConfig{Bus: SessionBus{}}, out.Serve.Upstream)
	assert.Equal(t, []BusConfig{{Bus: Sockets{Dir: "/run/user/1000/secrets-dispatcher/sockets"}}}, out.Serve.Downstream)
}

func TestWithDefaultsSSH(t *testing.T) {
	t.Run("empty fields", func(t *testing.T) {
		t.Setenv("XDG_RUNTIME_DIR", "/run/user/1000")
		t.Setenv("SSH_AUTH_SOCK", "/tmp/real-agent.sock")
		cfg := &Config{SSH: &SSHConfig{}}
		out, err := cfg.WithDefaults()
		require.NoError(t, err)
		want := SSHConfig{
			Upstream: "/tmp/real-agent.sock",
			Listen:   "/run/user/1000/secrets-dispatcher/ssh-agent.sock",
		}
		assert.Equal(t, want, *out.SSH)
		assert.Equal(t, SSHConfig{}, *cfg.SSH, "WithDefaults changed the input's SSH section in place")
	})
	t.Run("fields set", func(t *testing.T) {
		t.Setenv("XDG_RUNTIME_DIR", "")
		t.Setenv("SSH_AUTH_SOCK", "/tmp/real-agent.sock")
		want := SSHConfig{Upstream: "/tmp/up.sock", Listen: "/tmp/agent.sock"}
		cfg := &Config{
			Serve: ServeConfig{TopologyConfig: topology(nil, Socket{Path: "/tmp/bus.sock"})},
			SSH:   &want,
		}
		out, err := cfg.WithDefaults()
		require.NoError(t, err)
		assert.Equal(t, want, *out.SSH)
	})
	t.Run("no section", func(t *testing.T) {
		t.Setenv("XDG_RUNTIME_DIR", "/run/user/1000")
		out, err := (&Config{}).WithDefaults()
		require.NoError(t, err)
		assert.Nil(t, out.SSH)
	})
	t.Run("listen without runtime dir", func(t *testing.T) {
		t.Setenv("XDG_RUNTIME_DIR", "")
		cfg := &Config{
			Serve: ServeConfig{TopologyConfig: topology(nil, Socket{Path: "/tmp/bus.sock"})},
			SSH:   &SSHConfig{Upstream: "/tmp/up.sock"},
		}
		_, err := cfg.WithDefaults()
		assert.ErrorIs(t, err, ErrNoRuntimeDir)
	})
}

func TestWithDefaultsDownstreamWithoutRuntimeDir(t *testing.T) {
	t.Setenv("XDG_RUNTIME_DIR", "")
	_, err := (&Config{}).WithDefaults()
	assert.ErrorIs(t, err, ErrNoRuntimeDir)
}

var githubAPI = httpproxy.APIConfig{
	Name:  "github",
	Hosts: []approval.HTTPHost{approval.NewHTTPHost("github.com")},
	Routes: []httpproxy.Route{
		{Path: approval.MustGlob("/*/*/git-*"), Auth: httpproxy.Basic},
		{Host: httpproxy.HostPattern{HTTPHost: approval.NewHTTPHost("github.com")}, Auth: httpproxy.NoAuth},
	},
}

// A topology that Resolve accepts, for the cases about other settings.
var validTopology = topology(SessionBus{}, Sockets{Dir: "/run/socks"})

func TestResolveValidates(t *testing.T) {
	tests := []struct {
		name    string
		cfg     Config
		wantErr string
	}{
		{
			name: "valid session_bus upstream + sockets downstream",
			cfg: Config{Serve: ServeConfig{
				TopologyConfig: topology(SessionBus{}, Sockets{Dir: "/run/socks"}),
			}},
		},
		{
			name: "valid socket upstream + session_bus downstream",
			cfg: Config{Serve: ServeConfig{
				TopologyConfig: topology(Socket{Path: "/run/up.sock"}, SessionBus{}),
			}},
		},
		{
			name: "valid remotes",
			cfg: Config{Serve: ServeConfig{
				TopologyConfig: validTopology,
				Remotes:        []RemoteConfig{{Name: "alice-laptop"}, {Name: "ci-2"}},
			}},
		},
		{
			name: "duplicate remote",
			cfg: Config{Serve: ServeConfig{
				TopologyConfig: validTopology,
				Remotes:        []RemoteConfig{{Name: "alice-laptop"}, {Name: "alice-laptop"}},
			}},
			wantErr: `remotes[1]: duplicate name "alice-laptop"`,
		},
		{
			name: "duplicate profile",
			cfg: Config{Serve: ServeConfig{
				TopologyConfig: validTopology,
				Profiles:       []ProfileConfig{{Name: "work"}, {Name: "personal"}, {Name: "work"}},
			}},
			wantErr: `profiles[2]: duplicate name "work"`,
		},
		{
			name: "HTTP API without routes",
			cfg: Config{Serve: ServeConfig{
				TopologyConfig: validTopology,
				HTTPAPIs:       HTTPAPIEntries{{fullAPI{Name: "github", Hosts: githubAPI.Hosts}}},
			}},
			wantErr: "http_apis[0]: github: no routes",
		},
		{
			name: "two HTTP APIs with one name",
			cfg: Config{Serve: ServeConfig{
				TopologyConfig: validTopology,
				HTTPAPIs:       HTTPAPIEntries{{fullAPI(githubAPI)}, {fullAPI(githubAPI)}},
			}},
			wantErr: `http_apis[1]: duplicate name "github"`,
		},
		{
			name: "socket upstream missing path",
			cfg: Config{Serve: ServeConfig{
				TopologyConfig: topology(Socket{}, SessionBus{}),
			}},
			wantErr: "requires a non-empty path",
		},
		{
			name: "sockets downstream missing path",
			cfg: Config{Serve: ServeConfig{
				TopologyConfig: topology(SessionBus{}, Sockets{}),
			}},
			wantErr: "requires a non-empty path",
		},
		{
			name: "downstream without a type",
			cfg: Config{Serve: ServeConfig{
				TopologyConfig: topology(SessionBus{}, nil),
			}},
			wantErr: `downstream[0]: bus type must be session_bus, socket or sockets, got ""`,
		},
		{
			name: "both upstream and downstream session_bus",
			cfg: Config{Serve: ServeConfig{
				TopologyConfig: topology(SessionBus{}, SessionBus{}),
			}},
			wantErr: "cannot both be session_bus",
		},
		{
			name: "socket downstream named like the session bus",
			cfg: Config{Serve: ServeConfig{
				TopologyConfig: topology(SessionBus{}, Socket{Path: "/run/local.sock"}),
			}},
			wantErr: `reserved client name "local"`,
		},
		{
			name: "two socket downstreams with one client name",
			cfg: Config{Serve: ServeConfig{
				TopologyConfig: topology(SessionBus{}, Socket{Path: "/a/vm.sock"}, Socket{Path: "/b/vm.sock"}),
			}},
			wantErr: `already has the client name "vm"`,
		},
		{
			name: "duplicate session_bus downstream",
			cfg: Config{Serve: ServeConfig{
				TopologyConfig: topology(Socket{Path: "/up.sock"}, SessionBus{}, SessionBus{}),
			}},
			wantErr: "at most one session_bus downstream",
		},
		{
			name: "valid deny rule",
			cfg: Config{Serve: ServeConfig{
				TopologyConfig: validTopology,
				Rules: []approval.ConfigRule{{
					Name:    "deny-epiphany",
					Action:  "deny",
					Process: &approval.ProcessMatcher{Name: approval.MustGlob("epiphany-search")},
				}},
			}},
		},
		{
			name: "ignore rule without an operation",
			cfg: Config{Serve: ServeConfig{
				TopologyConfig: validTopology,
				Rules:          []approval.ConfigRule{{Name: "drop", Action: approval.RuleIgnore}},
			}},
			wantErr: `rules[0]: action "ignore" requires operation "secret.write"`,
		},
		{
			name: "https listener without its key",
			cfg: Config{Serve: ServeConfig{
				TopologyConfig: validTopology,
				HTTPS:          &HTTPSConfig{Listen: "100.64.0.1:8443", Cert: "/c.crt"},
			}},
			wantErr: "serve.https: needs listen, cert and key",
		},
		{
			name: "https listener",
			cfg: Config{Serve: ServeConfig{
				TopologyConfig: validTopology,
				HTTPS:          &HTTPSConfig{Listen: "100.64.0.1:8443", Cert: "/c.crt", Key: "/c.key"},
			}},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := tc.cfg.Resolve()
			if tc.wantErr == "" {
				assert.NoError(t, err)
			} else {
				assert.ErrorContains(t, err, tc.wantErr)
			}
		})
	}
}

func TestSocketClient(t *testing.T) {
	client, err := Socket{Path: "/run/vm.sock"}.Client()
	require.NoError(t, err)
	assert.Equal(t, approval.ClientName("vm"), client)
}

func TestServesHTTPProxy(t *testing.T) {
	apis := httpproxy.APIConfigs{githubAPI}
	remotes := []RemoteConfig{{Name: "ci-2"}}
	profiles := []ProfileConfig{{Name: "work"}}
	tests := []struct {
		name string
		s    ServeSettings
		want bool
	}{
		{"nothing", ServeSettings{}, false},
		{"APIs only", ServeSettings{HTTPAPIs: apis}, false},
		{"remote without APIs", ServeSettings{Remotes: remotes}, false},
		{"profile without APIs", ServeSettings{Profiles: profiles}, false},
		{"APIs and a remote", ServeSettings{HTTPAPIs: apis, Remotes: remotes}, true},
		{"APIs and a profile", ServeSettings{HTTPAPIs: apis, Profiles: profiles}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, tt.s.ServesHTTPProxy())
		})
	}
}

// Pins the YAML that `config show --defaults` prints, and that it reads back
// as the same settings.
func TestSettingsYAML(t *testing.T) {
	t.Setenv("XDG_RUNTIME_DIR", "/run/user/1000")
	t.Setenv("SSH_AUTH_SOCK", "/tmp/agent.sock")
	tests := []struct {
		name, file, want string
	}{
		{"defaults", "{}", `state_dir: ""
listen: 127.0.0.1:8484
serve:
    upstream:
        type: session_bus
    downstream:
        - type: sockets
          path: /run/user/1000/secrets-dispatcher/sockets
    log_level: info
    log_format: text
    timeout: 5m0s
    history_limit: 100
    notifications: true
    show_pids: false
    trim_process_chain: true
    approval_window: 5s
    notification_delay: 500ms
    session_idle: 24h0m0s
    ignore_chrome_dummy_secret: true
    upstream_slow_threshold: 1.5s
    upstream_slow_always: false
`},
		{"set against the defaults", `
serve:
  notifications: false
  show_pids: true
  trim_process_chain: false
  ignore_chrome_dummy_secret: false
  upstream_slow_threshold: 0s
  upstream_slow_always: true
  remotes:
    - name: box
ssh: {}
`, `state_dir: ""
listen: 127.0.0.1:8484
serve:
    upstream:
        type: session_bus
    downstream:
        - type: sockets
          path: /run/user/1000/secrets-dispatcher/sockets
    log_level: info
    log_format: text
    timeout: 5m0s
    history_limit: 100
    notifications: false
    show_pids: true
    trim_process_chain: false
    approval_window: 5s
    notification_delay: 500ms
    session_idle: 24h0m0s
    ignore_chrome_dummy_secret: false
    upstream_slow_threshold: 0s
    upstream_slow_always: true
    remotes:
        - name: box
ssh:
    upstream: /tmp/agent.sock
    listen: /run/user/1000/secrets-dispatcher/ssh-agent.sock
`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var cfg Config
			require.NoError(t, yaml.Unmarshal([]byte(tc.file), &cfg))
			settings, err := cfg.WithDefaults()
			require.NoError(t, err)
			assertRereads(t, settings)
			// The built-in templates are not pinned here; TestOperationsMerged checks the merge.
			settings.Serve.Operations = nil
			out, err := yaml.Marshal(settings)
			require.NoError(t, err)
			assert.Equal(t, tc.want, string(out))
		})
	}
}

// Checks that settings written out read back as the same settings. It compares
// YAML text, since parsed operations carry yaml.Node positions.
func assertRereads(t *testing.T, settings *Settings) {
	t.Helper()
	out, err := yaml.Marshal(settings)
	require.NoError(t, err)
	var reread Config
	require.NoError(t, yaml.Unmarshal(out, &reread))
	again, err := reread.WithDefaults()
	require.NoError(t, err)
	outAgain, err := yaml.Marshal(again)
	require.NoError(t, err)
	assert.Equal(t, string(out), string(outAgain))
}

// Every preset in docs/presets loads and resolves as a config file.
func TestPresetsAreValidConfigs(t *testing.T) {
	presets, err := filepath.Glob("../../docs/presets/*.yaml")
	require.NoError(t, err)
	require.NotEmpty(t, presets)
	for _, p := range presets {
		t.Run(filepath.Base(p), func(t *testing.T) {
			cfg, err := File{path: p}.Load()
			require.NoError(t, err)
			_, err = cfg.Resolve()
			require.NoError(t, err)
		})
	}
}

// The config's templates reach the settings and the manager merged over the
// defaults (ADR 0024).
func TestOperationsMerged(t *testing.T) {
	t.Setenv("XDG_RUNTIME_DIR", "/run/user/1000")
	var cfg Config
	require.NoError(t, yaml.Unmarshal([]byte(`
serve:
  operations:
    gpg.sign.commit:
      description: "{{.subject}}"
`), &cfg))
	settings, err := cfg.WithDefaults()
	require.NoError(t, err)
	want := cfg.Serve.Operations.WithDefaults()
	assert.Equal(t, want, settings.Serve.Operations)
	assert.Equal(t, want, settings.Serve.ManagerConfig().Templates)
}

func TestHTTPSRejectsARelativeCertPath(t *testing.T) {
	_, err := yamlFile(t, "serve:\n  https:\n    listen: 127.0.0.1:8443\n    cert: cert.pem\n    key: /k.pem\n").Load()
	assert.ErrorContains(t, err, `PEM file must be an absolute path: "cert.pem"`)
}
