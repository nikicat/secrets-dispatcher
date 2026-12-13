package config

import (
	"cmp"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"time"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/httpproxy"
	"github.com/nikicat/secrets-dispatcher/internal/procutil"
	"github.com/nikicat/secrets-dispatcher/internal/proxy"
	"github.com/nikicat/secrets-dispatcher/internal/strs"
	"github.com/nikicat/secrets-dispatcher/internal/unixsock"
)

// Defaults for settings that neither the config file nor a flag sets.
const (
	DefaultListenAddr              = ListenAddr("127.0.0.1:8484")
	DefaultTimeout                 = 5 * time.Minute
	DefaultHistoryLimit            = 100
	DefaultLogLevel                = LogInfo
	DefaultLogFormat               = LogText
	DefaultApprovalWindow          = 5 * time.Second
	DefaultNotificationDelay       = 500 * time.Millisecond
	DefaultUpstreamSlowThreshold   = 1500 * time.Millisecond
	DefaultUpstreamSlowAlways      = false
	DefaultNotifications           = true
	DefaultShowPIDs                = false
	DefaultTrimProcessChain        = true
	DefaultIgnoreChromeDummySecret = true
)

// Returns the settings in cfg, with every setting that cfg leaves unset filled
// from the program defaults. Errors with ErrNoRuntimeDir when a default it must
// fill needs the runtime directory and there is none. Merges each preset that
// the config names (ADR 0023), and errors as HTTPAPIEntries.resolve does.
func (cfg *Config) WithDefaults() (*Settings, error) {
	serve, err := cfg.Serve.withDefaults()
	if err != nil {
		return nil, err
	}
	out := &Settings{
		StateDir: cfg.StateDir,
		Listen:   cfg.Listen.OrDefault(),
		Serve:    serve,
	}
	if cfg.SSH != nil {
		ssh, err := cfg.SSH.withDefaults()
		if err != nil {
			return nil, err
		}
		out.SSH = &ssh
	}
	return out, nil
}

func (s ServeConfig) withDefaults() (ServeSettings, error) {
	served, err := s.HTTPAPIs.resolve(s.Rules)
	if err != nil {
		return ServeSettings{}, err
	}
	out := ServeSettings{
		LogLevel:                s.LogLevel.OrDefault(),
		LogFormat:               s.LogFormat.OrDefault(),
		Timeout:                 cmp.Or(s.Timeout, Duration(DefaultTimeout)),
		HistoryLimit:            cmp.Or(s.HistoryLimit, DefaultHistoryLimit),
		Notifications:           orDefault(s.Notifications, DefaultNotifications),
		ShowPIDs:                orDefault(s.ShowPIDs, DefaultShowPIDs),
		TrimProcessChain:        orDefault(s.TrimProcessChain, DefaultTrimProcessChain),
		ApprovalWindow:          cmp.Or(s.ApprovalWindow, Duration(DefaultApprovalWindow)),
		NotificationDelay:       cmp.Or(s.NotificationDelay, Duration(DefaultNotificationDelay)),
		IgnoreChromeDummySecret: orDefault(s.IgnoreChromeDummySecret, DefaultIgnoreChromeDummySecret),
		UpstreamSlowThreshold:   orDefault(s.UpstreamSlowThreshold, Duration(DefaultUpstreamSlowThreshold)),
		UpstreamSlowAlways:      orDefault(s.UpstreamSlowAlways, DefaultUpstreamSlowAlways),
		Rules:                   approval.ResolveRules(served.rules),
		Remotes:                 s.Remotes,
		Profiles:                s.Profiles,
		HTTPAPIs:                served.apis,
		Operations:              s.Operations.WithDefaults(),
	}
	var rd RuntimeDir
	if len(s.Downstream) == 0 {
		if rd, err = runtimeDirFor("serve.downstream"); err != nil {
			return ServeSettings{}, err
		}
	}
	out.TopologyConfig = s.TopologyConfig.WithDefaults(rd)
	return out, nil
}

// Returns the HTTP proxy's clients: each remote, then each profile.
func (s ServeSettings) proxyClients() []approval.ProxyClient {
	var clients []approval.ProxyClient
	for _, r := range s.Remotes {
		clients = append(clients, r.Name)
	}
	for _, p := range s.Profiles {
		clients = append(clients, p.Name)
	}
	return clients
}

// Returns the rules that let each remote and each profile read its own client
// secrets without asking (ADR 0022).
func (s ServeSettings) ownClientSecretsRules() []approval.ConfigRule {
	var rules []approval.ConfigRule
	for _, c := range s.proxyClients() {
		rules = append(rules, httpproxy.OwnClientSecretsRule(c))
	}
	return rules
}

func orDefault[T any](v *T, def T) T {
	if v == nil {
		return def
	}
	return *v
}

func (ssh SSHConfig) withDefaults() (SSHConfig, error) {
	if ssh.Upstream == "" {
		ssh.Upstream = unixsock.Path(os.Getenv("SSH_AUTH_SOCK"))
	}
	if ssh.Listen == "" {
		dir, err := runtimeDirFor("ssh.listen")
		if err != nil {
			return SSHConfig{}, err
		}
		ssh.Listen = dir.SSHAgentSocket()
	}
	return ssh, nil
}

// Errors with ErrNoRuntimeDir, naming the config key whose default needed
// the runtime directory.
func runtimeDirFor(key string) (RuntimeDir, error) {
	dir, err := LookupRuntimeDir()
	if err != nil {
		return "", fmt.Errorf("no default for %s: %w", key, err)
	}
	return dir, nil
}

// Returns the settings in cfg with defaults filled in, ready to run. Errors as
// WithDefaults and validate do.
func (cfg *Config) Resolve() (*Settings, error) {
	out, err := cfg.WithDefaults()
	if err != nil {
		return nil, err
	}
	if err := out.validate(); err != nil {
		return nil, err
	}
	return out, nil
}

// Errors when the settings are inconsistent.
func (cfg *Settings) validate() error {
	s := &cfg.Serve
	if err := s.TopologyConfig.validate(); err != nil {
		return err
	}

	if err := uniqueNames("remotes", s.Remotes, func(r RemoteConfig) approval.RemoteName { return r.Name }); err != nil {
		return err
	}
	if err := uniqueNames("profiles", s.Profiles, func(p ProfileConfig) approval.ProfileName { return p.Name }); err != nil {
		return err
	}
	if i, err := s.HTTPAPIs.Validate(); err != nil {
		return fmt.Errorf("http_apis[%d]: %w", i, err)
	}

	for i, rule := range s.Rules {
		if err := rule.Validate(); err != nil {
			return fmt.Errorf("rules[%d]: %w", i, err)
		}
	}
	return nil
}

// Errors when two of the items under the config key share a name.
func uniqueNames[T any, K ~string](key string, items []T, name func(T) K) error {
	if i := strs.FirstRepeat(items, name); i >= 0 {
		return fmt.Errorf("%s[%d]: duplicate name %q", key, i, name(items[i]))
	}
	return nil
}

// Old keys, read only so that configs which set them still load.
type ignoredKeys struct {
	AutoApproveDuration *Duration `yaml:"auto_approve_duration,omitempty"`
	TrustedSigners      any       `yaml:"trusted_signers,omitempty"`
}

const (
	ignoredAutoApproveDurationMsg = "config key serve.auto_approve_duration is ignored: a temporary rule's duration is chosen when the rule is made"
	ignoredTrustedSignersMsg      = "config key serve.trusted_signers is ignored: every git signing request prompts unless a rule decides it"
)

// Warns about the old keys that the config sets and that nothing reads.
func (k ignoredKeys) WarnIgnoredKeys() {
	if k.AutoApproveDuration != nil {
		slog.Warn(ignoredAutoApproveDurationMsg)
	}
	if k.TrustedSigners != nil {
		slog.Warn(ignoredTrustedSignersMsg)
	}
}

type Duration time.Duration

func (d Duration) String() string { return time.Duration(d).String() }

func (d Duration) MarshalText() ([]byte, error) { return []byte(d.String()), nil }

// Parses a duration in Go syntax, such as 90s or 5m. Errors when the duration
// is negative, since no setting gives a negative duration a meaning.
func (d *Duration) UnmarshalText(text []byte) error {
	parsed, err := time.ParseDuration(string(text))
	if err != nil {
		return err
	}
	if parsed < 0 {
		return fmt.Errorf("negative duration %s", parsed)
	}
	*d = Duration(parsed)
	return nil
}

// The bus the daemon forwards requests to, and the buses where it serves
// clients (ADR 0001).
type TopologyConfig struct {
	Upstream   UpstreamConfig `yaml:"upstream"`
	Downstream []BusConfig    `yaml:"downstream"`
}

func (t TopologyConfig) Equal(o TopologyConfig) bool {
	return t.Upstream == o.Upstream && slices.Equal(t.Downstream, o.Downstream)
}

// Errors when a downstream has no bus type, a bus has no path, or a socket
// downstream has no client name of its own, and when two buses would serve the
// same clients.
func (t TopologyConfig) validate() error {
	if err := t.Upstream.Bus.validate(); err != nil {
		return fmt.Errorf("upstream: %w", err)
	}
	check := newDownstreamCheck(t.Upstream.Bus)
	for i, d := range t.Downstream {
		if err := check.next(d); err != nil {
			return fmt.Errorf("downstream[%d]: %w", i, err)
		}
	}
	return nil
}

// Returns t with an unset upstream or downstream taken from
// rd.RemoteTopology(). rd is read only when t has no downstream.
func (t TopologyConfig) WithDefaults(rd RuntimeDir) TopologyConfig {
	remote := rd.RemoteTopology()
	if t.Upstream.Bus == nil {
		t.Upstream = remote.Upstream
	}
	if len(t.Downstream) == 0 {
		t.Downstream = remote.Downstream
	} else {
		t.Downstream = slices.Clone(t.Downstream)
	}
	return t
}

// The settings of the serve command.
type ServeConfig struct {
	TopologyConfig          `yaml:",inline"`
	LogLevel                LogLevel  `yaml:"log_level"`
	LogFormat               LogFormat `yaml:"log_format"`
	Timeout                 Duration  `yaml:"timeout"`
	HistoryLimit            int       `yaml:"history_limit"`
	Notifications           *bool     `yaml:"notifications"`
	ShowPIDs                *bool     `yaml:"show_pids"`
	TrimProcessChain        *bool     `yaml:"trim_process_chain"`
	ApprovalWindow          Duration  `yaml:"approval_window"`
	NotificationDelay       Duration  `yaml:"notification_delay"`
	IgnoreChromeDummySecret *bool     `yaml:"ignore_chrome_dummy_secret"`
	// How long a call may take before it is reported as slow.
	// Unset means DefaultUpstreamSlowThreshold, and 0 turns the report off.
	UpstreamSlowThreshold *Duration `yaml:"upstream_slow_threshold"`
	// Reports slow calls for every request. By default a request that the user
	// approved at a prompt gets no report.
	UpstreamSlowAlways *bool                 `yaml:"upstream_slow_always,omitempty"`
	Rules              []approval.ConfigRule `yaml:"rules,omitempty"`
	Remotes            []RemoteConfig        `yaml:"remotes,omitempty"`
	Profiles           []ProfileConfig       `yaml:"profiles,omitempty"`
	// The APIs whose requests the HTTP proxy attaches secrets to (ADR 0014).
	HTTPAPIs HTTPAPIEntries `yaml:"http_apis,omitempty"`
	// The templates that replace the defaults of the dispatcher's own
	// operations (ADR 0024).
	Operations  approval.OperationTemplates `yaml:"operations,omitempty"`
	ignoredKeys `yaml:",inline"`
}

// A remote host. The daemon serves it a signing socket (ADR 0011), and an HTTP
// proxy socket (ADR 0014) when ServeSettings.ServesHTTPProxy.
type RemoteConfig struct {
	Name approval.RemoteName `yaml:"name"`
}

// A local profile. When ServeSettings.ServesHTTPProxy, the daemon serves it the
// HTTP proxy in a network namespace of its own (ADR 0022).
type ProfileConfig struct {
	Name approval.ProfileName `yaml:"name"`
}

// The settings of the SSH agent proxy.
type SSHConfig struct {
	// The real agent's socket. WithDefaults fills an empty one from
	// $SSH_AUTH_SOCK.
	Upstream unixsock.Path `yaml:"upstream"`
	// The proxy's socket. WithDefaults fills an empty one with the runtime
	// directory's SSHAgentSocket.
	Listen unixsock.Path `yaml:"listen"`
}

// The configuration file.
type Config struct {
	StateDir StateDir    `yaml:"state_dir"`
	Listen   ListenAddr  `yaml:"listen"`
	Serve    ServeConfig `yaml:"serve"`
	SSH      *SSHConfig  `yaml:"ssh,omitempty"`
}

// A Config with every default filled in, so each setting is a plain value
// (ARCHITECTURE.md, "Command line and settings"). It marshals to the same keys
// as Config.
type Settings struct {
	StateDir StateDir      `yaml:"state_dir"`
	Listen   ListenAddr    `yaml:"listen"`
	Serve    ServeSettings `yaml:"serve"`
	SSH      *SSHConfig    `yaml:"ssh,omitempty"`
}

// A ServeConfig with every default filled in.
type ServeSettings struct {
	TopologyConfig          `yaml:",inline"`
	LogLevel                LogLevel                    `yaml:"log_level"`
	LogFormat               LogFormat                   `yaml:"log_format"`
	Timeout                 Duration                    `yaml:"timeout"`
	HistoryLimit            int                         `yaml:"history_limit"`
	Notifications           bool                        `yaml:"notifications"`
	ShowPIDs                bool                        `yaml:"show_pids"`
	TrimProcessChain        bool                        `yaml:"trim_process_chain"`
	ApprovalWindow          Duration                    `yaml:"approval_window"`
	NotificationDelay       Duration                    `yaml:"notification_delay"`
	IgnoreChromeDummySecret bool                        `yaml:"ignore_chrome_dummy_secret"`
	UpstreamSlowThreshold   Duration                    `yaml:"upstream_slow_threshold"`
	UpstreamSlowAlways      bool                        `yaml:"upstream_slow_always"`
	Rules                   []approval.ConfigRule       `yaml:"rules,omitempty"`
	Remotes                 []RemoteConfig              `yaml:"remotes,omitempty"`
	Profiles                []ProfileConfig             `yaml:"profiles,omitempty"`
	HTTPAPIs                httpproxy.APIConfigs        `yaml:"http_apis,omitempty"`
	Operations              approval.OperationTemplates `yaml:"operations,omitempty"`
}

// Returns the approval manager's part of the settings. The built-in rules that
// let each client read its own client secrets come after the configured rules,
// so a configured deny wins (ADR 0022).
func (s ServeSettings) ManagerConfig() approval.ManagerConfig {
	return approval.ManagerConfig{
		Timeout:           time.Duration(s.Timeout),
		HistoryMax:        s.HistoryLimit,
		ApprovalWindow:    time.Duration(s.ApprovalWindow),
		IgnoreChromeDummy: s.IgnoreChromeDummySecret,
		Rules:             slices.Concat(s.Rules, s.ownClientSecretsRules()),
		Templates:         s.Operations,
	}
}

// Returns where the process chains of requests end.
func (s ServeSettings) ChainEnd() procutil.ChainEnd {
	if s.TrimProcessChain {
		return procutil.ChainToSessionStarter
	}
	return procutil.ChainToInit
}

// Reports whether the daemon serves the HTTP proxy: when HTTP APIs are
// configured and there is a remote (ADR 0014) or a profile (ADR 0022).
func (s ServeSettings) ServesHTTPProxy() bool {
	return len(s.HTTPAPIs) > 0 && len(s.Remotes)+len(s.Profiles) > 0
}

// Returns the settings of slow-call notifications, with Notifier unset.
func (s ServeSettings) SlowCallNotifier() proxy.SlowCallNotifier {
	return proxy.SlowCallNotifier{
		Threshold: time.Duration(s.UpstreamSlowThreshold),
		Always:    s.UpstreamSlowAlways,
	}
}
