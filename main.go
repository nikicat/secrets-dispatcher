// Stands between applications and the user's secrets and asks the user to
// approve each access. It guards three ways in: the Secret Service, the
// ssh-agent and gpg commit signing.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"sync"
	"time"

	"github.com/alecthomas/kong"
	"github.com/lmittmann/tint"
	"github.com/nikicat/secrets-dispatcher/internal/api"
	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/cli"
	"github.com/nikicat/secrets-dispatcher/internal/companion"
	"github.com/nikicat/secrets-dispatcher/internal/config"
	"github.com/nikicat/secrets-dispatcher/internal/daemon"
	"github.com/nikicat/secrets-dispatcher/internal/gpgsign"
	"github.com/nikicat/secrets-dispatcher/internal/httpproxy"
	"github.com/nikicat/secrets-dispatcher/internal/notification"
	"github.com/nikicat/secrets-dispatcher/internal/procutil"
	"github.com/nikicat/secrets-dispatcher/internal/proxy"
	"github.com/nikicat/secrets-dispatcher/internal/secretservice"
	"github.com/nikicat/secrets-dispatcher/internal/sender"
	"github.com/nikicat/secrets-dispatcher/internal/service"
	"github.com/nikicat/secrets-dispatcher/internal/sshagent"
	"github.com/nikicat/secrets-dispatcher/internal/unixsock"
	"gopkg.in/yaml.v3"
)

var (
	progName = filepath.Base(os.Args[0])
	version  = "dev" // injected via -ldflags "-X main.version=..."
)

func init() {
	// `go install module@version` builds without our Makefile ldflags; the
	// module version from build info is the next best truth.
	if version == "dev" {
		if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
			version = bi.Main.Version
		}
	}
}

func main() {
	if args, ok := gpgProgramArgs(os.Args[1:]); ok {
		os.Exit(int(gpgsign.Run(args, os.Stdin)))
	}
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

// Runs the command that args select.
func run(args []string) error {
	var c commandLine
	parser, err := newParser(&c)
	if err != nil {
		return err
	}
	kctx, err := parser.Parse(args)
	if err != nil {
		return err
	}
	stop := func() {}
	defer func() { stop() }()
	if err := kctx.BindSingletonProvider(func() context.Context {
		var ctx context.Context
		ctx, stop = procutil.ShutdownContext(context.Background())
		return ctx
	}); err != nil {
		return err
	}
	return kctx.Run()
}

// Returns the arguments that git passes to gpg-sign as its gpg.program, and
// whether args are such a call, which is any gpg-sign call but setup. They
// carry gpg's own flags, so they bypass the command-line parser (ADR 0008).
func gpgProgramArgs(args []string) ([]string, bool) {
	if len(args) == 0 || args[0] != gpgsign.Command {
		return nil, false
	}
	if len(args) > 1 && args[1] == gpgSignSetupCommand {
		return nil, false
	}
	return args[1:], true
}

// The one gpg-sign subcommand that the command-line parser handles.
const gpgSignSetupCommand = "setup"

// Returns the parser of the command line into c.
func newParser(c *commandLine) (*kong.Kong, error) {
	return kong.New(c,
		kong.Name(progName),
		kong.Description("Stands between applications and the user's secrets and asks the user to approve each access."),
		kong.ConfigureHelp(kong.HelpOptions{Compact: true}),
		helpVars(),
	)
}

// The values that the help texts in commandLine interpolate.
func helpVars() kong.Vars {
	return kong.Vars{
		"default_config":        config.DefaultPathHelp,
		"default_state_dir":     config.DefaultStateDirHelp,
		"default_listen":        config.DefaultListenAddr.String(),
		"log_levels":            config.LogLevels.String(),
		"default_log_level":     config.DefaultLogLevel.String(),
		"log_formats":           config.LogFormats.String(),
		"default_log_format":    config.DefaultLogFormat.String(),
		"default_timeout":       config.DefaultTimeout.String(),
		"default_history_limit": strconv.Itoa(config.DefaultHistoryLimit),
		"default_notifications": strconv.FormatBool(config.DefaultNotifications),
		"modes":                 service.Modes.String(),
		"default_mode":          service.DefaultMode.String(),
		"default_home_base":     companion.DefaultHomeBase,
		"backends":              service.BackendKeywords(),
	}
}

type commandLine struct {
	Serve     serveCmd               `cmd:"" help:"Start the proxy server and API."`
	Login     loginCmd               `cmd:"" help:"Generate a login URL for the web UI."`
	List      listCmd                `cmd:"" help:"List pending approval requests."`
	Show      showCmd                `cmd:"" help:"Show details of a request (pending or resolved)."`
	Approve   decideCmd[cli.Approve] `cmd:"" help:"Approve a pending request."`
	Deny      decideCmd[cli.Deny]    `cmd:"" help:"Deny a pending request."`
	History   historyCmd             `cmd:"" help:"Show resolved requests."`
	Config    configCmd              `cmd:"" help:"Show or manage configuration."`
	Try       tryCmd                 `cmd:"" help:"Reversible trial: take over the Secret Service, Ctrl-C restores everything."`
	Service   serviceCmd             `cmd:"" help:"Manage the systemd user service."`
	GPGSign   gpgSignCmd             `cmd:"" name:"gpg-sign" help:"GPG signing proxy, which git runs as gpg.program."`
	Provision provisionCmd           `cmd:"" help:"Provision companion user and deployment artifacts (requires root)."`
	Daemon    daemonCmd              `cmd:"" help:"Run companion daemon (registers on system D-Bus)."`
	Version   versionCmd             `cmd:"" help:"Print the version and exit."`
}

type loginCmd struct {
	settingsFlags
	listenFlag
}

func (c loginCmd) Run() error {
	endpoint, err := c.endpoint(c.Listen)
	if err != nil {
		return err
	}
	url, err := endpoint.Auth.GenerateLoginURL(endpoint.Addr)
	if err != nil {
		return fmt.Errorf("generate login URL: %w", err)
	}

	fmt.Println("Open this URL to access the Web UI:")
	fmt.Println(url)
	fmt.Println()
	fmt.Printf("(Single-use link; expires in %d minutes)\n", int(api.LoginLinkLifetime.Minutes()))

	// The URL is printed above, so a failed open needs no report.
	_ = notification.OpenURL(url)
	return nil
}

// The flags of a command that talks to serve's API.
type clientFlags struct {
	settingsFlags
	Server config.ListenAddr `placeholder:"ADDRESS" help:"API server address (default: ${default_listen})."`
	JSON   bool              `help:"Output as JSON."`
}

// Returns a client of serve's API. Errors as loadAPIEndpoint does.
func (f clientFlags) client() (*cli.Client, error) {
	endpoint, err := f.endpoint(f.Server)
	if err != nil {
		return nil, err
	}
	return cli.NewClient(endpoint.Addr, endpoint.Auth.Token()), nil
}

// Returns the formatter of the API's replies on stdout.
func (f clientFlags) formatter() cli.Formatter {
	if f.JSON {
		return cli.JSONFormatter{W: os.Stdout}
	}
	return cli.TextFormatter{W: os.Stdout}
}

// The positional argument of a command that acts on one request.
type requestArg struct {
	ID cli.IDPrefix `arg:"" name:"request-id" help:"The request's ID, or its start."`
}

type listCmd struct{ clientFlags }

func (c listCmd) Run(ctx context.Context) error {
	client, err := c.client()
	if err != nil {
		return err
	}
	requests, err := client.Pending(ctx)
	if err != nil {
		return err
	}
	return c.formatter().FormatPending(requests)
}

type showCmd struct {
	clientFlags
	requestArg
}

func (c showCmd) Run(ctx context.Context) error {
	client, err := c.client()
	if err != nil {
		return err
	}
	result, err := client.Find(ctx, c.ID)
	if err != nil {
		return err
	}
	return c.formatter().FormatEntry(result)
}

// A command that approves or denies a pending request, as its verdict type
// says.
type decideCmd[V cli.Verdict] struct {
	clientFlags
	requestArg
}

func (c decideCmd[V]) Run(ctx context.Context) error {
	client, err := c.client()
	if err != nil {
		return err
	}
	var v V
	id, err := client.Resolve(ctx, c.ID, v)
	if err != nil {
		return err
	}
	return c.formatter().FormatVerdict(v, id)
}

type historyCmd struct{ clientFlags }

func (c historyCmd) Run(ctx context.Context) error {
	client, err := c.client()
	if err != nil {
		return err
	}
	entries, err := client.History(ctx)
	if err != nil {
		return err
	}
	return c.formatter().FormatHistory(entries)
}

type configCmd struct {
	Show     configShowCmd     `cmd:"" help:"Show the current configuration."`
	Edit     configEditCmd     `cmd:"" help:"Edit config in $EDITOR and optionally restart service."`
	Validate configValidateCmd `cmd:"" help:"Validate config syntax and values."`
}

type configShowCmd struct {
	configFlag
	Defaults bool `help:"Show all fields with program defaults filled in and presets merged."`
}

func (c configShowCmd) Run() error {
	source, err := c.source()
	if err != nil {
		return err
	}
	cfg, err := source.Load()
	if err != nil {
		return err
	}
	var shown any = cfg
	if c.Defaults {
		if shown, err = cfg.WithDefaults(); err != nil {
			return err
		}
	}

	fmt.Fprintf(os.Stderr, "# %s\n", source.File)

	out, err := yaml.Marshal(shown)
	if err != nil {
		return err
	}
	_, err = os.Stdout.Write(out)
	return err
}

type configEditCmd struct{ configFlag }

func (c configEditCmd) Run(ctx context.Context) error {
	source, err := c.source()
	if err != nil {
		return err
	}
	path := source.File

	if err := path.CreateDir(); err != nil {
		return fmt.Errorf("create config directory: %w", err)
	}

	// The file may not exist yet.
	before, _ := path.ReadFile()

	editor, err := editorFromEnv()
	if err != nil {
		return err
	}
	// Not tied to ctx: Ctrl-C reaches the editor itself.
	cmd := exec.Command(editor, path.String())
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("editor exited with error: %w", err)
	}

	after, err := path.ReadFile()
	if err != nil {
		return fmt.Errorf("read config after edit: %w", err)
	}

	if string(before) == string(after) {
		fmt.Fprintln(os.Stderr, "config unchanged")
		return nil
	}

	if err := c.validate(); err != nil {
		fmt.Fprintf(os.Stderr, "warning: config has errors: %v\n", err)
		fmt.Fprintln(os.Stderr, "the file was saved but may not load correctly")
		return nil
	}

	fmt.Fprintln(os.Stderr, "config updated")

	if !confirm("restart secrets-dispatcher service?") {
		return nil
	}
	if err := service.RestartProxy(ctx); err != nil {
		return fmt.Errorf("restart service: %w", err)
	}
	fmt.Fprintln(os.Stderr, "service restarted")
	return nil
}

// Returns the editor that $EDITOR, or else $VISUAL, names. Errors when neither
// is set.
func editorFromEnv() (string, error) {
	for _, name := range []string{"EDITOR", "VISUAL"} {
		if editor := os.Getenv(name); editor != "" {
			return editor, nil
		}
	}
	return "", errors.New("$EDITOR is not set")
}

// Asks the user the question on stderr, and reports whether they answered y.
func confirm(question string) bool {
	fmt.Fprintf(os.Stderr, "%s [y/N] ", question)
	var answer string
	fmt.Scanln(&answer)
	return answer == "y" || answer == "Y"
}

type configValidateCmd struct{ configFlag }

func (c configValidateCmd) Run() error {
	if err := c.validate(); err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "config ok")
	return nil
}

type tryCmd struct {
	DryRun bool        `help:"Print what the trial would change, then exit without changing anything."`
	Config config.Path `placeholder:"FILE" help:"Base config file the trial copies settings from, never modified (default: ${default_config})."`
	backendFlag
	narrationFlag
}

func (c tryCmd) Run(ctx context.Context) error {
	return service.Try(ctx, service.TryOptions{
		ConfigPath: c.Config,
		Backend:    c.Backend,
		DryRun:     c.DryRun,
		Narration:  c.narration(),
	})
}

type serviceCmd struct {
	Install   serviceInstallCmd   `cmd:"" help:"Install and enable the systemd user service."`
	Uninstall serviceUninstallCmd `cmd:"" help:"Stop, disable, and remove the systemd user service."`
	Status    serviceStatusCmd    `cmd:"" help:"Doctor-style health report: name owner, unit states, mask/demotion consistency."`
}

type serviceInstallCmd struct {
	Start bool `default:"true" negatable:"" help:"Start the service now. Otherwise it starts at the next login."`
	configFlag
	Mode *service.Mode `placeholder:"MODE" help:"Topology mode: ${modes} (default: the installed mode, or ${default_mode}). local gates this desktop, remote serves secrets to remote hosts, and full does both."`
	backendFlag
	DryRun bool `help:"Print what the install would change, then exit without changing anything."`
	narrationFlag
}

func (c serviceInstallCmd) Run(ctx context.Context) error {
	opts := service.Options{
		Config:    c.Config,
		Start:     c.Start,
		Mode:      c.Mode,
		Backend:   c.Backend,
		Narration: c.narration(),
	}
	if c.DryRun {
		return service.PrintPlan(ctx, opts)
	}
	return service.Install(ctx, opts)
}

type serviceUninstallCmd struct{ narrationFlag }

func (c serviceUninstallCmd) Run(ctx context.Context) error {
	if err := service.Uninstall(ctx, c.narration()); err != nil {
		return err
	}
	fmt.Println("✓ Uninstalled — stock Secret Service restored")
	return nil
}

type serviceStatusCmd struct{}

func (serviceStatusCmd) Run(ctx context.Context) error { return service.Status(ctx) }

type gpgSignCmd struct {
	Setup gpgSignSetupCmd `cmd:"" help:"Configure git to use secrets-dispatcher for GPG signing."`
}

type gpgSignSetupCmd struct {
	Local        bool          `help:"Configure per-repo (--local) instead of --global."`
	RemoteSocket unixsock.Path `type:"path" default:"" placeholder:"SOCKET" help:"Sign through this forwarded remote socket (docs/REMOTE-PROXY.md)."`
}

func (c gpgSignSetupCmd) Run() error {
	scope := gpgsign.ScopeGlobal
	if c.Local {
		scope = gpgsign.ScopeLocal
	}
	return gpgsign.SetupGitConfig(scope, c.RemoteSocket)
}

// Sets up the companion user's deployment, or checks an existing one.
type provisionCmd struct {
	User          string `env:"SUDO_USER" placeholder:"USER" help:"Desktop username to provision the companion for."`
	CompanionName string `placeholder:"NAME" help:"Override companion username (default: secrets-{user})."`
	HomeBase      string `placeholder:"DIR" help:"Parent directory for companion homes (default: ${default_home_base})."`
	Check         bool   `help:"Validate deployment instead of provisioning."`
}

func (c provisionCmd) Run() error {
	cfg := companion.Config{
		DesktopUser:   c.User,
		CompanionName: c.CompanionName,
		HomeBase:      c.HomeBase,
	}
	if !c.Check {
		return companion.Provision(cfg)
	}
	results := companion.Check(cfg)
	for _, r := range results {
		fmt.Println(r)
	}
	if !companion.AllPass(results) {
		return errors.New("the deployment check failed")
	}
	return nil
}

// Serves net.mowaka.SecretsDispatcher1 on D-Bus until SIGTERM or SIGINT.
type daemonCmd struct {
	BusAddress string `placeholder:"ADDRESS" help:"D-Bus address to connect to (default: the system bus)."`
	logFlags
}

func (c daemonCmd) Run(ctx context.Context) error {
	setDefaultLogger(c.LogLevel, c.LogFormat)
	return daemon.Run(ctx, daemon.Config{
		Bus:     c.bus(),
		Version: version,
	})
}

func (c daemonCmd) bus() daemon.Bus {
	if c.BusAddress == "" {
		return daemon.SystemBus{}
	}
	return daemon.BusAt(c.BusAddress)
}

type versionCmd struct{}

func (versionCmd) Run() error {
	fmt.Println(version)
	return nil
}

// Runs the dispatcher until SIGINT or SIGTERM.
type serveCmd struct {
	serveFlags
	APIOnly bool `help:"Run only the API server (for testing)."`
}

func (c serveCmd) Run(ctx context.Context) error {
	cfg, err := c.merged()
	if err != nil {
		return err
	}
	settings, err := cfg.Resolve()
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}

	setDefaultLogger(settings.Serve.LogLevel, settings.Serve.LogFormat)
	cfg.Serve.WarnIgnoredKeys()

	// The function run cancels ctx only after Run returns. Stopping this
	// AfterFunc first means a return without a signal logs nothing.
	defer context.AfterFunc(ctx, func() {
		slog.Info("received signal, shutting down", "cause", context.Cause(ctx))
	})()

	d := dispatcher{settings: settings, approvals: approval.NewManager(settings.Serve.ManagerConfig())}
	notifier := d.desktopNotifier()
	defer d.startNotifications(ctx, notifier)()
	slowCalls := d.slowCallNotifier(notifier)

	stateDir, err := settings.StateDir.OrDefault()
	if err != nil {
		return err
	}
	auth, err := api.NewAuth(stateDir)
	if err != nil {
		return fmt.Errorf("create auth: %w", err)
	}
	chains, err := sender.NewChainReader(settings.Serve.ChainEnd())
	if err != nil {
		return err
	}
	factory := proxy.NewFactory(settings.Serve.Upstream.Bus.Connect, d.approvals, slowCalls, chains)
	down, err := newDownstreams(settings.Serve.Downstream, factory)
	if err != nil {
		return err
	}
	runners := down.Runners()
	if run := d.sshRunner(chains); run != nil {
		runners = append(runners, run)
	}

	apiServer, err := api.NewServer(api.ServerConfig{
		Addr:              settings.Listen,
		Manager:           d.approvals,
		Auth:              auth,
		SlowCalls:         slowCalls,
		Chains:            chains,
		NotificationDelay: time.Duration(settings.Serve.NotificationDelay),
	}, down)
	if err != nil {
		return fmt.Errorf("create API server: %w", err)
	}
	if !c.APIOnly {
		if err := serveAPISocket(apiServer); err != nil {
			return err
		}
	}
	if err := apiServer.Start(); err != nil {
		return fmt.Errorf("start API server: %w", err)
	}
	slog.Info("API server started",
		"url", apiServer.Addr().BaseURL(),
		"cookie_file", stateDir.Cookie())
	defer shutdownAPI(apiServer)
	// Before the API shuts down, which waits for the requests that wait for the user.
	defer d.approvals.Close()

	if c.APIOnly {
		slog.Info("running in API-only mode (no D-Bus proxy)")
		<-ctx.Done()
		return nil
	}

	if err := d.serveRemotes(apiServer); err != nil {
		return fmt.Errorf("open remote socket: %w", err)
	}
	d.serveRemoteProxies(ctx, apiServer)
	down.Subscribe(apiServer.WSHandler())

	slog.Info("starting proxy topology",
		"upstream", settings.Serve.Upstream.Bus.Type(),
		"downstreams", len(settings.Serve.Downstream))
	runAll(ctx, runners)
	return nil
}

// What serve's steps share for the life of the process.
type dispatcher struct {
	settings  *config.Settings
	approvals *approval.Manager
}

// Starts desktop notifications of the manager's requests, unless notifier is
// nil. Returns a func that stops the notifications.
func (d dispatcher) startNotifications(ctx context.Context, notifier *notification.DBusNotifier) func() {
	if notifier == nil {
		return func() {}
	}
	handler := notification.NewHandler(notifier, d.approvals, notification.HandlerConfig{
		ListenAddr:        d.settings.Listen,
		ShowPIDs:          d.settings.Serve.ShowPIDs,
		NotificationDelay: time.Duration(d.settings.Serve.NotificationDelay),
	})
	d.approvals.Subscribe(handler)
	go handler.ListenActions(ctx, notifier.Actions())
	slog.Debug("desktop notifications enabled")
	return notifier.Stop
}

// Returns the notifier of slow calls, which shows them through notifier. A nil
// notifier shows none.
func (d dispatcher) slowCallNotifier(notifier *notification.DBusNotifier) proxy.SlowCallNotifier {
	slowCalls := d.settings.Serve.SlowCallNotifier()
	if notifier != nil {
		slowCalls.Notifier = notification.NewSlowUpstreamNotifier(notifier)
	}
	return slowCalls
}

// Returns the desktop notifier, or nil when the settings turn notifications
// off or the notifier cannot be made. A notifier that cannot be made is
// logged.
func (d dispatcher) desktopNotifier() *notification.DBusNotifier {
	if !d.settings.Serve.Notifications {
		return nil
	}
	notifier, err := notification.NewDBusNotifier()
	if err != nil {
		slog.Warn("failed to create desktop notifier, notifications disabled", "error", err)
		return nil
	}
	return notifier
}

// Returns the runner of the SSH agent proxy, or nil when it is not configured
// or has no upstream agent.
func (d dispatcher) sshRunner(chains sender.ChainReader) runner {
	ssh := d.settings.SSH
	if ssh == nil {
		return nil
	}
	if ssh.Upstream == "" {
		slog.Error("SSH agent proxy enabled but no upstream socket (set ssh.upstream in config or SSH_AUTH_SOCK)")
		return nil
	}
	slog.Info("SSH agent proxy configured", "listen", ssh.Listen, "upstream", ssh.Upstream)
	return sshagent.NewServer(*ssh, d.approvals, chains, slog.Default()).Run
}

// Serves the API socket in the runtime directory. Without a runtime directory
// it logs a warning and serves none.
func serveAPISocket(apiServer *api.Server) error {
	runtimeDir, err := config.LookupRuntimeDir()
	if err != nil {
		slog.Warn("the API socket will not be created", "error", err)
		return nil
	}
	if err := apiServer.ServeAPISocket(runtimeDir); err != nil {
		return fmt.Errorf("open API socket: %w", err)
	}
	slog.Info("API socket ready", "socket", runtimeDir.APISocket())
	return nil
}

// Shuts the API server down, waiting up to 5 seconds for its requests.
func shutdownAPI(apiServer *api.Server) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	apiServer.Shutdown(ctx)
}

// Runs every runner until all of them return, logging their errors.
func runAll(ctx context.Context, runners []runner) {
	var wg sync.WaitGroup
	for i, run := range runners {
		wg.Go(func() {
			if err := run(ctx); err != nil && !errors.Is(err, context.Canceled) {
				slog.Error("runner error", "index", i, "error", err)
			}
		})
	}
	wg.Wait()
}

// Opens the signing socket of every configured remote.
func (d dispatcher) serveRemotes(apiServer *api.Server) error {
	for _, remote := range d.settings.Serve.Remotes {
		socket, err := apiServer.ServeRemote(remote.Name)
		if err != nil {
			return err
		}
		slog.Info("remote signing socket ready", "remote", remote.Name, "socket", socket)
	}
	return nil
}

// Opens the HTTP proxy socket of every configured remote when HTTP APIs are
// configured (ADR 0014). Every failure is logged. When the backend cannot be
// reached or its items cannot be loaded, no remote gets a proxy. A remote
// whose socket does not open gets no proxy, and the others still get theirs.
func (d dispatcher) serveRemoteProxies(ctx context.Context, apiServer *api.Server) {
	s := d.settings.Serve
	if len(s.HTTPAPIs) == 0 || len(s.Remotes) == 0 {
		return
	}
	handlers, err := d.remoteProxyHandlers(ctx)
	if err != nil {
		// ponytail: the proxy stays off until the daemon restarts, e.g. after
		// the backend is unlocked. The daemon still gates secrets. Retry when
		// the backend unlocks if restarts prove a chore.
		slog.Error("the HTTP proxy is off", "error", err)
		return
	}
	for remote, h := range handlers {
		socket, err := apiServer.ServeRemoteProxy(remote, h)
		if err != nil {
			slog.Error("the HTTP proxy is off", "remote", remote, "error", err)
			continue
		}
		slog.Info("remote HTTP proxy socket ready", "remote", remote, "socket", socket)
	}
}

// Returns the proxy handler of each remote. Errors when the backend does not
// connect, or when the APIs or the client secrets do not load.
func (d dispatcher) remoteProxyHandlers(ctx context.Context) (_ map[approval.RemoteName]http.Handler, err error) {
	s := d.settings.Serve
	conn, err := s.Upstream.Bus.Connect()
	if err != nil {
		return nil, fmt.Errorf("connect to the backend: %w", err)
	}
	defer func() {
		if err != nil {
			conn.Close()
		}
	}()
	px, err := httpproxy.New(ctx, httpproxy.Config{Backend: secretservice.NewClient(conn), Manager: d.approvals, APIs: s.HTTPAPIs})
	if err != nil {
		return nil, err
	}
	handlers := map[approval.RemoteName]http.Handler{}
	for _, remote := range s.Remotes {
		if handlers[remote.Name], err = px.Handler(ctx, remote.Name); err != nil {
			return nil, err
		}
	}
	return handlers, nil
}

// Makes the default logger write records at the given level and above to
// stderr, in the given format. Under systemd, text has no colors and no times,
// since the journal adds its own times.
func setDefaultLogger(level config.LogLevel, format config.LogFormat) {
	var handler slog.Handler
	if format.OrDefault() == config.LogJSON {
		handler = slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: level.Level()})
	} else {
		underSystemd := os.Getenv("INVOCATION_ID") != ""
		opts := &tint.Options{
			Level:      level.Level(),
			TimeFormat: time.TimeOnly,
			NoColor:    underSystemd,
		}
		if underSystemd {
			opts.ReplaceAttr = func(groups []string, a slog.Attr) slog.Attr {
				if a.Key == slog.TimeKey {
					return slog.Attr{}
				}
				return a
			}
		}
		handler = tint.NewTextHandler(os.Stderr, opts)
	}
	slog.SetDefault(slog.New(handler))
}

type apiEndpoint struct {
	Addr config.ListenAddr
	Auth *api.Auth
}

// Returns the address of serve's API and the master token that clients send
// to it (ADR 0006), both found from the given settings. Errors when serve has
// not yet written a token in the state directory.
func loadAPIEndpoint(cfg *config.Config) (apiEndpoint, error) {
	dir, err := cfg.StateDir.OrDefault()
	if err != nil {
		return apiEndpoint{}, err
	}
	auth, err := api.LoadAuth(dir)
	if errors.Is(err, os.ErrNotExist) {
		return apiEndpoint{}, fmt.Errorf("no cookie file at %s\nStart the service first with: %s %s", dir.Cookie(), progName, config.ServeCommand)
	}
	if err != nil {
		return apiEndpoint{}, fmt.Errorf("load auth: %w", err)
	}
	return apiEndpoint{Addr: cfg.Listen.OrDefault(), Auth: auth}, nil
}
