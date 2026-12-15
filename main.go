// Stands between applications and the user's secrets and asks the user to
// approve each access. It guards three ways in: the Secret Service, the
// ssh-agent and gpg commit signing.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"sync"
	"time"

	"github.com/alecthomas/kong"
	"github.com/lmittmann/tint"
	"github.com/mdp/qrterminal/v3"
	"github.com/nikicat/secrets-dispatcher/internal/api"
	"github.com/nikicat/secrets-dispatcher/internal/apiclient"
	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/cli"
	"github.com/nikicat/secrets-dispatcher/internal/config"
	"github.com/nikicat/secrets-dispatcher/internal/gpgsign"
	"github.com/nikicat/secrets-dispatcher/internal/httpproxy"
	"github.com/nikicat/secrets-dispatcher/internal/keyringrelay"
	"github.com/nikicat/secrets-dispatcher/internal/netns"
	"github.com/nikicat/secrets-dispatcher/internal/notification"
	"github.com/nikicat/secrets-dispatcher/internal/procutil"
	"github.com/nikicat/secrets-dispatcher/internal/proxy"
	"github.com/nikicat/secrets-dispatcher/internal/pushnotify"
	"github.com/nikicat/secrets-dispatcher/internal/secretservice"
	"github.com/nikicat/secrets-dispatcher/internal/sender"
	"github.com/nikicat/secrets-dispatcher/internal/service"
	"github.com/nikicat/secrets-dispatcher/internal/sshagent"
	"github.com/nikicat/secrets-dispatcher/internal/unixsock"
	"github.com/nikicat/secrets-dispatcher/internal/websession"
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
	if netns.IsHelper(os.Args[1:]) {
		os.Exit(netns.Helper())
	}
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
		"default_session_name":  string(config.DefaultSessionName),
		"modes":                 service.Modes.String(),
		"default_mode":          service.DefaultMode.String(),
		"backends":              service.BackendKeywords(),
	}
}

type commandLine struct {
	Serve        serveCmd               `cmd:"" help:"Start the proxy server and API."`
	Login        loginCmd               `cmd:"" help:"Generate a login URL for the web UI."`
	Sessions     sessionsCmd            `cmd:"" help:"List or revoke the web UI's browser sessions."`
	List         listCmd                `cmd:"" help:"List pending approval requests."`
	Show         showCmd                `cmd:"" help:"Show details of a request (pending or resolved)."`
	Approve      decideCmd[cli.Approve] `cmd:"" help:"Approve a pending request."`
	Deny         decideCmd[cli.Deny]    `cmd:"" help:"Deny a pending request."`
	History      historyCmd             `cmd:"" help:"Show resolved requests."`
	Config       configCmd              `cmd:"" help:"Show or manage configuration."`
	Try          tryCmd                 `cmd:"" help:"Reversible trial: take over the Secret Service, Ctrl-C restores everything."`
	Service      serviceCmd             `cmd:"" help:"Manage the systemd user service."`
	GPGSign      gpgSignCmd             `cmd:"" name:"gpg-sign" help:"GPG signing proxy, which git runs as gpg.program."`
	Run          runCmd                 `cmd:"" help:"Run a command in a profile's namespace, through the HTTP proxy."`
	ClientSecret clientSecretCmd        `cmd:"" name:"client-secret" help:"Print a client's secret for an API of the HTTP proxy."`
	Version      versionCmd             `cmd:"" help:"Print the version and exit."`
}

type loginCmd struct {
	settingsFlags
	listenFlag
	Name   approval.SessionName `arg:"" optional:"" default:"${default_session_name}" help:"The session's name, which sessions list shows and history records. A live session of that name ends."`
	Remote bool                 `help:"Print a QR code of a login link on the HTTPS listener (serve.https), for a browser on another host to scan. Never log in a browser on a host that sends requests (ADR 0011)."`
}

func (c loginCmd) Run(ctx context.Context) error {
	endpoint, err := c.endpoint(c.Listen)
	if err != nil {
		return err
	}
	target := c.target()
	base, err := target.base(ctx, endpoint)
	if err != nil {
		return err
	}
	url, err := endpoint.Auth.GenerateLoginURL(base, c.Name)
	if err != nil {
		return fmt.Errorf("generate login URL: %w", err)
	}
	target.present(url)
	return nil
}

func (c loginCmd) target() loginTarget {
	if c.Remote {
		return remoteBrowser{}
	}
	return localBrowser{}
}

// The browser that opens a login link: on this host, or on another.
type loginTarget interface {
	// Returns the root URL of the web UI that the link opens.
	base(ctx context.Context, endpoint apiEndpoint) (apiclient.BaseURL, error)
	// Shows the link to the user.
	present(url string)
}

type localBrowser struct{}

func (localBrowser) base(_ context.Context, endpoint apiEndpoint) (apiclient.BaseURL, error) {
	return endpoint.Addr.BaseURL(), nil
}

func (localBrowser) present(url string) {
	fmt.Println("Open this URL to access the Web UI:")
	printLoginLink(url)
	// The URL is printed above, so a failed open needs no report.
	_ = notification.OpenURL(url)
}

// A browser on another host, which reaches serve on its HTTPS listener.
type remoteBrowser struct{}

func (remoteBrowser) base(ctx context.Context, endpoint apiEndpoint) (apiclient.BaseURL, error) {
	return endpoint.client().HTTPSURL(ctx)
}

func (remoteBrowser) present(url string) {
	fmt.Println("Scan this code on the other host to open the Web UI:")
	qrterminal.GenerateHalfBlock(url, qrterminal.L, os.Stdout)
	printLoginLink(url)
}

func printLoginLink(url string) {
	fmt.Println(url)
	fmt.Println()
	fmt.Printf("(Single-use link; expires in %d minutes)\n", int(api.LoginLinkLifetime.Minutes()))
}

// The flags of a command that talks to serve's API.
type apiFlags struct {
	settingsFlags
	Server config.ListenAddr `placeholder:"ADDRESS" help:"API server address (default: ${default_listen})."`
}

// The flags of a command that talks to serve's API and prints its reply.
type clientFlags struct {
	apiFlags
	JSON bool `help:"Output as JSON."`
}

// Returns a client of serve's API. Errors as loadAPIEndpoint does.
func (f apiFlags) client() (*cli.Client, error) {
	endpoint, err := f.endpoint(f.Server)
	if err != nil {
		return nil, err
	}
	return endpoint.client(), nil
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

type sessionsCmd struct {
	List   sessionsListCmd   `cmd:"" default:"withargs" help:"List the live browser sessions."`
	Revoke sessionsRevokeCmd `cmd:"" help:"End a browser session, and close its open pages' connections."`
}

type sessionsListCmd struct{ clientFlags }

func (c sessionsListCmd) Run(ctx context.Context) error {
	client, err := c.client()
	if err != nil {
		return err
	}
	sessions, err := client.Sessions(ctx)
	if err != nil {
		return err
	}
	return c.formatter().FormatSessions(sessions)
}

type sessionsRevokeCmd struct {
	apiFlags
	Name approval.SessionName `arg:"" help:"The session's name."`
}

func (c sessionsRevokeCmd) Run(ctx context.Context) error {
	client, err := c.client()
	if err != nil {
		return err
	}
	return client.Revoke(ctx, c.Name)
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

	// Before anything that reads the backend, which PAM's relayed connection may be unlocking.
	relay, err := inheritedKeyringRelay()
	if err != nil {
		return err
	}
	defer startKeyringRelay(ctx, relay)()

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
	vapidKey, err := stateDir.VAPIDKey().ReadOrCreate()
	if err != nil {
		return fmt.Errorf("load the VAPID key: %w", err)
	}
	sessions, closeSessions, err := openSessions(ctx, stateDir, time.Duration(settings.Serve.SessionIdle))
	if err != nil {
		return err
	}
	defer closeSessions()
	pushes := pushnotify.NewSender(sessions, vapidKey, time.Duration(settings.Serve.NotificationDelay))
	d.approvals.Subscribe(pushes)
	// After approvals.Close, so it waits for the ended pushes of the requests that shutdown ends.
	defer pushes.Close()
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
		Sessions:          sessions,
		SlowCalls:         slowCalls,
		Chains:            chains,
		NotificationDelay: time.Duration(settings.Serve.NotificationDelay),
		HTTPS:             settings.Serve.HTTPS,
		VAPIDPublicKey:    vapidKey.PublicKey(),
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
	if url, ok := apiServer.HTTPSURL(); ok {
		slog.Info("HTTPS listener started", "url", url)
	}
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
	d.serveProxies(apiServer)
	down.Subscribe(apiServer.WSHandler())

	slog.Info("starting proxy topology",
		"upstream", settings.Serve.Upstream.Bus.Type(),
		"downstreams", len(settings.Serve.Downstream))
	startAll(ctx, runners)()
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
		WebUI:             d.settings.Listen.BaseURL(),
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

// Opens the browser sessions in the state directory (ADR 0025), each ending
// after the given idle time. Returns a func that closes them and logs a failure.
func openSessions(ctx context.Context, stateDir config.StateDir, idle time.Duration) (*websession.Store, func(), error) {
	sessions, err := websession.Open(ctx, stateDir.Sessions(), idle)
	if err != nil {
		return nil, nil, fmt.Errorf("open the browser sessions: %w", err)
	}
	return sessions, func() {
		if err := sessions.Close(); err != nil {
			slog.Warn("Close the browser sessions", "error", err)
		}
	}, nil
}

// Starts relay and returns a func that stops it and waits until it returns.
func startKeyringRelay(ctx context.Context, relay keyringrelay.Relay) (stop func()) {
	ctx, cancel := context.WithCancel(ctx)
	wait := startAll(ctx, []runner{relay.Run})
	return func() {
		cancel()
		wait()
	}
}

// Returns the relay of the keyring sockets that systemd passed serve (ADR 0027).
// Without a runtime directory, systemd passed none.
func inheritedKeyringRelay() (keyringrelay.Relay, error) {
	runtimeDir, err := config.LookupRuntimeDir()
	if err != nil {
		return keyringrelay.Relay{}, nil
	}
	relay, err := keyringrelay.Inherited(runtimeDir.KeyringControlDir())
	if err != nil {
		return keyringrelay.Relay{}, fmt.Errorf("keyring relay: %w", err)
	}
	return relay, nil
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

// Starts every runner and returns a func that waits until all of them return.
// Logs their errors.
func startAll(ctx context.Context, runners []runner) (wait func()) {
	var wg sync.WaitGroup
	for i, run := range runners {
		wg.Go(func() {
			if err := run(ctx); err != nil && !errors.Is(err, context.Canceled) {
				slog.Error("runner error", "index", i, "error", err)
			}
		})
	}
	return wg.Wait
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

const proxyOff = "the HTTP proxy is off"

// Serves the HTTP proxy to each remote (ADR 0014) and profile (ADR 0022) when
// ServeSettings.ServesHTTPProxy. Logs each failure, which affects only its
// remote or profile, or every one when the backend's bus does not connect.
func (d dispatcher) serveProxies(apiServer *api.Server) {
	s := d.settings.Serve
	if !s.ServesHTTPProxy() {
		return
	}
	conn, err := s.Upstream.Bus.Connect()
	if err != nil {
		slog.Error(proxyOff, "error", fmt.Errorf("connect to the backend: %w", err))
		return
	}
	px := httpproxy.NewLazy(httpproxy.Config{Backend: secretservice.NewClient(conn), Manager: d.approvals, APIs: s.HTTPAPIs})
	for _, remote := range s.Remotes {
		socket, err := apiServer.ServeRemoteProxy(remote.Name, px)
		if err != nil {
			slog.Error(proxyOff, "remote", remote.Name, "error", err)
			continue
		}
		slog.Info("remote HTTP proxy socket ready", "remote", remote.Name, "socket", socket)
	}
	for _, profile := range s.Profiles {
		dir, err := apiServer.ServeProfileProxy(profile.Name, px)
		if err != nil {
			slog.Error(proxyOff, "profile", profile.Name, "error", err)
			continue
		}
		slog.Info("profile HTTP proxy ready", "profile", profile.Name, "dir", dir, "addr", netns.ProxyAddr)
	}
}

// Makes the default logger write records at the given level and above to
// stderr, in the given format. Under systemd, text has no colors and no times,
// since the journal adds its own times.
func setDefaultLogger(level config.LogLevel, format config.LogFormat) {
	var handler slog.Handler
	if format == config.LogJSON {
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

func (e apiEndpoint) client() *cli.Client {
	return cli.NewClient(e.Addr, e.Auth.Token())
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
