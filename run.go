package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"syscall"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/certdir"
	"github.com/nikicat/secrets-dispatcher/internal/config"
	"github.com/nikicat/secrets-dispatcher/internal/httpproxy"
	"github.com/nikicat/secrets-dispatcher/internal/netns"
	"github.com/nikicat/secrets-dispatcher/internal/secretservice"
)

type runCmd struct {
	Profile   approval.ProfileName            `required:"" help:"The profile whose namespace the command runs in."`
	SecretEnv map[envVar]approval.HTTPAPIName `name:"secret-env" placeholder:"VAR=API" help:"Sets VAR to the profile's client secret for API."`
	Command   []string                        `arg:"" passthrough:"" help:"The command and its arguments."`
}

// Runs the command in the profile's namespace, with the proxy, its CAs and the
// requested client secrets in its environment (ADR 0022). Outside the
// namespace it runs itself again under nsenter.
func (c runCmd) Run(ctx context.Context) error {
	rd, err := config.LookupRuntimeDir()
	if err != nil {
		return err
	}
	profile := rd.Profile(c.Profile)
	if !inJoinedNamespace() {
		return joinNamespace(profile.Namespace())
	}
	env, err := c.environment(ctx, profile)
	if err != nil {
		return err
	}
	return execvpe(c.argv(), toolEnviron(currentEnviron(), env...))
}

// Returns the inherited environment with the entries, and without
// otherProxyVars or joinedNetnsVar.
func toolEnviron(inherited environ, entries ...envEntry) environ {
	return inherited.without(joinedNetnsVar).without(otherProxyVars...).with(entries...)
}

// Returns the command without the "--" that kong passes through.
func (c runCmd) argv() []string {
	if len(c.Command) > 0 && c.Command[0] == "--" {
		return c.Command[1:]
	}
	return c.Command
}

// Checks whether this process is in the namespace that joinNamespace joined.
func inJoinedNamespace() bool {
	ours, err := netns.SelfNet.ID()
	return err == nil && ours.String() == joinedNetnsVar.value()
}

// Replaces this process with nsenter, which runs this command again in the
// namespace.
func joinNamespace(dir netns.Dir) error {
	id, err := dir.Net().ID()
	if err != nil {
		return fmt.Errorf("no namespace; is the profile in serve.profiles, and the daemon running? %w", err)
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	return execvpe(dir.EnterCommand(append([]string{self}, os.Args[1:]...)...), currentEnviron().with(joinedNetnsVar.entry(id.String())))
}

// Replaces this process with argv, looking argv[0] up in PATH, and gives it env.
func execvpe(argv []string, env environ) error {
	path, err := exec.LookPath(argv[0])
	if err != nil {
		return err
	}
	return syscall.Exec(path, argv, env)
}

// Returns the entries that point the command at the proxy, at its CAs and at
// the requested client secrets.
func (c runCmd) environment(ctx context.Context, profile config.ProfileDir) ([]envEntry, error) {
	cas, err := httpproxy.FetchCAs(ctx, netns.ProxyURL)
	if err != nil {
		return nil, fmt.Errorf("the proxy's CAs: %w", err)
	}
	dir := profile.CADir()
	if err := dir.Write(cas); err != nil {
		return nil, err
	}
	secrets, err := c.secrets(ctx)
	if err != nil {
		return nil, err
	}
	return append(proxyEnv(dir), secrets...), nil
}

// Returns the entries that send a tool through the proxy and trust its CAs
// (ADR 0022).
func proxyEnv(cas certdir.Dir) []envEntry {
	return []envEntry{httpsProxyVar.entry(netns.ProxyURL), sslCertDirVar.entry(cas), gitCAPathVar.entry(cas)}
}

// Returns the entries that set the requested variables to the profile's
// client secrets, read from the Secret Service.
func (c runCmd) secrets(ctx context.Context) ([]envEntry, error) {
	if len(c.SecretEnv) == 0 {
		return nil, nil
	}
	conn, err := config.SessionBus{}.Connect()
	if err != nil {
		return nil, err
	}
	defer conn.Close() //nolint:errcheck // only read from
	ss := secretservice.NewClient(conn)
	var entries []envEntry
	for v, api := range c.SecretEnv {
		secret, err := httpproxy.ReadClientSecret(ctx, ss, httpproxy.ProfileChannel(c.Profile), api)
		if err != nil {
			return nil, fmt.Errorf("%s: the client secret for %s: %w", v, api, err)
		}
		entries = append(entries, v.entry(secret))
	}
	return entries, nil
}
