package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"syscall"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/certdir"
	"github.com/nikicat/secrets-dispatcher/internal/config"
	"github.com/nikicat/secrets-dispatcher/internal/httpproxy"
	"github.com/nikicat/secrets-dispatcher/internal/netns"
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
	if !joinedNetnsVar.namesOurs() {
		return joinNamespace(profile.Namespace())
	}
	cas := profile.CADir()
	if err := installCAs(ctx, cas); err != nil {
		return err
	}
	env, err := c.environment(ctx, cas)
	if err != nil {
		return err
	}
	return execvpe(c.argv(), toolEnviron(currentEnviron(), env...))
}

// Returns the inherited environment with the entries, and without
// otherProxyVars or joinedNetnsVar.
func toolEnviron(inherited environ, entries ...envEntry) environ {
	return joinedNetnsVar.clear(inherited).without(otherProxyVars...).with(entries...)
}

// Returns the command without the "--" that kong passes through.
func (c runCmd) argv() []string {
	if len(c.Command) > 0 && c.Command[0] == "--" {
		return c.Command[1:]
	}
	return c.Command
}

// Replaces this process with nsenter, which runs this command again in the
// namespace.
func joinNamespace(dir netns.Dir) error {
	id, err := dir.Net().ID()
	if err != nil {
		return fmt.Errorf("no namespace; is the profile in serve.profiles, and the daemon running? %w", err)
	}
	self, err := selfCommand()
	if err != nil {
		return err
	}
	return execvpe(dir.EnterCommand(self...), currentEnviron().with(joinedNetnsVar.entry(id)))
}

// Returns the command that runs this invocation again.
func selfCommand() ([]string, error) {
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	return append([]string{self}, os.Args[1:]...), nil
}

// Replaces this process with argv, looking argv[0] up in PATH, and gives it env.
func execvpe(argv []string, env environ) error {
	path, err := exec.LookPath(argv[0])
	if err != nil {
		return err
	}
	return syscall.Exec(path, argv, env)
}

// Writes the proxy's CAs into the directory (ADR 0022). The request for them
// loads the profile's proxy handler, as LazyProxy.Handler says.
func installCAs(ctx context.Context, dir certdir.Dir) error {
	cas, err := httpproxy.FetchCAs(ctx, netns.ProxyURL)
	if err != nil {
		return fmt.Errorf("the proxy's CAs: %w", err)
	}
	return dir.Write(cas)
}

// Returns the entries that point the command at the proxy, at the CAs and at
// the requested client secrets.
func (c runCmd) environment(ctx context.Context, cas certdir.Dir) ([]envEntry, error) {
	secrets, err := c.secrets(ctx)
	if err != nil {
		return nil, err
	}
	return append(proxyEnv(cas), secrets...), nil
}

// Returns the entries that send a tool through the proxy and trust its CAs
// (ADR 0022).
func proxyEnv(cas certdir.Dir) []envEntry {
	return []envEntry{httpsProxyVar.entry(netns.ProxyURL), sslCertDirVar.entry(cas), gitCAPathVar.entry(cas)}
}

// Returns the entries that set the requested variables to the profile's
// client secrets.
func (c runCmd) secrets(ctx context.Context) ([]envEntry, error) {
	if len(c.SecretEnv) == 0 {
		return nil, nil
	}
	state, err := config.LookupStateDir()
	if err != nil {
		return nil, err
	}
	var entries []envEntry
	for v, api := range c.SecretEnv {
		id := httpproxy.ClientSecretID{Client: c.Profile.Client(), API: api}
		secret, err := keptClientSecret(ctx, state.ClientSecret(c.Profile, api), id)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", v, err)
		}
		entries = append(entries, v.entry(secret))
	}
	return entries, nil
}

// Returns the client secret that the file keeps. When it keeps none, reads it
// from the Secret Service, which asks for approval, and keeps it (ADR 0022).
func keptClientSecret(ctx context.Context, kept config.KeptSecret, id httpproxy.ClientSecretID) (httpproxy.ClientSecret, error) {
	secret, err := kept.Read()
	if !errors.Is(err, os.ErrNotExist) {
		return httpproxy.ClientSecret(secret), err
	}
	read, err := withSecretService(func(ss httpproxy.Reader) (httpproxy.ClientSecret, error) {
		return httpproxy.ReadClientSecret(ctx, ss, id)
	})
	if err != nil {
		return "", err
	}
	return read, kept.Write(string(read))
}
