package gpgsign

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/nikicat/secrets-dispatcher/internal/apiclient"
	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/config"
	"github.com/nikicat/secrets-dispatcher/internal/procutil"
	"github.com/nikicat/secrets-dispatcher/internal/unixsock"
)

// Serves the gpg-sign subcommand that git runs as gpg.program (ADR 0008). SIGINT
// and SIGTERM cancel a signing request on the daemon.
func Run(args []string, stdin io.Reader) ExitStatus {
	c := thinClient{
		debug:        os.Getenv("SECRETS_DISPATCHER_DEBUG") == "1",
		remoteSocket: unixsock.Path(os.Getenv(remoteSocketEnv)),
	}

	c.debugf("args=%v", args)
	call, err := parseGPGArgs(args)
	if err != nil {
		return systemError(err)
	}
	return call.run(c, stdin)
}

func (s signCall) run(c thinClient, stdin io.Reader) ExitStatus {
	info, err := collectSignInfo(s.keyID, stdin)
	if err != nil {
		return systemError(err)
	}

	ctx, stop := procutil.ShutdownContext(context.Background())
	defer stop()
	outcome, err := c.sign(ctx, info)
	if err != nil {
		return reportFailure(ctx, err)
	}
	return outcome.report()
}

// The process-wide settings of one gpg-sign invocation.
type thinClient struct {
	debug bool // set by SECRETS_DISPATCHER_DEBUG=1
	// The socket of a remote daemon, from remoteSocketEnv. Empty to sign
	// through the local daemon.
	remoteSocket unixsock.Path
}

// The prefix of every message the thin client itself writes to stderr. gpg's
// status lines go out unchanged, because git reads them.
const stderrPrefix = "secrets-dispatcher: "

// Writes a user-facing error line to stderr.
func errorf(format string, a ...any) {
	fmt.Fprintf(os.Stderr, stderrPrefix+format+"\n", a...)
}

// Writes the given error to stderr and returns exitSystemError.
func systemError(err error) ExitStatus {
	errorf("%v", err)
	return exitSystemError
}

// Writes a debug line to stderr when debugging is on.
func (c thinClient) debugf(format string, a ...any) {
	if c.debug {
		fmt.Fprintf(os.Stderr, stderrPrefix+"debug: "+format+"\n", a...)
	}
}

// Reads the object to sign from stdin and returns it with its git context. Errors
// when git cannot name the repository, and as approval.NewGPGSignInfo does (ADR 0008).
func collectSignInfo(keyID approval.GPGKeyID, stdin io.Reader) (*approval.GPGSignInfo, error) {
	object, err := io.ReadAll(stdin)
	if err != nil {
		return nil, fmt.Errorf("failed to read stdin: %w", err)
	}
	repo, err := gitRepoName()
	if err != nil {
		return nil, fmt.Errorf("find the repository: %w", err)
	}
	return approval.NewGPGSignInfo(object, repo, keyID, gitStaged{})
}

// Signs the given sign info through the remote socket, or through the local
// daemon when there is none.
func (c thinClient) sign(ctx context.Context, info *approval.GPGSignInfo) (SignOutcome, error) {
	if c.remoteSocket != "" {
		c.debugf("remote socket=%s", c.remoteSocket)
		return SignRemote(ctx, c.remoteSocket, info)
	}
	return c.signLocal(ctx, info)
}

// Signs the given sign info through the local daemon's API socket, as
// signThrough does, errors included.
func (c thinClient) signLocal(ctx context.Context, info *approval.GPGSignInfo) (SignOutcome, error) {
	api, err := c.locateLocalDaemon()
	if err != nil {
		return SignOutcome{}, err
	}
	return signThrough(ctx, api, apiclient.PathGPGSign, info)
}

// Returns a client of the local daemon's API socket. Errors when the auth
// token or the socket cannot be found.
func (c thinClient) locateLocalDaemon() (apiclient.Client, error) {
	stateDir, err := daemonStateDir()
	if err != nil {
		return apiclient.Client{}, fmt.Errorf("cannot find the daemon's auth token: %w", err)
	}
	c.debugf("state dir=%s", stateDir)
	token, err := stateDir.Cookie().Read()
	if errors.Is(err, os.ErrNotExist) {
		return apiclient.Client{}, fmt.Errorf("daemon not running (cannot read auth token): %w", err)
	}
	if err != nil {
		return apiclient.Client{}, fmt.Errorf("cannot read the daemon's auth token: %w", err)
	}

	runtimeDir, err := config.LookupRuntimeDir()
	if err != nil {
		return apiclient.Client{}, fmt.Errorf("cannot find the daemon's socket: %w", err)
	}
	socketPath := runtimeDir.APISocket()
	c.debugf("socket=%s", socketPath)
	return socketAPI(socketPath, token), nil
}

// Returns the state directory that holds the daemon's API auth token, as the
// default config file sets it (ADR 0008).
func daemonStateDir() (config.StateDir, error) {
	source, err := config.DefaultSource()
	if err != nil {
		return "", err
	}
	cfg, err := source.Load()
	if err != nil {
		return "", err
	}
	return cfg.StateDir.OrDefault()
}

// Returns the name of the work tree's top-level directory. Errors as
// runGitCommand does, for example outside a work tree.
func gitRepoName() (approval.RepoName, error) {
	out, err := runGitCommand("rev-parse", "--show-toplevel")
	if err != nil {
		return "", err
	}
	return approval.RepoName(filepath.Base(strings.TrimSpace(out))), nil
}

// Reads the staged change from the git work tree that the process runs in (ADR 0008).
type gitStaged struct{}

var _ approval.StagedReader = gitStaged{}

// Errors as runGitCommand does, and when git's output does not parse.
func (gitStaged) ReadStaged() (approval.StagedChange, error) {
	out, err := runGitCommand("diff", "--cached", "--numstat", "--no-renames", "-z")
	if err != nil {
		return approval.StagedChange{}, err
	}
	return parseNumstat(out)
}

// Returns the change that git diff --numstat -z lists. Errors as
// parseNumstatRecord does.
func parseNumstat(out string) (approval.StagedChange, error) {
	var c approval.StagedChange
	for out != "" {
		var record string
		record, out, _ = strings.Cut(out, "\x00")
		path, stat, err := parseNumstatRecord(record)
		if err != nil {
			return approval.StagedChange{}, fmt.Errorf("git diff --numstat record %q: %w", record, err)
		}
		c.Files = append(c.Files, path)
		c.Stat.Insertions += stat.Insertions
		c.Stat.Deletions += stat.Deletions
	}
	return c, nil
}

// Returns the path and counts of one "added<TAB>deleted<TAB>path" record. Errors
// when the record does not have three fields, or as numstatCount does.
func parseNumstatRecord(record string) (approval.RepoPath, approval.DiffStat, error) {
	fields := strings.SplitN(record, "\t", 3)
	if len(fields) != 3 {
		return "", approval.DiffStat{}, errors.New("not three tab-separated fields")
	}
	ins, errIns := numstatCount(fields[0])
	del, errDel := numstatCount(fields[1])
	if err := errors.Join(errIns, errDel); err != nil {
		return "", approval.DiffStat{}, err
	}
	return approval.RepoPath(fields[2]), approval.DiffStat{Insertions: ins, Deletions: del}, nil
}

// Returns the line count in a --numstat field, 0 for a binary file's "-". Errors
// when the field is not a number.
func numstatCount(field string) (int, error) {
	if field == "-" {
		return 0, nil
	}
	return strconv.Atoi(field)
}

// Returns the standard output of git run with the given arguments, untrimmed.
// Errors when git cannot start or exits non-zero.
func runGitCommand(args ...string) (string, error) {
	cmd := exec.Command("git", args...)
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return "", err
	}
	return out.String(), nil
}
