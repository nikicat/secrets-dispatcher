package httpproxy

import (
	"io"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
)

// The real git and gh, set up as docs/REMOTE-PROXY.md tells a remote host to
// set them up, against a fake GitHub behind the GitHub preset.
type realClients struct {
	env      []string // the environment of every command
	upstream string   // the bare repositories that the fake GitHub serves
	mgr      *approval.Manager
}

// Starts a fake GitHub, the GitHub preset's proxy in front of it, and sets up
// git and gh to use the proxy. Skips the test when git or gh is missing.
func startRealClients(t *testing.T) realClients {
	for _, bin := range []string{"git", "gh"} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Skip(bin + " is not installed")
		}
	}
	dir := t.TempDir()
	home := filepath.Join(dir, "home")
	require.NoError(t, os.Mkdir(home, 0o700))
	rc := realClients{
		upstream: filepath.Join(dir, "upstream"),
		env: []string{
			"HOME=" + home,
			"PATH=" + os.Getenv("PATH"),
			"GIT_CONFIG_NOSYSTEM=1",
			"GIT_TERMINAL_PROMPT=0",
			"GH_CONFIG_DIR=" + filepath.Join(dir, "gh"),
			"GH_NO_UPDATE_NOTIFIER=1",
			"GH_PROMPT_DISABLED=1",
			"GH_TOKEN=" + string(clientSecret),
		},
	}
	p := servePreset(t, "github", rc.fakeGitHub(t, dir))
	rc.mgr = p.mgr
	caFile := filepath.Join(dir, "proxy-roots.pem")
	require.NoError(t, os.WriteFile(caFile, fetchCA(t, p.url, "github"), 0o600))
	rc.env = append(rc.env, "HTTPS_PROXY="+p.url.String(), "SSL_CERT_FILE="+caFile, "GIT_SSL_CAINFO="+caFile)

	rc.run(t, dir, "git", "config", "--global", "credential.https://github.com.helper",
		`!f() { echo username=x-access-token; echo password=$GH_TOKEN; }; f`)
	rc.run(t, dir, "git", "config", "--global", "user.email", "alice@example.com")
	rc.run(t, dir, "git", "config", "--global", "user.name", "Alice")
	rc.run(t, dir, "git", "config", "--global", "init.defaultBranch", "main")
	return rc
}

// Starts a fake GitHub. It serves the repositories under rc.upstream with
// git http-backend, and answers any other request with an empty JSON object.
// It fails the test when a request does not carry the upstream token.
func (rc realClients) fakeGitHub(t *testing.T, dir string) *httptest.Server {
	execPath := strings.TrimSpace(rc.run(t, dir, "git", "--exec-path"))
	git := &cgi.Handler{
		Path: filepath.Join(execPath, "git-http-backend"),
		Env:  []string{"GIT_PROJECT_ROOT=" + rc.upstream, "GIT_HTTP_EXPORT_ALL=1"},
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Contains(t, []string{basic("x-access-token", token), tokenHeader(token)}, r.Header.Get("Authorization"), r.URL.Path)
		if strings.Contains(r.URL.Path, ".git/") {
			git.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, "{}")
	}))
	t.Cleanup(srv.Close)
	return srv
}

// Returns the CA certificate that the proxy serves for the API, in PEM.
func fetchCA(t *testing.T, proxy *url.URL, api approval.HTTPAPIName) []byte {
	resp, err := http.Get(proxy.String() + caPath(api))
	require.NoError(t, err)
	defer resp.Body.Close()
	ca, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return ca
}

// Runs a command in dir and returns its output. Fails the test when the
// command fails.
func (rc realClients) run(t *testing.T, dir string, name string, args ...string) string {
	t.Helper()
	out, err := rc.cmd(dir, name, args...).CombinedOutput()
	require.NoError(t, err, "%s %v: %s", name, args, out)
	return string(out)
}

func (rc realClients) cmd(dir string, name string, args ...string) *exec.Cmd {
	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	cmd.Env = rc.env
	return cmd
}

// Runs a command and denies its one request that waits for the user. Fails
// the test when the command succeeds.
func (rc realClients) runDenied(t *testing.T, dir string, name string, args ...string) {
	t.Helper()
	answerNext(t, rc.mgr, approval.Denial(approval.SurfaceCLI))
	out, err := rc.cmd(dir, name, args...).CombinedOutput()
	require.Error(t, err, "%s %v succeeded although the user denied it: %s", name, args, out)
}

// Returns the operations that the history holds, oldest first, each with how
// it was resolved.
func (rc realClients) operations() []string {
	var ops []string
	for _, e := range rc.mgr.History() {
		ops = append(ops, string(e.Request.Payload.Operation())+" "+string(e.Decision.Resolution()))
	}
	slices.Reverse(ops) // History is newest first
	return ops
}

// git clones and fetches by rule, and its push waits for the user. git
// authenticates with the client secret, and the fake GitHub sees the token.
func TestRealGitThroughGitHubPreset(t *testing.T) {
	rc := startRealClients(t)
	bare := filepath.Join(rc.upstream, "alice", "x.git")
	require.NoError(t, os.MkdirAll(bare, 0o700))
	rc.run(t, bare, "git", "init", "--bare", "--quiet")
	rc.run(t, bare, "git", "config", "http.receivepack", "true")
	seed := t.TempDir()
	rc.run(t, seed, "git", "init", "--quiet")
	rc.run(t, seed, "git", "commit", "--quiet", "--allow-empty", "-m", "first")
	rc.run(t, seed, "git", "push", "--quiet", bare, "main")

	work := filepath.Join(t.TempDir(), "x")
	rc.run(t, filepath.Dir(work), "git", "clone", "--quiet", "https://github.com/alice/x.git", work)
	rc.run(t, work, "git", "commit", "--quiet", "--allow-empty", "-m", "second")

	rc.runDenied(t, work, "git", "push", "--quiet")
	answerNext(t, rc.mgr, approval.Approval(approval.SurfaceCLI))
	rc.run(t, work, "git", "push", "--quiet")
	assert.Equal(t, rc.run(t, work, "git", "rev-parse", "HEAD"), rc.run(t, bare, "git", "rev-parse", "main"))

	ops := rc.operations()
	assert.Contains(t, ops, "github.git.refs approved")
	assert.Contains(t, ops, "github.git.fetch approved")
	assert.Contains(t, ops, "github.git.push denied")
	assert.Contains(t, ops, "github.git.push approved")
}

// gh reads by rule, and its writes wait for the user. gh authenticates with
// the client secret, and the fake GitHub sees the token.
func TestRealGhThroughGitHubPreset(t *testing.T) {
	rc := startRealClients(t)
	dir := t.TempDir()
	rc.run(t, dir, "gh", "api", "user")

	rc.runDenied(t, dir, "gh", "api", "-X", "POST", "repos/alice/x/issues", "-f", "title=hi")

	assert.Equal(t, []string{"github.users.getAuthenticated approved", "github.issues.create denied"}, rc.operations())
}
