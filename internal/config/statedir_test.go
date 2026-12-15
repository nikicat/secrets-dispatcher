package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/httpproxy"
	"github.com/nikicat/secrets-dispatcher/internal/testutil"
)

func TestLookupStateDir(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", "/home/u/.state")
	dir, err := LookupStateDir()
	require.NoError(t, err)
	assert.Equal(t, SecretFile[AuthToken]("/home/u/.state/secrets-dispatcher/.cookie"), dir.Cookie())
}

func TestCookieRoundTrip(t *testing.T) {
	dir := StateDir(filepath.Join(t.TempDir(), "nested", "state"))
	require.NoError(t, dir.Cookie().Write("my-secret-token"))
	token, err := dir.Cookie().Read()
	require.NoError(t, err)
	assert.Equal(t, AuthToken("my-secret-token"), token)
	testutil.AssertPerm(t, string(dir), 0o700)
	testutil.AssertPerm(t, string(dir.Cookie()), 0o600)
}

func TestStateDirOrDefault(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", "/home/u/.state")
	for _, tc := range []struct{ dir, want StateDir }{
		{"/srv/state", "/srv/state"},
		{"", "/home/u/.state/secrets-dispatcher"},
	} {
		got, err := tc.dir.OrDefault()
		require.NoError(t, err, tc.dir)
		assert.Equal(t, tc.want, got, tc.dir)
	}
}

func TestLoadStateDir(t *testing.T) {
	for _, tc := range []struct {
		name, yaml string
		want       StateDir
		wantErr    string
	}{
		{name: "absolute", yaml: "state_dir: /var/lib/sd\n", want: "/var/lib/sd"},
		{name: "empty", yaml: "state_dir: \"\"\n", want: ""},
		{name: "relative", yaml: "state_dir: state\n", wantErr: `state directory must be an absolute path: "state"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := yamlFile(t, tc.yaml).Load()
			if tc.wantErr != "" {
				assert.ErrorContains(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, cfg.StateDir)
		})
	}
}

// A kept client secret reads back as written, and a missing or empty one as
// os.ErrNotExist. Only the owner may read the file or enter its directory.
func TestSecretFile(t *testing.T) {
	kept := StateDir(t.TempDir()).ClientSecret(httpproxy.ClientSecretID{Client: approval.ProfileName("work").Client(), API: "github"})
	_, err := kept.Read()
	require.ErrorIs(t, err, os.ErrNotExist)
	require.NoError(t, kept.Write("sdp_1"))
	got, err := kept.Read()
	require.NoError(t, err)
	assert.Equal(t, httpproxy.ClientSecret("sdp_1"), got)
	testutil.AssertPerm(t, string(kept), 0o600)
	testutil.AssertPerm(t, filepath.Dir(string(kept)), 0o700)
	require.NoError(t, kept.Write(""))
	_, err = kept.Read()
	assert.ErrorIs(t, err, os.ErrNotExist)
}

// A secret file fetches only when it keeps no secret, and keeps what it fetched.
func TestSecretFileReadOr(t *testing.T) {
	kept := SecretFile[AuthToken](filepath.Join(t.TempDir(), "secret"))
	fetches := 0
	fetch := func() (AuthToken, error) {
		fetches++
		return "fetched", nil
	}
	for range 2 {
		got, err := kept.ReadOr(fetch)
		require.NoError(t, err)
		assert.Equal(t, AuthToken("fetched"), got)
	}
	assert.Equal(t, 1, fetches)
}

// A secret that cannot be kept is still returned.
func TestSecretFileReadOrUnwritable(t *testing.T) {
	readOnly := t.TempDir()
	require.NoError(t, os.Chmod(readOnly, 0o500))
	kept := SecretFile[AuthToken](filepath.Join(readOnly, "secret"))
	got, err := kept.ReadOr(func() (AuthToken, error) { return "fetched", nil })
	require.NoError(t, err)
	assert.Equal(t, AuthToken("fetched"), got)
}

func TestSecretFileReadOrCreate(t *testing.T) {
	kept := SecretFile[AuthToken](filepath.Join(t.TempDir(), "secret"))
	creates := 0
	create := func() (AuthToken, error) {
		creates++
		return "created", nil
	}
	for range 2 {
		got, err := kept.ReadOrCreate(create)
		require.NoError(t, err)
		assert.Equal(t, AuthToken("created"), got)
	}
	assert.Equal(t, 1, creates)
}

// Unlike ReadOr, a secret that cannot be kept is an error.
func TestSecretFileReadOrCreateUnwritable(t *testing.T) {
	readOnly := t.TempDir()
	require.NoError(t, os.Chmod(readOnly, 0o500))
	kept := SecretFile[AuthToken](filepath.Join(readOnly, "secret"))
	_, err := kept.ReadOrCreate(func() (AuthToken, error) { return "created", nil })
	assert.Error(t, err)
}

func TestVAPIDKeyFileKeepsTheKey(t *testing.T) {
	file := StateDir(t.TempDir()).VAPIDKey()
	created, err := file.ReadOrCreate()
	require.NoError(t, err)
	read, err := file.ReadOrCreate()
	require.NoError(t, err)
	assert.Equal(t, created.PublicKey(), read.PublicKey())
	testutil.AssertPerm(t, string(file), 0o600)
}

func TestVAPIDKeyFileErrorsOnAMalformedKey(t *testing.T) {
	file := StateDir(t.TempDir()).VAPIDKey()
	require.NoError(t, os.WriteFile(string(file), []byte("not base64!"), 0o600))
	_, err := file.ReadOrCreate()
	assert.ErrorContains(t, err, string(file))
}

// The paths REMOTE-PROXY.md and ADR 0022 give users.
func TestProfilePaths(t *testing.T) {
	id := httpproxy.ClientSecretID{Client: approval.ProfileName("work").Client(), API: "github"}
	assert.Equal(t, "/state/profile/work/github.token", string(StateDir("/state").ClientSecret(id)))
	assert.Equal(t, "/run/profile/work", string(RuntimeDir("/run").Profile("work")))
}
