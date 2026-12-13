package httpproxy

import (
	"context"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nikicat/secrets-dispatcher/internal/approval"
	"github.com/nikicat/secrets-dispatcher/internal/dbus"
	"github.com/nikicat/secrets-dispatcher/internal/secretservice"
)

// A backend in memory, whose items are found by their exact attributes.
type fakeBackend struct {
	items  map[string][]byte
	locked bool
}

func (b *fakeBackend) Read(_ context.Context, attrs dbus.Attributes) ([]byte, error) {
	if b.locked {
		return nil, secretservice.ErrLocked
	}
	value, ok := b.items[attrs.String()]
	if !ok {
		return nil, secretservice.ErrNoItem
	}
	return value, nil
}

func (b *fakeBackend) Store(_ context.Context, props dbus.ItemProperties, value []byte, _ string) error {
	b.items[props.Attributes.String()] = value
	return nil
}

// Each API's CA is made once and kept, signs only for the API's hosts, and is
// made anew when its hosts change.
func TestEachAPICAIsKept(t *testing.T) {
	backend := &fakeBackend{items: map[string][]byte{}}
	github := APIConfig{Name: "github", Hosts: hosts("api.github.com"), Routes: testRoutes}
	slack := slackAPI()
	load := func(cfgs ...APIConfig) ([]API, error) {
		px, err := New(t.Context(), Config{Backend: backend, APIs: cfgs})
		if err != nil {
			return nil, err
		}
		return px.apis, nil
	}

	first, err := load(github, slack)
	require.NoError(t, err)
	assert.Len(t, backend.items, 2)
	for _, a := range first {
		assert.NoError(t, checkScope(a.CA.Leaf, a.Hosts), a.Name)
	}
	again, err := load(github, slack)
	require.NoError(t, err)
	assert.Equal(t, first[0].CA.Leaf.Raw, again[0].CA.Leaf.Raw)
	assert.NotEqual(t, first[0].CA.Leaf.Raw, again[1].CA.Leaf.Raw)

	github.Hosts = hosts("api.github.com", "github.com")
	moved, err := load(github)
	require.NoError(t, err)
	assert.NotEqual(t, first[0].CA.Leaf.Raw, moved[0].CA.Leaf.Raw)
	assert.NoError(t, checkScope(moved[0].CA.Leaf, github.Hosts))
	assert.Len(t, backend.items, 2, "the new CA replaces the old one")

	backend.locked = true
	_, err = load(github)
	assert.ErrorIs(t, err, secretservice.ErrLocked)
}

// A remote's client secret for an API is made once and kept, and differs per
// remote and per API.
func TestClientSecretsAreKept(t *testing.T) {
	backend := &fakeBackend{items: map[string][]byte{}}
	px := &Proxy{backend: backend, apis: []API{{Name: "github"}, {Name: "slack"}}}

	first, err := px.clientSecrets(t.Context(), approval.RemoteName("alice-laptop").Client())
	require.NoError(t, err)
	assert.Len(t, backend.items, 2)
	assert.NotEqual(t, first["github"], first["slack"])
	assert.True(t, first["github"].matches(string(first["github"])))

	again, err := px.clientSecrets(t.Context(), approval.RemoteName("alice-laptop").Client())
	require.NoError(t, err)
	assert.Equal(t, first, again)
	other, err := px.clientSecrets(t.Context(), approval.RemoteName("ci").Client())
	require.NoError(t, err)
	assert.NotEqual(t, first["github"], other["github"])

	backend.locked = true
	_, err = px.clientSecrets(t.Context(), approval.RemoteName("alice-laptop").Client())
	assert.ErrorIs(t, err, secretservice.ErrLocked)
}

// An empty stored client secret is replaced by a new one.
func TestEmptyClientSecretIsRemade(t *testing.T) {
	backend := &fakeBackend{items: map[string][]byte{}}
	item := ClientSecretID{Client: approval.RemoteName("alice-laptop").Client(), API: "github"}.item()
	backend.items[item.Attributes.String()] = []byte{}

	px := &Proxy{backend: backend, apis: []API{{Name: "github"}}}
	secrets, err := px.clientSecrets(t.Context(), approval.RemoteName("alice-laptop").Client())
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(string(secrets["github"]), "sdp_"))
	assert.Equal(t, []byte(secrets["github"]), backend.items[item.Attributes.String()])
}

// The upstream secret is the dispatcher's own item unless the config names one.
func TestUpstreamSecretAttributes(t *testing.T) {
	api := APIConfig{Name: "github"}
	assert.Equal(t, dbus.Attributes{"application": "secrets-dispatcher", "purpose": "http-proxy-upstream", "api": "github"}, api.secretAttributes())
	api.Secret = dbus.Attributes{"service": "gh:github.com"}
	assert.Equal(t, api.Secret, api.secretAttributes())
}

// Items already in a keyring are found by these attributes, so they must not
// change (ADR 0014).
func TestItemAttributes(t *testing.T) {
	assert.Equal(t, dbus.Attributes{"application": "secrets-dispatcher", "purpose": "http-proxy-client", "client": "remote:alice-laptop", "api": "github"}, ClientSecretID{Client: approval.RemoteName("alice-laptop").Client(), API: "github"}.item().Attributes)
	assert.Equal(t, dbus.Attributes{"application": "secrets-dispatcher", "purpose": "http-proxy-ca", "api": "github"}, caItem("github").Attributes)
}

// The upstream item's attributes are what docs/REMOTE-PROXY.md tells the user
// to store with secret-tool (ADR 0014).
func TestUpstreamAttributesMatchGuide(t *testing.T) {
	guide, err := os.ReadFile("../../docs/REMOTE-PROXY.md")
	require.NoError(t, err)
	line := regexp.MustCompile(`secret-tool store --label="[^"]*" (.*)`).FindSubmatch(guide)
	require.NotNil(t, line, "the guide's secret-tool store line")
	words := strings.Fields(string(line[1]))
	require.Zero(t, len(words)%2, "attribute and value pairs")
	attrs := dbus.Attributes{}
	for i := 0; i < len(words); i += 2 {
		attrs[dbus.AttributeName(words[i])] = words[i+1]
	}
	assert.Equal(t, upstreamAttributes(approval.HTTPAPIName(attrs[apiAttribute])), attrs)
}

func TestProfileClientSecretItem(t *testing.T) {
	assert.Equal(t, dbus.Attributes{"application": "secrets-dispatcher", "purpose": "http-proxy-client", "client": "profile:work", "api": "github"}, ClientSecretID{Client: approval.ProfileName("work").Client(), API: "github"}.item().Attributes)
}

func TestReadClientSecret(t *testing.T) {
	id := ClientSecretID{Client: approval.ProfileName("work").Client(), API: "github"}
	backend := &fakeBackend{items: map[string][]byte{id.item().Attributes.String(): []byte("sdp_x")}}
	got, err := ReadClientSecret(t.Context(), backend, id)
	require.NoError(t, err)
	assert.Equal(t, ClientSecret("sdp_x"), got)
	_, err = ReadClientSecret(t.Context(), backend, ClientSecretID{Client: approval.RemoteName("work").Client(), API: "github"})
	assert.ErrorIs(t, err, secretservice.ErrNoItem)
}

// A client may read its own client secrets unasked through its bus, and no
// other client's.
func TestOwnClientSecretsRule(t *testing.T) {
	laptop, ci, work := approval.RemoteName("alice-laptop"), approval.RemoteName("ci-2"), approval.ProfileName("work")
	mgr := approval.NewManagerForTest(approval.ManagerConfig{Rules: approval.ResolveRules([]approval.ConfigRule{
		OwnClientSecretsRule(laptop), OwnClientSecretsRule(work),
	})})
	approved := func(bus approval.ClientName, owner approval.ProxyClient) bool {
		item := approval.ItemInCollectionForTest("default", "1")
		item.Attributes = ClientSecretID{Client: owner.Client(), API: "github"}.item().Attributes
		m, ok := mgr.CheckRules(approval.RequestInfo{
			Payload:    approval.GetSecretPayload{Objects: approval.SecretObjects{item}},
			SenderInfo: approval.SenderInfo{Client: bus},
		})
		return ok && m.Action == approval.RuleApprove
	}
	assert.True(t, approved(laptop.Bus(), laptop))
	assert.True(t, approved(work.Bus(), work))
	assert.False(t, approved(laptop.Bus(), ci), "another remote's secret")
	assert.False(t, approved(ci.Bus(), laptop), "another remote's bus")
	assert.False(t, approved(approval.ClientLocal, laptop), "the session bus")
}
