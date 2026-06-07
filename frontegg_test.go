package frontegg

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/frontegg/go-sdk/identity"
	"github.com/frontegg/go-sdk/middleware"
)

func TestClientBuildsSubClients(t *testing.T) {
	c := New(Credentials{ClientID: "cid", APIKey: "key"})
	require.NotNil(t, c.Identity())
	require.NotNil(t, c.NewAuthenticator())
	require.NotNil(t, c.Audits())
	require.NotNil(t, c.HostedLogin("https://app/callback"))
	require.NotNil(t, c.Entitlements())
}

func TestInitSetsDefaultIdentity(t *testing.T) {
	assert.Nil(t, DefaultIdentity())
	Init(identity.Credentials{ClientID: "cid", APIKey: "key"})
	assert.NotNil(t, DefaultIdentity())
	assert.NotNil(t, WithAuthentication(middleware.Options{Roles: []string{"admin"}}))
}
