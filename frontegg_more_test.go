package frontegg

import (
	"log/slog"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/frontegg/go-sdk/config"
	"github.com/frontegg/go-sdk/internal/logger"
)

func TestClientOptionsApplied(t *testing.T) {
	cfg := config.Config{BaseURL: "https://custom"}
	c := New(Credentials{ClientID: "cid", APIKey: "key"},
		WithConfig(cfg),
		WithLogger(logger.New(slog.New(slog.NewTextHandler(os.Stderr, nil)))),
	)
	assert.Equal(t, "https://custom", c.cfg.BaseURL)
}

func TestEventsAndHTTPClientFactories(t *testing.T) {
	c := New(Credentials{ClientID: "cid", APIKey: "key"})
	auth := c.NewAuthenticator()
	require.NotNil(t, auth)
	require.NotNil(t, c.HTTPClient(auth))
	require.NotNil(t, c.Events(auth))
}
