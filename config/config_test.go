package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestLoadDefaults(t *testing.T) {
	t.Setenv("FRONTEGG_API_GATEWAY_URL", "")
	cfg := Load()
	assert.Equal(t, "https://api.frontegg.com", cfg.BaseURL)
	assert.Equal(t, "https://api.frontegg.com/auth/vendor", cfg.AuthenticationService)
	assert.Equal(t, "https://api.frontegg.com/audits/", cfg.AuditsService)
	assert.Equal(t, "https://api.frontegg.com/identity", cfg.IdentityService)
	assert.Equal(t, "https://api.frontegg.com/oauth", cfg.OAuthService)
	assert.Equal(t, "https://api.frontegg.com/entitlements", cfg.EntitlementsService)
}

func TestLoadTrimsTrailingSlash(t *testing.T) {
	t.Setenv("FRONTEGG_API_GATEWAY_URL", "https://eu.frontegg.com/")
	cfg := Load()
	assert.Equal(t, "https://eu.frontegg.com", cfg.BaseURL)
	assert.Equal(t, "https://eu.frontegg.com/auth/vendor", cfg.AuthenticationService)
}

func TestLoadServiceOverride(t *testing.T) {
	t.Setenv("FRONTEGG_IDENTITY_SERVICE_URL", "https://custom/identity")
	cfg := Load()
	assert.Equal(t, "https://custom/identity", cfg.IdentityService)
}
