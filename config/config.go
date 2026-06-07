// Package config resolves Frontegg service URLs from the environment,
// mirroring the Node SDK's src/config module.
package config

import (
	"os"
	"strings"
)

// DefaultBaseURL is used when FRONTEGG_API_GATEWAY_URL is not set.
const DefaultBaseURL = "https://api.frontegg.com"

// Config holds the resolved base URL and per-service endpoints.
type Config struct {
	BaseURL string

	AuthenticationService string
	AuditsService         string
	MetadataService       string
	EventService          string
	IdentityService       string
	VendorsService        string
	OAuthService          string
	EntitlementsService   string
}

// Load reads the FRONTEGG_* environment variables and applies the same defaults
// as the Node SDK. The base URL has any trailing slash trimmed.
func Load() Config {
	base := envOr("FRONTEGG_API_GATEWAY_URL", DefaultBaseURL+"/")
	base = strings.TrimSuffix(base, "/")

	return Config{
		BaseURL:               base,
		AuthenticationService: envOr("FRONTEGG_AUTHENTICATION_SERVICE_URL", base+"/auth/vendor"),
		AuditsService:         envOr("FRONTEGG_AUDITS_SERVICE_URL", base+"/audits/"),
		MetadataService:       envOr("FRONTEGG_METADATA_SERVICE_URL", base+"/metadata/"),
		EventService:          envOr("FRONTEGG_EVENT_SERVICE_URL", base+"/event"),
		IdentityService:       envOr("FRONTEGG_IDENTITY_SERVICE_URL", base+"/identity"),
		VendorsService:        envOr("FRONTEGG_VENDORS_SERVICE_URL", base+"/vendors"),
		OAuthService:          envOr("FRONTEGG_OAUTH_SERVICE_URL", base+"/oauth"),
		EntitlementsService:   envOr("FRONTEGG_ENTITLEMENTS_SERVICE_URL", base+"/entitlements"),
	}
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
