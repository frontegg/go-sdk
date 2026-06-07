package identity

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/frontegg/go-sdk/cache"
	"github.com/frontegg/go-sdk/config"
	"github.com/frontegg/go-sdk/httpclient"
)

const (
	apiTokensDisabledError = "Api tokens are disabled"
	accessTokenCacheTTL    = 10 // seconds, matching the Node SDK
)

// accessTokenResolver handles tokens from the x-api-key header
// (tenantAccessToken, userAccessToken). Mirrors AccessTokenResolver and its
// access-token services + caching layer.
type accessTokenResolver struct {
	http        *httpclient.Client
	cfg         config.Config
	entityCache cache.Cache[cachedEntity]
	idsCache    cache.Cache[[]string]
}

type cachedEntity struct {
	Entity *Entity
	Empty  bool
}

type accessTokenData struct {
	Roles       []string `json:"roles"`
	Permissions []string `json:"permissions"`
}

var accessTokenAllowedTypes = []TokenType{TenantAccessToken, UserAccessToken}

func newAccessTokenResolver(http *httpclient.Client, cfg config.Config) *accessTokenResolver {
	return &accessTokenResolver{
		http:        http,
		cfg:         cfg,
		entityCache: cache.NewMemory[cachedEntity](),
		idsCache:    cache.NewMemory[[]string](),
	}
}

func (r *accessTokenResolver) shouldHandle(t AuthHeaderType) bool { return t == AccessTokenHeader }

func (r *accessTokenResolver) validateToken(ctx context.Context, token, publicKey string, opts *ValidateTokenOptions) (*Entity, error) {
	entity, err := verifyAndDecode(token, publicKey)
	if err != nil {
		return nil, err
	}
	if err := validateTokenType(accessTokenAllowedTypes, entity.Type); err != nil {
		return nil, err
	}

	var withRoles *Entity
	if requestsRolesOrPermissions(opts) {
		withRoles, err = r.getEntity(ctx, entity)
		if err != nil {
			return nil, err
		}
		if err := validateRolesAndPermissions(withRoles, opts); err != nil {
			return nil, err
		}
	} else {
		ids, err := r.getActiveAccessTokenIDs(ctx, entity.Type)
		if err != nil {
			return nil, err
		}
		if !contains(ids, entity.Sub) {
			return nil, newFailedToAuthenticate()
		}
	}

	if withRoles == nil && opts != nil && opts.WithRolesAndPermissions {
		withRoles, err = r.getEntity(ctx, entity)
		if err != nil {
			return nil, err
		}
	}

	if withRoles != nil {
		entity.Roles = withRoles.Roles
		entity.Permissions = withRoles.Permissions
	}
	return entity, nil
}

// getEntity returns the entity enriched with roles/permissions, caching the
// result (and negative results) for accessTokenCacheTTL seconds.
func (r *accessTokenResolver) getEntity(ctx context.Context, entity *Entity) (*Entity, error) {
	key := fmt.Sprintf("%s_%s", r.entityCachePrefix(entity.Type), entity.Sub)

	if cached, ok, _ := r.entityCache.Get(ctx, key); ok {
		if cached.Empty {
			return nil, newFailedToAuthenticate()
		}
		return cached.Entity, nil
	}

	data, err := r.fetchEntity(ctx, entity)
	if err != nil {
		if errors.Is(err, ErrFailedToAuthenticate) {
			_ = r.entityCache.Set(ctx, key, cachedEntity{Empty: true}, &cache.SetOptions{ExpiresInSeconds: accessTokenCacheTTL})
		}
		return nil, err
	}

	enriched := *entity
	enriched.Roles = data.Roles
	enriched.Permissions = data.Permissions
	_ = r.entityCache.Set(ctx, key, cachedEntity{Entity: &enriched}, &cache.SetOptions{ExpiresInSeconds: accessTokenCacheTTL})
	return &enriched, nil
}

func (r *accessTokenResolver) getActiveAccessTokenIDs(ctx context.Context, t TokenType) ([]string, error) {
	key := r.entityCachePrefix(t) + "_ids"
	if cached, ok, _ := r.idsCache.Get(ctx, key); ok {
		return cached, nil
	}

	ids, err := r.fetchActiveAccessTokenIDs(ctx, t)
	if err != nil {
		if errors.Is(err, ErrFailedToAuthenticate) {
			_ = r.idsCache.Set(ctx, key, []string{}, &cache.SetOptions{ExpiresInSeconds: accessTokenCacheTTL})
		}
		return nil, err
	}
	_ = r.idsCache.Set(ctx, key, ids, &cache.SetOptions{ExpiresInSeconds: accessTokenCacheTTL})
	return ids, nil
}

func (r *accessTokenResolver) fetchEntity(ctx context.Context, entity *Entity) (*accessTokenData, error) {
	url := fmt.Sprintf("%s/resources/vendor-only/%s/access-tokens/v1/%s", r.cfg.IdentityService, r.segment(entity.Type), entity.Sub)
	resp, err := r.http.Get(ctx, url, nil)
	if err != nil {
		return nil, err
	}
	if err := r.checkResponse(resp); err != nil {
		return nil, err
	}
	var data accessTokenData
	if err := resp.JSON(&data); err != nil {
		return nil, err
	}
	return &data, nil
}

func (r *accessTokenResolver) fetchActiveAccessTokenIDs(ctx context.Context, t TokenType) ([]string, error) {
	url := fmt.Sprintf("%s/resources/vendor-only/%s/access-tokens/v1/active", r.cfg.IdentityService, r.segment(t))
	resp, err := r.http.Get(ctx, url, nil)
	if err != nil {
		return nil, err
	}
	if err := r.checkResponse(resp); err != nil {
		return nil, err
	}
	var ids []string
	if err := resp.JSON(&ids); err != nil {
		return nil, err
	}
	return ids, nil
}

// checkResponse maps the "api tokens are disabled" 403 to FailedToAuthenticate
// and any other non-2xx to a generic error.
func (r *accessTokenResolver) checkResponse(resp *httpclient.Response) error {
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}
	if resp.StatusCode == 403 {
		var body struct {
			Errors []string `json:"errors"`
		}
		if err := json.Unmarshal(resp.Body, &body); err == nil && len(body.Errors) > 0 && body.Errors[0] == apiTokensDisabledError {
			return newFailedToAuthenticate()
		}
	}
	return fmt.Errorf("identity request failed with status %d", resp.StatusCode)
}

func (r *accessTokenResolver) segment(t TokenType) string {
	if t == UserAccessToken {
		return "users"
	}
	return "tenants"
}

func (r *accessTokenResolver) entityCachePrefix(t TokenType) string {
	if t == UserAccessToken {
		return "frontegg_sdk_v1_user_access_tokens"
	}
	return "frontegg_sdk_v1_tenant_access_tokens"
}
