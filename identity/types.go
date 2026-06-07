// Package identity validates Frontegg JWTs and access tokens, mirroring the Node
// SDK's IdentityClient and its token resolvers.
package identity

// TokenType is the Frontegg token "type" claim.
type TokenType string

const (
	UserAPIToken      TokenType = "userApiToken"
	TenantAPIToken    TokenType = "tenantApiToken"
	UserToken         TokenType = "userToken"
	TenantAccessToken TokenType = "tenantAccessToken"
	UserAccessToken   TokenType = "userAccessToken"
)

// AuthHeaderType identifies which header a token arrived in.
type AuthHeaderType string

const (
	// JWTHeader is a token from the Authorization header (a Frontegg JWT).
	JWTHeader AuthHeaderType = "JWT"
	// AccessTokenHeader is a token from the x-api-key header.
	AccessTokenHeader AuthHeaderType = "AccessToken"
)

// AuthHeader is a token paired with the header type it came from.
type AuthHeader struct {
	Token string
	Type  AuthHeaderType
}

// Entity is the decoded token. It is the union of all Frontegg token shapes;
// unset fields are zero. Type discriminates which fields are meaningful.
type Entity struct {
	Sub         string    `json:"sub"`
	TenantID    string    `json:"tenantId"`
	Type        TokenType `json:"type"`
	Roles       []string  `json:"roles,omitempty"`
	Permissions []string  `json:"permissions,omitempty"`

	UserID            string         `json:"userId,omitempty"`
	Name              string         `json:"name,omitempty"`
	Email             string         `json:"email,omitempty"`
	EmailVerified     bool           `json:"email_verified,omitempty"`
	Metadata          map[string]any `json:"metadata,omitempty"`
	UserMetadata      map[string]any `json:"userMetadata,omitempty"`
	CreatedByUserID   string         `json:"createdByUserId,omitempty"`
	TenantIDs         []string       `json:"tenantIds,omitempty"`
	ProfilePictureURL string         `json:"profilePictureUrl,omitempty"`
	SuperUser         bool           `json:"superUser,omitempty"`

	AMR      []string `json:"amr,omitempty"`
	ACR      string   `json:"acr,omitempty"`
	AuthTime int64    `json:"auth_time,omitempty"`

	Exp           int64  `json:"exp,omitempty"`
	Iat           int64  `json:"iat,omitempty"`
	Sid           string `json:"sid,omitempty"`
	ApplicationID string `json:"applicationId,omitempty"`
	Aud           any    `json:"aud,omitempty"`
	Iss           string `json:"iss,omitempty"`
}

// ID returns the user identifier appropriate to the token type, mirroring the
// Node middleware's derivation: userToken→sub, userApiToken→createdByUserId,
// userAccessToken→userId. Other types return "".
func (e *Entity) ID() string {
	switch e.Type {
	case UserToken:
		return e.Sub
	case UserAPIToken:
		return e.CreatedByUserID
	case UserAccessToken:
		return e.UserID
	default:
		return ""
	}
}

// StepUpOptions configures step-up validation. A nil *StepUpOptions means
// step-up is not required; a non-nil value requires it, and MaxAge > 0 also
// enforces a maximum session age in seconds.
type StepUpOptions struct {
	MaxAge int
}

// ValidateTokenOptions mirrors the Node IValidateTokenOptions.
type ValidateTokenOptions struct {
	Roles                   []string
	Permissions             []string
	WithRolesAndPermissions bool
	StepUp                  *StepUpOptions
}
