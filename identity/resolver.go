package identity

import (
	"context"
	"crypto/rsa"
	"encoding/json"
	"errors"

	"github.com/golang-jwt/jwt/v5"
)

// tokenResolver validates a token of a particular header type and returns the
// decoded entity. Mirrors the Node TokenResolver hierarchy.
type tokenResolver interface {
	shouldHandle(t AuthHeaderType) bool
	validateToken(ctx context.Context, token, publicKey string, opts *ValidateTokenOptions) (*Entity, error)
}

// verifyAndDecode verifies the token's RS256 signature against publicKey (PEM)
// and decodes its claims into an Entity. Expiry and not-before are validated by
// the parser, matching jsonwebtoken's defaults.
func verifyAndDecode(token, publicKey string) (*Entity, error) {
	key, err := jwt.ParseRSAPublicKeyFromPEM([]byte(publicKey))
	if err != nil {
		return nil, newFailedToAuthenticate()
	}

	parser := jwt.NewParser(jwt.WithValidMethods([]string{"RS256"}))
	claims := jwt.MapClaims{}
	if _, err := parser.ParseWithClaims(token, claims, func(*jwt.Token) (any, error) {
		return key, nil
	}); err != nil {
		if errors.Is(err, rsa.ErrVerification) {
			return nil, newInvalidSignature()
		}
		return nil, newFailedToAuthenticate()
	}

	raw, err := json.Marshal(claims)
	if err != nil {
		return nil, newFailedToAuthenticate()
	}
	var entity Entity
	if err := json.Unmarshal(raw, &entity); err != nil {
		return nil, newFailedToAuthenticate()
	}
	return &entity, nil
}

// validateTokenType ensures the entity's type is in allowed.
func validateTokenType(allowed []TokenType, t TokenType) error {
	for _, a := range allowed {
		if a == t {
			return nil
		}
	}
	return newInvalidTokenType()
}

// validateRolesAndPermissions enforces that, when requested, the entity holds at
// least one of the required roles and at least one of the required permissions.
func validateRolesAndPermissions(e *Entity, opts *ValidateTokenOptions) error {
	if opts == nil {
		return nil
	}
	if len(opts.Roles) > 0 && !containsAny(e.Roles, opts.Roles) {
		return newInsufficientRole()
	}
	if len(opts.Permissions) > 0 && !containsAny(e.Permissions, opts.Permissions) {
		return newInsufficientPermission()
	}
	return nil
}

func requestsRolesOrPermissions(opts *ValidateTokenOptions) bool {
	return opts != nil && (len(opts.Roles) > 0 || len(opts.Permissions) > 0)
}
