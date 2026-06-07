package identity

import "context"

// authorizationResolver handles JWTs from the Authorization header
// (userToken, userApiToken, tenantApiToken). Mirrors AuthorizationJWTResolver.
type authorizationResolver struct{}

var authorizationAllowedTypes = []TokenType{TenantAPIToken, UserAPIToken, UserToken}

func (r *authorizationResolver) shouldHandle(t AuthHeaderType) bool { return t == JWTHeader }

func (r *authorizationResolver) validateToken(_ context.Context, token, publicKey string, opts *ValidateTokenOptions) (*Entity, error) {
	entity, err := verifyAndDecode(token, publicKey)
	if err != nil {
		return nil, err
	}
	if err := validateTokenType(authorizationAllowedTypes, entity.Type); err != nil {
		return nil, err
	}

	if requestsRolesOrPermissions(opts) {
		if err := validateRolesAndPermissions(entity, opts); err != nil {
			return nil, err
		}
	}

	if opts != nil && opts.StepUp != nil {
		if err := validateStepUp(entity, *opts.StepUp); err != nil {
			return nil, err
		}
	}

	return entity, nil
}
