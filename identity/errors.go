package identity

import (
	"errors"
	"fmt"
)

// StatusCodeError carries an HTTP status code alongside a message, mirroring the
// Node SDK's StatusCodeError. It wraps a sentinel so callers can match with
// errors.Is and inspect the status code with errors.As.
type StatusCodeError struct {
	StatusCode int
	Message    string
	kind       error
}

func (e *StatusCodeError) Error() string { return e.Message }
func (e *StatusCodeError) Unwrap() error { return e.kind }

// Sentinels for errors.Is matching.
var (
	ErrFailedToAuthenticate   = errors.New("failed to verify authentication")
	ErrInsufficientPermission = errors.New("insufficient permission")
	ErrInsufficientRole       = errors.New("insufficient role")
	ErrInvalidTokenType       = errors.New("invalid token type")
	ErrMaxAgeExceeded         = errors.New("max age exceeded")
	ErrMissingACR             = errors.New("missing acr")
	ErrMissingAMR             = errors.New("missing amr")
)

var errInvalidSignature = fmt.Errorf("invalid signature: %w", ErrFailedToAuthenticate)

func newFailedToAuthenticate() *StatusCodeError {
	return &StatusCodeError{StatusCode: 401, Message: "Failed to verify authentication", kind: ErrFailedToAuthenticate}
}

func newInvalidSignature() *StatusCodeError {
	return &StatusCodeError{StatusCode: 401, Message: "Failed to verify authentication", kind: errInvalidSignature}
}

func newInsufficientPermission() *StatusCodeError {
	return &StatusCodeError{StatusCode: 403, Message: "Failed to verify authentication", kind: ErrInsufficientPermission}
}

func newInsufficientRole() *StatusCodeError {
	return &StatusCodeError{StatusCode: 403, Message: "Insufficient role", kind: ErrInsufficientRole}
}

func newInvalidTokenType() *StatusCodeError {
	return &StatusCodeError{StatusCode: 400, Message: "Invalid token type", kind: ErrInvalidTokenType}
}

func newMaxAgeExceeded() *StatusCodeError {
	return &StatusCodeError{StatusCode: 401, Message: "Max age exceeded", kind: ErrMaxAgeExceeded}
}

func newMissingACR(acr string) *StatusCodeError {
	return &StatusCodeError{StatusCode: 401, Message: fmt.Sprintf("Missing ACR: %s", acr), kind: ErrMissingACR}
}

func newMissingAMR() *StatusCodeError {
	return &StatusCodeError{StatusCode: 401, Message: "AMR is missing", kind: ErrMissingAMR}
}
