package identity

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestValidateStepUpSuccess(t *testing.T) {
	e := &Entity{ACR: stepUpACRValue, AMR: []string{"mfa", "otp"}}
	assert.NoError(t, validateStepUp(e, StepUpOptions{}))
}

func TestValidateStepUpMissingACR(t *testing.T) {
	e := &Entity{ACR: "wrong", AMR: []string{"mfa", "otp"}}
	err := validateStepUp(e, StepUpOptions{})
	assert.ErrorIs(t, err, ErrMissingACR)
}

func TestValidateStepUpMissingAMRMethod(t *testing.T) {
	e := &Entity{ACR: stepUpACRValue, AMR: []string{"mfa"}} // no strong method
	err := validateStepUp(e, StepUpOptions{})
	assert.ErrorIs(t, err, ErrMissingAMR)
}

func TestValidateStepUpMissingMFA(t *testing.T) {
	e := &Entity{ACR: stepUpACRValue, AMR: []string{"otp"}} // no mfa
	err := validateStepUp(e, StepUpOptions{})
	assert.ErrorIs(t, err, ErrMissingAMR)
}

func TestValidateStepUpMaxAgeOK(t *testing.T) {
	e := &Entity{ACR: stepUpACRValue, AMR: []string{"mfa", "sms"}, AuthTime: time.Now().Unix() - 100}
	assert.NoError(t, validateStepUp(e, StepUpOptions{MaxAge: 3600}))
}

func TestValidateStepUpMaxAgeExceeded(t *testing.T) {
	e := &Entity{ACR: stepUpACRValue, AMR: []string{"mfa", "sms"}, AuthTime: time.Now().Unix() - 5000}
	err := validateStepUp(e, StepUpOptions{MaxAge: 3600})
	assert.ErrorIs(t, err, ErrMaxAgeExceeded)
}
