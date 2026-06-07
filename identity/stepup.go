package identity

import "time"

// Step-up authentication constants, mirroring src/clients/identity/step-up/constants.ts.
const (
	stepUpACRValue = "http://schemas.openid.net/pape/policies/2007/06/multi-factor"
	amrMFAValue    = "mfa"
)

var amrMethodValues = []string{"otp", "sms", "hwk", "sso"}

// validateStepUp checks that the entity reflects a stepped-up session: the ACR
// must equal the multi-factor policy, the AMR must include "mfa" and at least
// one strong method, and (when opts.MaxAge > 0) the session must be within
// MaxAge seconds of auth_time.
func validateStepUp(e *Entity, opts StepUpOptions) error {
	if e.ACR != stepUpACRValue {
		return newMissingACR(stepUpACRValue)
	}

	if !contains(e.AMR, amrMFAValue) || !containsAny(e.AMR, amrMethodValues) {
		return newMissingAMR()
	}

	if opts.MaxAge > 0 {
		diff := float64(time.Now().Unix()) - float64(e.AuthTime)
		if diff > float64(opts.MaxAge) {
			return newMaxAgeExceeded()
		}
	}
	return nil
}

func contains(haystack []string, needle string) bool {
	for _, h := range haystack {
		if h == needle {
			return true
		}
	}
	return false
}

func containsAny(haystack, needles []string) bool {
	for _, n := range needles {
		if contains(haystack, n) {
			return true
		}
	}
	return false
}
