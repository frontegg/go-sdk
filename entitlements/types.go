// Package entitlements provides the entitlements client and user-scoped
// entitlement checks, mirroring the Node SDK's EntitlementsClient.
package entitlements

// Justification explains a negative entitlement result.
type Justification string

const (
	JustificationMissingFeature    Justification = "missing-feature"
	JustificationMissingPermission Justification = "missing-permission"
	JustificationBundleExpired     Justification = "bundle-expired"
)

// IsEntitledResult is the outcome of an entitlement check. When Result is true,
// Justification is empty.
type IsEntitledResult struct {
	Result        bool
	Justification Justification
}
