package entitlements

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/frontegg/go-sdk/entitlements/engine"
	"github.com/frontegg/go-sdk/entitlements/storage"
	"github.com/frontegg/go-sdk/identity"
)

// UserScoped answers entitlement questions for a single resolved entity,
// mirroring the Node EntitlementsUserScoped.
type UserScoped struct {
	tenantID          string
	userID            string
	permissions       []string
	permissionRegexps []*regexp.Regexp
	snapshot          *storage.Snapshot
	predefinedAttrs   map[string]any
}

func newUserScoped(entity *identity.Entity, snap *storage.Snapshot, predefined map[string]any) *UserScoped {
	us := &UserScoped{
		tenantID:        entity.TenantID,
		userID:          findUserID(entity),
		snapshot:        snap,
		predefinedAttrs: predefined,
	}
	for _, p := range entity.Permissions {
		if strings.Contains(p, "*") {
			if re := engine.CreatePermissionCheckRegex(p); re != nil {
				us.permissionRegexps = append(us.permissionRegexps, re)
			}
		} else {
			us.permissions = append(us.permissions, p)
		}
	}
	return us
}

// IsEntitledToFeature reports whether the entity is entitled to a feature,
// considering direct entitlements, feature flags, then plan targeting rules.
func (u *UserScoped) IsEntitledToFeature(ctx context.Context, featureKey string, attributes map[string]any) IsEntitledResult {
	result := u.entitlementResult(featureKey)
	if result.Result {
		return result
	}

	merged := u.mergeAttributes(attributes)

	if ff := u.featureFlagResult(featureKey, merged); ff.Result {
		return ff
	}
	if tr := u.planTargetingResult(featureKey, merged); tr.Result {
		return tr
	}
	return result
}

// IsEntitledToPermission reports whether the entity holds a permission and is
// entitled to any feature it links to.
func (u *UserScoped) IsEntitledToPermission(ctx context.Context, permissionKey string, attributes map[string]any) IsEntitledResult {
	if !u.hasPermission(permissionKey) {
		return IsEntitledResult{Result: false, Justification: JustificationMissingPermission}
	}

	features := u.snapshot.GetLinkedFeatures(permissionKey)
	if len(features) == 0 {
		return IsEntitledResult{Result: true}
	}

	hasExpired := false
	for feature := range features {
		r := u.IsEntitledToFeature(ctx, feature, attributes)
		if r.Result {
			return IsEntitledResult{Result: true}
		}
		if r.Justification == JustificationBundleExpired {
			hasExpired = true
		}
	}

	just := JustificationMissingFeature
	if hasExpired {
		just = JustificationBundleExpired
	}
	return IsEntitledResult{Result: false, Justification: just}
}

// FeatureQuery and PermissionQuery are the inputs to IsEntitledTo.
type FeatureQuery struct{ FeatureKey string }
type PermissionQuery struct{ PermissionKey string }

// ErrAmbiguousQuery is returned when neither or both of feature/permission are given.
var (
	ErrBothKeys    = errors.New("cannot check both feature and permission entitlement at the same time")
	ErrNeitherKeys = errors.New("neither feature, nor permission key is provided")
)

// IsEntitledTo checks a feature or permission entitlement. Exactly one of
// featureKey/permissionKey must be non-empty.
func (u *UserScoped) IsEntitledTo(ctx context.Context, featureKey, permissionKey string, attributes map[string]any) (IsEntitledResult, error) {
	switch {
	case featureKey != "" && permissionKey != "":
		return IsEntitledResult{}, ErrBothKeys
	case featureKey != "":
		return u.IsEntitledToFeature(ctx, featureKey, attributes), nil
	case permissionKey != "":
		return u.IsEntitledToPermission(ctx, permissionKey, attributes), nil
	default:
		return IsEntitledResult{}, ErrNeitherKeys
	}
}

func (u *UserScoped) entitlementResult(featureKey string) IsEntitledResult {
	var expTimes []int64
	if exp, ok := u.snapshot.GetEntitlementExpirationTime(featureKey, u.tenantID, ""); ok {
		expTimes = append(expTimes, exp)
	}
	if u.userID != "" {
		if exp, ok := u.snapshot.GetEntitlementExpirationTime(featureKey, u.tenantID, u.userID); ok {
			expTimes = append(expTimes, exp)
		}
	}

	if len(expTimes) == 0 {
		return IsEntitledResult{Result: false, Justification: JustificationMissingFeature}
	}

	expTime := storage.PickExpTimestamp(expTimes)
	if expTime == storage.NoExpire || expTime > time.Now().UnixMilli() {
		return IsEntitledResult{Result: true}
	}
	return IsEntitledResult{Result: false, Justification: JustificationBundleExpired}
}

func (u *UserScoped) featureFlagResult(featureKey string, attrs map[string]any) IsEntitledResult {
	for _, flag := range u.snapshot.GetFeatureFlags(featureKey) {
		if engine.EvaluateFeatureFlag(flag, attrs).Treatment == engine.TreatmentTrue {
			return IsEntitledResult{Result: true}
		}
	}
	return IsEntitledResult{Result: false, Justification: JustificationMissingFeature}
}

func (u *UserScoped) planTargetingResult(featureKey string, attrs map[string]any) IsEntitledResult {
	for _, plan := range u.snapshot.GetPlans(featureKey) {
		if engine.EvaluatePlan(plan, attrs).Treatment == engine.TreatmentTrue {
			return IsEntitledResult{Result: true}
		}
	}
	return IsEntitledResult{Result: false, Justification: JustificationMissingFeature}
}

func (u *UserScoped) hasPermission(permissionKey string) bool {
	for _, p := range u.permissions {
		if p == permissionKey {
			return true
		}
	}
	for _, re := range u.permissionRegexps {
		if re.MatchString(permissionKey) {
			return true
		}
	}
	return false
}

func (u *UserScoped) mergeAttributes(attributes map[string]any) map[string]any {
	merged := map[string]any{}
	for k, v := range attributes {
		merged[k] = v
	}
	for k, v := range u.predefinedAttrs {
		merged[k] = v
	}
	return merged
}

func findUserID(entity *identity.Entity) string {
	switch entity.Type {
	case identity.UserToken:
		return entity.Sub
	case identity.UserAPIToken, identity.UserAccessToken:
		return entity.UserID
	default:
		return ""
	}
}
