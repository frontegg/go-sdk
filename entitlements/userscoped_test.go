package entitlements

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/frontegg/go-sdk/entitlements/apitypes"
	"github.com/frontegg/go-sdk/entitlements/storage"
	"github.com/frontegg/go-sdk/identity"
)

func ptr(s string) *string { return &s }

func buildSnapshot(t *testing.T, data apitypes.SnapshotData) *storage.Snapshot {
	t.Helper()
	return storage.Build(apitypes.GetDTO{Data: data, SnapshotOffset: 1}, "1")
}

func TestDirectTenantEntitlement(t *testing.T) {
	future := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	snap := buildSnapshot(t, apitypes.SnapshotData{
		Features:       []apitypes.FeatureTuple{{ID: "f1", Key: "feature-a", Permissions: []string{"a.read"}}},
		FeatureBundles: []apitypes.FeatureBundleTuple{{ID: "b1", FeatureIDs: []string{"f1"}, DefaultTreatment: "false"}},
		Entitlements:   []apitypes.EntitlementTuple{{FeatureBundleID: "b1", TenantID: "t-1", ExpirationDate: ptr(future)}},
	})

	us := newUserScoped(&identity.Entity{TenantID: "t-1", Type: identity.UserToken, Sub: "u-1"}, snap, nil)
	res := us.IsEntitledToFeature(context.Background(), "feature-a", nil)
	assert.True(t, res.Result)
}

func TestExpiredBundle(t *testing.T) {
	past := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	snap := buildSnapshot(t, apitypes.SnapshotData{
		Features:       []apitypes.FeatureTuple{{ID: "f1", Key: "feature-a"}},
		FeatureBundles: []apitypes.FeatureBundleTuple{{ID: "b1", FeatureIDs: []string{"f1"}, DefaultTreatment: "false"}},
		Entitlements:   []apitypes.EntitlementTuple{{FeatureBundleID: "b1", TenantID: "t-1", ExpirationDate: ptr(past)}},
	})
	us := newUserScoped(&identity.Entity{TenantID: "t-1", Type: identity.UserToken}, snap, nil)
	res := us.IsEntitledToFeature(context.Background(), "feature-a", nil)
	assert.False(t, res.Result)
	assert.Equal(t, JustificationBundleExpired, res.Justification)
}

func TestMissingFeature(t *testing.T) {
	snap := buildSnapshot(t, apitypes.SnapshotData{})
	us := newUserScoped(&identity.Entity{TenantID: "t-1", Type: identity.UserToken}, snap, nil)
	res := us.IsEntitledToFeature(context.Background(), "nope", nil)
	assert.False(t, res.Result)
	assert.Equal(t, JustificationMissingFeature, res.Justification)
}

func TestNoExpireEntitlement(t *testing.T) {
	snap := buildSnapshot(t, apitypes.SnapshotData{
		Features:       []apitypes.FeatureTuple{{ID: "f1", Key: "feature-a"}},
		FeatureBundles: []apitypes.FeatureBundleTuple{{ID: "b1", FeatureIDs: []string{"f1"}, DefaultTreatment: "false"}},
		Entitlements:   []apitypes.EntitlementTuple{{FeatureBundleID: "b1", TenantID: "t-1"}}, // nil expiration => NoExpire
	})
	us := newUserScoped(&identity.Entity{TenantID: "t-1", Type: identity.UserToken}, snap, nil)
	assert.True(t, us.IsEntitledToFeature(context.Background(), "feature-a", nil).Result)
}

func TestFeatureFlagPath(t *testing.T) {
	snap := buildSnapshot(t, apitypes.SnapshotData{
		Features: []apitypes.FeatureTuple{{ID: "f1", Key: "feature-a"}},
		FeatureFlags: []apitypes.FeatureFlagTuple{{
			FeatureKey: "feature-a", On: true, DefaultTreatment: "false", OffTreatment: "false",
			Rules: []apitypes.IRule{{
				ConditionLogic: "and", Treatment: "true",
				Conditions: []apitypes.IRuleCondition{{Attribute: "plan", Op: "in_list", Value: map[string]any{"list": []any{"pro"}}}},
			}},
		}},
	})
	us := newUserScoped(&identity.Entity{TenantID: "t-1", Type: identity.UserToken}, snap, nil)

	assert.True(t, us.IsEntitledToFeature(context.Background(), "feature-a", map[string]any{"plan": "pro"}).Result)
	assert.False(t, us.IsEntitledToFeature(context.Background(), "feature-a", map[string]any{"plan": "free"}).Result)
}

func TestPermissionEntitlement(t *testing.T) {
	snap := buildSnapshot(t, apitypes.SnapshotData{
		Features:       []apitypes.FeatureTuple{{ID: "f1", Key: "feature-a", Permissions: []string{"a.read"}}},
		FeatureBundles: []apitypes.FeatureBundleTuple{{ID: "b1", FeatureIDs: []string{"f1"}, DefaultTreatment: "false"}},
		Entitlements:   []apitypes.EntitlementTuple{{FeatureBundleID: "b1", TenantID: "t-1"}},
	})
	// entity must hold the permission to even be considered
	us := newUserScoped(&identity.Entity{TenantID: "t-1", Type: identity.UserToken, Permissions: []string{"a.read"}}, snap, nil)

	res := us.IsEntitledToPermission(context.Background(), "a.read", nil)
	assert.True(t, res.Result)

	// missing permission on the entity
	us2 := newUserScoped(&identity.Entity{TenantID: "t-1", Type: identity.UserToken}, snap, nil)
	res2 := us2.IsEntitledToPermission(context.Background(), "a.read", nil)
	assert.False(t, res2.Result)
	assert.Equal(t, JustificationMissingPermission, res2.Justification)
}

func TestWildcardPermission(t *testing.T) {
	snap := buildSnapshot(t, apitypes.SnapshotData{})
	us := newUserScoped(&identity.Entity{TenantID: "t-1", Type: identity.UserToken, Permissions: []string{"a.*"}}, snap, nil)
	// a.* matches a.read; no linked features => entitled true
	assert.True(t, us.IsEntitledToPermission(context.Background(), "a.read", nil).Result)
}

func TestIsEntitledToValidation(t *testing.T) {
	snap := buildSnapshot(t, apitypes.SnapshotData{})
	us := newUserScoped(&identity.Entity{TenantID: "t-1", Type: identity.UserToken}, snap, nil)

	_, err := us.IsEntitledTo(context.Background(), "f", "p", nil)
	assert.ErrorIs(t, err, ErrBothKeys)
	_, err = us.IsEntitledTo(context.Background(), "", "", nil)
	assert.ErrorIs(t, err, ErrNeitherKeys)
}
