package entitlements

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/frontegg/go-sdk/entitlements/apitypes"
	"github.com/frontegg/go-sdk/identity"
)

func TestIsEntitledToDispatch(t *testing.T) {
	future := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	snap := buildSnapshot(t, apitypes.SnapshotData{
		Features:       []apitypes.FeatureTuple{{ID: "f1", Key: "feature-a", Permissions: []string{"a.read"}}},
		FeatureBundles: []apitypes.FeatureBundleTuple{{ID: "b1", FeatureIDs: []string{"f1"}, DefaultTreatment: "false"}},
		Entitlements:   []apitypes.EntitlementTuple{{FeatureBundleID: "b1", TenantID: "t-1", ExpirationDate: ptr(future)}},
	})
	us := newUserScoped(&identity.Entity{TenantID: "t-1", Type: identity.UserToken, Permissions: []string{"a.read"}}, snap, nil)

	res, err := us.IsEntitledTo(context.Background(), "feature-a", "", nil)
	assert.NoError(t, err)
	assert.True(t, res.Result)

	res, err = us.IsEntitledTo(context.Background(), "", "a.read", nil)
	assert.NoError(t, err)
	assert.True(t, res.Result)
}

func TestPermissionLinkedFeatureExpired(t *testing.T) {
	past := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	snap := buildSnapshot(t, apitypes.SnapshotData{
		Features:       []apitypes.FeatureTuple{{ID: "f1", Key: "feature-a", Permissions: []string{"a.read"}}},
		FeatureBundles: []apitypes.FeatureBundleTuple{{ID: "b1", FeatureIDs: []string{"f1"}, DefaultTreatment: "false"}},
		Entitlements:   []apitypes.EntitlementTuple{{FeatureBundleID: "b1", TenantID: "t-1", ExpirationDate: ptr(past)}},
	})
	us := newUserScoped(&identity.Entity{TenantID: "t-1", Type: identity.UserToken, Permissions: []string{"a.read"}}, snap, nil)

	res := us.IsEntitledToPermission(context.Background(), "a.read", nil)
	assert.False(t, res.Result)
	assert.Equal(t, JustificationBundleExpired, res.Justification)
}

func TestFindUserIDForAccessToken(t *testing.T) {
	assert.Equal(t, "u-1", findUserID(&identity.Entity{Type: identity.UserAccessToken, UserID: "u-1"}))
	assert.Equal(t, "u-2", findUserID(&identity.Entity{Type: identity.UserAPIToken, UserID: "u-2"}))
	assert.Equal(t, "sub-1", findUserID(&identity.Entity{Type: identity.UserToken, Sub: "sub-1"}))
	assert.Equal(t, "", findUserID(&identity.Entity{Type: identity.TenantAccessToken}))
}

func TestUserScopedUsesUserLevelEntitlement(t *testing.T) {
	future := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	snap := buildSnapshot(t, apitypes.SnapshotData{
		Features:       []apitypes.FeatureTuple{{ID: "f1", Key: "feature-a"}},
		FeatureBundles: []apitypes.FeatureBundleTuple{{ID: "b1", FeatureIDs: []string{"f1"}, DefaultTreatment: "false"}},
		Entitlements:   []apitypes.EntitlementTuple{{FeatureBundleID: "b1", TenantID: "t-1", UserID: ptr("u-1"), ExpirationDate: ptr(future)}},
	})
	// user-scoped to u-1 should see the user-level entitlement
	us := newUserScoped(&identity.Entity{TenantID: "t-1", Type: identity.UserAccessToken, UserID: "u-1"}, snap, nil)
	assert.True(t, us.IsEntitledToFeature(context.Background(), "feature-a", nil).Result)
}
