package storage

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/frontegg/go-sdk/entitlements/apitypes"
	"github.com/frontegg/go-sdk/entitlements/engine"
)

func sptr(s string) *string { return &s }

func TestPickExpTimestamp(t *testing.T) {
	assert.Equal(t, int64(0), PickExpTimestamp(nil))
	assert.Equal(t, int64(30), PickExpTimestamp([]int64{10, 30, 20})) // max when all positive
	assert.Equal(t, NoExpire, PickExpTimestamp([]int64{10, -1, 20}))  // min when any negative
	assert.Equal(t, int64(5), PickExpTimestamp([]int64{5}))
}

func TestParseExpiration(t *testing.T) {
	assert.Equal(t, NoExpire, parseExpiration(nil))
	ts := "2030-01-02T03:04:05Z"
	want, _ := time.Parse(time.RFC3339, ts)
	assert.Equal(t, want.UnixMilli(), parseExpiration(&ts))
	assert.Equal(t, NoExpire, parseExpiration(sptr("not-a-date")))
}

func TestBuildTenantAndUserEntitlements(t *testing.T) {
	future := "2030-01-01T00:00:00Z"
	snap := Build(apitypes.GetDTO{Data: apitypes.SnapshotData{
		Features: []apitypes.FeatureTuple{{ID: "f1", Key: "feat-a", Permissions: []string{"a.read", "a.write"}}},
		FeatureBundles: []apitypes.FeatureBundleTuple{
			{ID: "b1", FeatureIDs: []string{"f1"}, DefaultTreatment: "false"},
		},
		Entitlements: []apitypes.EntitlementTuple{
			{FeatureBundleID: "b1", TenantID: "t-1", ExpirationDate: &future},
			{FeatureBundleID: "b1", TenantID: "t-1", UserID: sptr("u-1"), ExpirationDate: &future},
		},
	}, SnapshotOffset: 3}, "3")

	assert.Equal(t, "3", snap.Revision)

	// tenant-level entitlement (userID "")
	exp, ok := snap.GetEntitlementExpirationTime("feat-a", "t-1", "")
	assert.True(t, ok)
	assert.Greater(t, exp, int64(0))

	// user-level entitlement
	_, ok = snap.GetEntitlementExpirationTime("feat-a", "t-1", "u-1")
	assert.True(t, ok)

	// missing combination
	_, ok = snap.GetEntitlementExpirationTime("feat-a", "t-2", "")
	assert.False(t, ok)

	// permissions linked to the feature
	assert.Contains(t, snap.GetLinkedFeatures("a.read"), "feat-a")
	assert.Contains(t, snap.GetLinkedFeatures("a.write"), "feat-a")
	assert.Empty(t, snap.GetLinkedFeatures("nope"))
}

func TestBuildUnbundledFeatureStillHasPermissions(t *testing.T) {
	// a feature not referenced by any bundle should still land in the dummy bundle
	snap := Build(apitypes.GetDTO{Data: apitypes.SnapshotData{
		Features: []apitypes.FeatureTuple{{ID: "f9", Key: "loose", Permissions: []string{"loose.read"}}},
	}, SnapshotOffset: 1}, "1")

	assert.Contains(t, snap.GetLinkedFeatures("loose.read"), "loose")
}

func TestBuildFeatureFlagsAndPlans(t *testing.T) {
	snap := Build(apitypes.GetDTO{Data: apitypes.SnapshotData{
		Features: []apitypes.FeatureTuple{{ID: "f1", Key: "feat-a"}},
		FeatureBundles: []apitypes.FeatureBundleTuple{
			{ID: "b1", FeatureIDs: []string{"f1"}, DefaultTreatment: "true", Rules: []apitypes.IRule{
				{ConditionLogic: "and", Treatment: "true", Conditions: []apitypes.IRuleCondition{
					{Attribute: "x", Op: "equal", Value: map[string]any{"number": 1.0}},
				}},
			}},
		},
		FeatureFlags: []apitypes.FeatureFlagTuple{
			{FeatureKey: "feat-a", On: true, DefaultTreatment: "false", OffTreatment: "false"},
			{FeatureKey: "unknown-feature", On: true, DefaultTreatment: "false", OffTreatment: "false"},
		},
	}, SnapshotOffset: 1}, "1")

	flags := snap.GetFeatureFlags("feat-a")
	assert.Len(t, flags, 1)
	assert.True(t, flags[0].On)

	// flags for unknown features are dropped
	assert.Empty(t, snap.GetFeatureFlags("unknown-feature"))

	plans := snap.GetPlans("feat-a")
	assert.Len(t, plans, 1)
	assert.Equal(t, engine.Treatment("true"), plans[0].DefaultTreatment)
	assert.Len(t, plans[0].Rules, 1)
	assert.Equal(t, engine.OpEqual, plans[0].Rules[0].Conditions[0].Condition.Op)
}

func TestMappersDirect(t *testing.T) {
	ff := mapFeatureFlag(apitypes.FeatureFlagTuple{
		FeatureKey: "k", On: true, DefaultTreatment: "true", OffTreatment: "false",
		Rules: []apitypes.IRule{{ConditionLogic: "or", Treatment: "true", Conditions: []apitypes.IRuleCondition{
			{Attribute: "a", Negate: true, Op: "in_list", Value: map[string]any{"list": []any{"x"}}},
		}}},
	})
	assert.True(t, ff.On)
	assert.Equal(t, engine.LogicOr, ff.Rules[0].ConditionLogic)
	assert.True(t, ff.Rules[0].Conditions[0].Condition.Negate)

	plan := mapPlan(apitypes.FeatureBundleTuple{DefaultTreatment: "false"})
	assert.Equal(t, engine.Treatment("false"), plan.DefaultTreatment)
}
