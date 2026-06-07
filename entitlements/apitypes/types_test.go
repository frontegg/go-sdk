package apitypes

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFeatureTupleUnmarshal(t *testing.T) {
	var ft FeatureTuple
	require.NoError(t, json.Unmarshal([]byte(`["f1","feature-a",["p.read","p.write"]]`), &ft))
	assert.Equal(t, "f1", ft.ID)
	assert.Equal(t, "feature-a", ft.Key)
	assert.Equal(t, []string{"p.read", "p.write"}, ft.Permissions)
}

func TestFeatureBundleTupleUnmarshal(t *testing.T) {
	var bt FeatureBundleTuple
	raw := `["b1",["f1","f2"],"false",[{"description":"d","conditionLogic":"and","treatment":"true","conditions":[{"attribute":"x","attributeType":"custom","negate":false,"op":"equal","value":{"number":1}}]}]]`
	require.NoError(t, json.Unmarshal([]byte(raw), &bt))
	assert.Equal(t, "b1", bt.ID)
	assert.Equal(t, []string{"f1", "f2"}, bt.FeatureIDs)
	assert.Equal(t, "false", bt.DefaultTreatment)
	require.Len(t, bt.Rules, 1)
	assert.Equal(t, "equal", bt.Rules[0].Conditions[0].Op)
}

func TestEntitlementTupleUnmarshalWithNulls(t *testing.T) {
	var et EntitlementTuple
	require.NoError(t, json.Unmarshal([]byte(`["b1","t-1",null,null]`), &et))
	assert.Equal(t, "b1", et.FeatureBundleID)
	assert.Equal(t, "t-1", et.TenantID)
	assert.Nil(t, et.UserID)
	assert.Nil(t, et.ExpirationDate)

	var et2 EntitlementTuple
	require.NoError(t, json.Unmarshal([]byte(`["b1","t-1","u-1","2030-01-01T00:00:00Z"]`), &et2))
	require.NotNil(t, et2.UserID)
	assert.Equal(t, "u-1", *et2.UserID)
	require.NotNil(t, et2.ExpirationDate)
}

func TestFeatureFlagTupleUnmarshal(t *testing.T) {
	var fft FeatureFlagTuple
	require.NoError(t, json.Unmarshal([]byte(`["feat-a",true,"boolean","false","false",[]]`), &fft))
	assert.Equal(t, "feat-a", fft.FeatureKey)
	assert.True(t, fft.On)
	assert.Equal(t, "boolean", fft.TreatmentType)
	assert.Empty(t, fft.Rules)
}

func TestTupleShortArrayLeavesZeroValues(t *testing.T) {
	var ft FeatureTuple
	require.NoError(t, json.Unmarshal([]byte(`["only-id"]`), &ft))
	assert.Equal(t, "only-id", ft.ID)
	assert.Empty(t, ft.Key)
	assert.Nil(t, ft.Permissions)
}

func TestTupleUnmarshalInvalidJSON(t *testing.T) {
	var ft FeatureTuple
	assert.Error(t, json.Unmarshal([]byte(`{"not":"an array"}`), &ft))
}

func TestGetDTOUnmarshal(t *testing.T) {
	raw := `{"snapshotOffset":42,"data":{"features":[["f1","k",["p"]]],"featureBundles":[],"entitlements":[],"featureFlags":[]}}`
	var dto GetDTO
	require.NoError(t, json.Unmarshal([]byte(raw), &dto))
	assert.Equal(t, 42, dto.SnapshotOffset)
	require.Len(t, dto.Data.Features, 1)
	assert.Equal(t, "k", dto.Data.Features[0].Key)
}
