// Package apitypes models the vendor-entitlements v1 snapshot DTO. The API
// encodes records as positional JSON tuples; each type below decodes from its
// array form.
package apitypes

import "encoding/json"

// IRuleCondition is a single rule condition in the snapshot.
type IRuleCondition struct {
	Attribute     string         `json:"attribute"`
	AttributeType string         `json:"attributeType"`
	Negate        bool           `json:"negate"`
	Op            string         `json:"op"`
	Value         map[string]any `json:"value"`
}

// IRule is a feature-flag / plan rule in the snapshot.
type IRule struct {
	Description    string           `json:"description"`
	ConditionLogic string           `json:"conditionLogic"`
	Conditions     []IRuleCondition `json:"conditions"`
	Treatment      string           `json:"treatment"`
}

// FeatureTuple is [id, key, permissionIds].
type FeatureTuple struct {
	ID          string
	Key         string
	Permissions []string
}

func (t *FeatureTuple) UnmarshalJSON(b []byte) error {
	return decodeTuple(b, &t.ID, &t.Key, &t.Permissions)
}

// FeatureBundleTuple is [id, featureIds, defaultTreatment, rules].
type FeatureBundleTuple struct {
	ID               string
	FeatureIDs       []string
	DefaultTreatment string
	Rules            []IRule
}

func (t *FeatureBundleTuple) UnmarshalJSON(b []byte) error {
	return decodeTuple(b, &t.ID, &t.FeatureIDs, &t.DefaultTreatment, &t.Rules)
}

// EntitlementTuple is [featureBundleId, tenantId, userId?, expirationDate?].
type EntitlementTuple struct {
	FeatureBundleID string
	TenantID        string
	UserID          *string
	ExpirationDate  *string
}

func (t *EntitlementTuple) UnmarshalJSON(b []byte) error {
	return decodeTuple(b, &t.FeatureBundleID, &t.TenantID, &t.UserID, &t.ExpirationDate)
}

// FeatureFlagTuple is [featureKey, on, treatmentType, defaultTreatment, offTreatment, rules].
type FeatureFlagTuple struct {
	FeatureKey       string
	On               bool
	TreatmentType    string
	DefaultTreatment string
	OffTreatment     string
	Rules            []IRule
}

func (t *FeatureFlagTuple) UnmarshalJSON(b []byte) error {
	return decodeTuple(b, &t.FeatureKey, &t.On, &t.TreatmentType, &t.DefaultTreatment, &t.OffTreatment, &t.Rules)
}

// SnapshotData is the inner data object of the snapshot.
type SnapshotData struct {
	Features       []FeatureTuple       `json:"features"`
	FeatureBundles []FeatureBundleTuple `json:"featureBundles"`
	Entitlements   []EntitlementTuple   `json:"entitlements"`
	FeatureFlags   []FeatureFlagTuple   `json:"featureFlags"`
}

// GetDTO is the vendor-entitlements snapshot response.
type GetDTO struct {
	Data           SnapshotData `json:"data"`
	SnapshotOffset int          `json:"snapshotOffset"`
}

// SnapshotOffsetDTO is the lightweight offset-only response.
type SnapshotOffsetDTO struct {
	SnapshotOffset int `json:"snapshotOffset"`
}

// decodeTuple unmarshals a JSON array into the given positional targets. A null
// or missing element leaves its target untouched.
func decodeTuple(b []byte, targets ...any) error {
	var raw []json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	for i, target := range targets {
		if i >= len(raw) || string(raw[i]) == "null" {
			continue
		}
		if err := json.Unmarshal(raw[i], target); err != nil {
			return err
		}
	}
	return nil
}
