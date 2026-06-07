// Package storage builds the in-memory read models the entitlements client
// queries, mirroring the Node SDK's SourcesMapper + InMemoryEntitlementsCache.
package storage

import (
	"time"

	"github.com/frontegg/go-sdk/entitlements/apitypes"
	"github.com/frontegg/go-sdk/entitlements/engine"
)

// NoExpire marks an entitlement that never expires.
const NoExpire int64 = -1

const unbundledSrcID = "__unbundled__"

// Snapshot holds the precomputed read models for a vendor-entitlements snapshot.
type Snapshot struct {
	Revision string

	// entitlements maps "tenantId:userId:featureKey" to an expiration time in ms
	// (or NoExpire).
	entitlements map[string]int64
	// permissions maps a permission to the set of feature keys it links to.
	permissions map[string]map[string]struct{}
	// featureFlags maps a feature key to its flags.
	featureFlags map[string][]engine.FeatureFlag
	// plans maps a feature key to the plans referencing it.
	plans map[string][]engine.Plan
}

// GetEntitlementExpirationTime returns the entitlement expiry for the feature,
// tenant and optional user, and whether an entitlement exists.
func (s *Snapshot) GetEntitlementExpirationTime(featureKey, tenantID, userID string) (int64, bool) {
	v, ok := s.entitlements[entitlementKey(featureKey, tenantID, userID)]
	return v, ok
}

// GetLinkedFeatures returns the set of features linked to a permission.
func (s *Snapshot) GetLinkedFeatures(permission string) map[string]struct{} {
	if m, ok := s.permissions[permission]; ok {
		return m
	}
	return map[string]struct{}{}
}

// GetFeatureFlags returns the flags configured for a feature key.
func (s *Snapshot) GetFeatureFlags(featureKey string) []engine.FeatureFlag {
	return s.featureFlags[featureKey]
}

// GetPlans returns the plans referencing a feature key.
func (s *Snapshot) GetPlans(featureKey string) []engine.Plan {
	return s.plans[featureKey]
}

func entitlementKey(featureKey, tenantID, userID string) string {
	return tenantID + ":" + userID + ":" + featureKey
}

type featureSource struct {
	id          string
	key         string
	permissions []string
}

type bundleSource struct {
	id        string
	features  map[string]featureSource      // featureKey -> source
	userEnt   map[string]map[string][]int64 // tenant -> user -> expTimes
	tenantEnt map[string][]int64            // tenant -> expTimes
}

// Build constructs a Snapshot from a snapshot DTO. revision identifies it.
func Build(dto apitypes.GetDTO, revision string) *Snapshot {
	s := &Snapshot{
		Revision:     revision,
		entitlements: map[string]int64{},
		permissions:  map[string]map[string]struct{}{},
		featureFlags: map[string][]engine.FeatureFlag{},
		plans:        map[string][]engine.Plan{},
	}

	bundles := buildBundles(dto.Data)
	s.setupEntitlements(bundles)
	s.setupPermissions(bundles)
	s.setupFeatureFlags(dto.Data)
	s.setupPlans(dto.Data)
	return s
}

func buildBundles(data apitypes.SnapshotData) map[string]*bundleSource {
	bundles := map[string]*bundleSource{}

	featuresByID := map[string]featureSource{}
	unbundled := map[string]struct{}{}
	for _, f := range data.Features {
		featuresByID[f.ID] = featureSource{id: f.ID, key: f.Key, permissions: f.Permissions}
		unbundled[f.ID] = struct{}{}
	}

	for _, b := range data.FeatureBundles {
		bs := &bundleSource{
			id:        b.ID,
			features:  map[string]featureSource{},
			userEnt:   map[string]map[string][]int64{},
			tenantEnt: map[string][]int64{},
		}
		for _, fID := range b.FeatureIDs {
			if fs, ok := featuresByID[fID]; ok {
				bs.features[fs.key] = fs
				delete(unbundled, fID)
			}
		}
		bundles[b.ID] = bs
	}

	for _, e := range data.Entitlements {
		bundle, ok := bundles[e.FeatureBundleID]
		if !ok {
			continue
		}
		exp := parseExpiration(e.ExpirationDate)
		if e.UserID != nil {
			if bundle.userEnt[e.TenantID] == nil {
				bundle.userEnt[e.TenantID] = map[string][]int64{}
			}
			bundle.userEnt[e.TenantID][*e.UserID] = append(bundle.userEnt[e.TenantID][*e.UserID], exp)
		} else {
			bundle.tenantEnt[e.TenantID] = append(bundle.tenantEnt[e.TenantID], exp)
		}
	}

	// dummy bundle for unbundled features
	dummy := &bundleSource{
		id:        unbundledSrcID,
		features:  map[string]featureSource{},
		userEnt:   map[string]map[string][]int64{},
		tenantEnt: map[string][]int64{},
	}
	for fID := range unbundled {
		fs := featuresByID[fID]
		dummy.features[fs.key] = fs
	}
	bundles[unbundledSrcID] = dummy

	return bundles
}

func (s *Snapshot) setupEntitlements(bundles map[string]*bundleSource) {
	for _, bundle := range bundles {
		for tenantID, users := range bundle.userEnt {
			for userID, expTimes := range users {
				exp := PickExpTimestamp(expTimes)
				for _, feat := range bundle.features {
					s.entitlements[entitlementKey(feat.key, tenantID, userID)] = exp
				}
			}
		}
		for tenantID, expTimes := range bundle.tenantEnt {
			exp := PickExpTimestamp(expTimes)
			for _, feat := range bundle.features {
				s.entitlements[entitlementKey(feat.key, tenantID, "")] = exp
			}
		}
	}
}

func (s *Snapshot) setupPermissions(bundles map[string]*bundleSource) {
	for _, bundle := range bundles {
		for _, feat := range bundle.features {
			for _, perm := range feat.permissions {
				if s.permissions[perm] == nil {
					s.permissions[perm] = map[string]struct{}{}
				}
				s.permissions[perm][feat.key] = struct{}{}
			}
		}
	}
}

func (s *Snapshot) setupFeatureFlags(data apitypes.SnapshotData) {
	known := map[string]struct{}{}
	for _, f := range data.Features {
		known[f.Key] = struct{}{}
	}
	for _, flag := range data.FeatureFlags {
		if _, ok := known[flag.FeatureKey]; ok {
			s.featureFlags[flag.FeatureKey] = append(s.featureFlags[flag.FeatureKey], mapFeatureFlag(flag))
		}
	}
}

func (s *Snapshot) setupPlans(data apitypes.SnapshotData) {
	keyByID := map[string]string{}
	for _, f := range data.Features {
		keyByID[f.ID] = f.Key
	}
	for _, b := range data.FeatureBundles {
		for _, fID := range b.FeatureIDs {
			if key, ok := keyByID[fID]; ok {
				s.plans[key] = append(s.plans[key], mapPlan(b))
			}
		}
	}
}

// PickExpTimestamp returns the minimum when any value is negative (NoExpire),
// otherwise the maximum, mirroring pickExpTimestamp.
func PickExpTimestamp(values []int64) int64 {
	if len(values) == 0 {
		return 0
	}
	min, max := values[0], values[0]
	for _, v := range values {
		if v < min {
			min = v
		}
		if v > max {
			max = v
		}
	}
	if min < 0 {
		return min
	}
	return max
}

func parseExpiration(date *string) int64 {
	if date == nil {
		return NoExpire
	}
	for _, layout := range []string{time.RFC3339, time.RFC3339Nano, "2006-01-02"} {
		if ts, err := time.Parse(layout, *date); err == nil {
			return ts.UnixMilli()
		}
	}
	return NoExpire
}
