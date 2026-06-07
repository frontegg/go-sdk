package storage

import (
	"github.com/frontegg/go-sdk/entitlements/apitypes"
	"github.com/frontegg/go-sdk/entitlements/engine"
)

func mapFeatureFlag(t apitypes.FeatureFlagTuple) engine.FeatureFlag {
	return engine.FeatureFlag{
		On:               t.On,
		DefaultTreatment: engine.Treatment(t.DefaultTreatment),
		OffTreatment:     engine.Treatment(t.OffTreatment),
		Rules:            mapRules(t.Rules),
	}
}

func mapPlan(t apitypes.FeatureBundleTuple) engine.Plan {
	return engine.Plan{
		DefaultTreatment: engine.Treatment(t.DefaultTreatment),
		Rules:            mapRules(t.Rules),
	}
}

func mapRules(rules []apitypes.IRule) []engine.Rule {
	out := make([]engine.Rule, 0, len(rules))
	for _, r := range rules {
		conditions := make([]engine.ConditionItem, 0, len(r.Conditions))
		for _, c := range r.Conditions {
			cond := c
			conditions = append(conditions, engine.ConditionItem{Condition: &engine.Condition{
				Attribute: cond.Attribute,
				Negate:    cond.Negate,
				Op:        engine.Operation(cond.Op),
				Value:     cond.Value,
			}})
		}
		out = append(out, engine.Rule{
			ConditionLogic: engine.ConditionLogic(r.ConditionLogic),
			Conditions:     conditions,
			Treatment:      engine.Treatment(r.Treatment),
		})
	}
	return out
}
