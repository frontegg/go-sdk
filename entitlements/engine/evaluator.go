package engine

// createConditionEvaluator mirrors commons createConditionEvaluator: it builds a
// handler for the condition's operation and applies negation. An invalid value
// for the operation yields an always-false evaluator.
func createConditionEvaluator(c Condition) func(map[string]any) bool {
	op := buildOperation(c.Op, c.Value)
	if op == nil {
		return func(map[string]any) bool { return false }
	}
	return func(attrs map[string]any) bool {
		value, ok := attrs[c.Attribute]
		if !ok || value == nil {
			return false
		}
		result := op(value)
		if c.Negate {
			return !result
		}
		return result
	}
}

// evaluateGroup evaluates a group's items with AND (every) or OR (some) logic,
// recursing into nested groups.
func evaluateGroup(logic ConditionLogic, items []ConditionItem, attrs map[string]any) bool {
	eval := func(item ConditionItem) bool {
		if item.Group != nil {
			return evaluateGroup(item.Group.ConditionLogic, item.Group.Conditions, attrs)
		}
		if item.Condition != nil {
			return createConditionEvaluator(*item.Condition)(attrs)
		}
		return false
	}

	if logic == LogicOr {
		for _, item := range items {
			if eval(item) {
				return true
			}
		}
		return false
	}
	// AND (also the default): every item must hold. An empty group is true.
	for _, item := range items {
		if !eval(item) {
			return false
		}
	}
	return true
}

func ruleTreatable(r Rule, attrs map[string]any) bool {
	return evaluateGroup(r.ConditionLogic, r.Conditions, attrs)
}

// EvaluateFeatureFlag resolves a feature flag against attributes, mirroring the
// commons evaluateFeatureFlag.
func EvaluateFeatureFlag(ff FeatureFlag, attrs map[string]any) EvaluationResult {
	if !ff.On {
		return EvaluationResult{Treatment: ff.OffTreatment}
	}
	for _, r := range ff.Rules {
		if ruleTreatable(r, attrs) {
			return EvaluationResult{Treatment: r.Treatment}
		}
	}
	return EvaluationResult{Treatment: ff.DefaultTreatment}
}

// EvaluatePlan resolves a plan's targeting rules against attributes, mirroring
// the commons evaluatePlan.
func EvaluatePlan(p Plan, attrs map[string]any) EvaluationResult {
	for _, r := range p.Rules {
		if ruleTreatable(r, attrs) {
			return EvaluationResult{Treatment: r.Treatment}
		}
	}
	return EvaluationResult{Treatment: p.DefaultTreatment}
}
