// Package engine is a Go port of @frontegg/entitlements-javascript-commons —
// the local feature-flag / plan rule-evaluation engine. It exposes the subset
// the SDK relies on: EvaluateFeatureFlag, EvaluatePlan, PrepareAttributes and
// CreatePermissionCheckRegex.
package engine

// Treatment is the outcome of a rule/flag evaluation.
type Treatment string

const (
	TreatmentTrue  Treatment = "true"
	TreatmentFalse Treatment = "false"
)

// ConditionLogic combines conditions within a rule or group.
type ConditionLogic string

const (
	LogicAnd ConditionLogic = "and"
	LogicOr  ConditionLogic = "or"
)

// Operation is a condition operator.
type Operation string

const (
	OpInList           Operation = "in_list"
	OpStartsWith       Operation = "starts_with"
	OpEndsWith         Operation = "ends_with"
	OpContains         Operation = "contains"
	OpMatches          Operation = "matches"
	OpEqual            Operation = "equal"
	OpGreaterThan      Operation = "greater_than"
	OpGreaterThanEqual Operation = "greater_than_equal"
	OpLesserThan       Operation = "lower_than"
	OpLesserThanEqual  Operation = "lower_than_equal"
	OpBetweenNumeric   Operation = "between_numeric"
	OpIs               Operation = "is"
	OpOn               Operation = "on"
	OpBetweenDate      Operation = "between_date"
	OpOnOrAfter        Operation = "on_or_after"
	OpOnOrBefore       Operation = "on_or_before"
)

// Condition is a single leaf condition.
type Condition struct {
	Attribute string
	Negate    bool
	Op        Operation
	Value     map[string]any
}

// ConditionItem is either a leaf Condition or a nested ConditionGroup.
type ConditionItem struct {
	Condition *Condition
	Group     *ConditionGroup
}

// ConditionGroup combines several condition items with a logic operator.
type ConditionGroup struct {
	ConditionLogic ConditionLogic
	Conditions     []ConditionItem
}

// Rule is a condition group with a treatment to apply when treatable.
type Rule struct {
	ConditionLogic ConditionLogic
	Conditions     []ConditionItem
	Treatment      Treatment
}

// FeatureFlag is an evaluable feature flag.
type FeatureFlag struct {
	On               bool
	OffTreatment     Treatment
	DefaultTreatment Treatment
	Rules            []Rule
}

// Plan is an evaluable plan (targeting rules).
type Plan struct {
	DefaultTreatment Treatment
	Rules            []Rule
}

// EvaluationResult carries the resolved treatment.
type EvaluationResult struct {
	Treatment Treatment
}
