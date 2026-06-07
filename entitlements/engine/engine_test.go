package engine

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func cond(attr string, op Operation, value map[string]any, negate bool) ConditionItem {
	return ConditionItem{Condition: &Condition{Attribute: attr, Op: op, Value: value, Negate: negate}}
}

func TestEvaluateFeatureFlagOff(t *testing.T) {
	ff := FeatureFlag{On: false, OffTreatment: TreatmentFalse, DefaultTreatment: TreatmentTrue}
	assert.Equal(t, TreatmentFalse, EvaluateFeatureFlag(ff, nil).Treatment)
}

func TestEvaluateFeatureFlagDefaultWhenNoRuleMatches(t *testing.T) {
	ff := FeatureFlag{On: true, DefaultTreatment: TreatmentFalse}
	assert.Equal(t, TreatmentFalse, EvaluateFeatureFlag(ff, map[string]any{}).Treatment)
}

func TestEvaluateFeatureFlagRuleMatch(t *testing.T) {
	ff := FeatureFlag{
		On:               true,
		DefaultTreatment: TreatmentFalse,
		Rules: []Rule{{
			ConditionLogic: LogicAnd,
			Treatment:      TreatmentTrue,
			Conditions:     []ConditionItem{cond("plan", OpInList, map[string]any{"list": []any{"pro"}}, false)},
		}},
	}
	assert.Equal(t, TreatmentTrue, EvaluateFeatureFlag(ff, map[string]any{"plan": "pro"}).Treatment)
	assert.Equal(t, TreatmentFalse, EvaluateFeatureFlag(ff, map[string]any{"plan": "free"}).Treatment)
}

func TestNumericOperations(t *testing.T) {
	mk := func(op Operation, v map[string]any) func(any) bool { return buildOperation(op, v) }
	assert.True(t, mk(OpGreaterThan, map[string]any{"number": 5.0})(10.0))
	assert.False(t, mk(OpGreaterThan, map[string]any{"number": 5.0})(3.0))
	assert.True(t, mk(OpBetweenNumeric, map[string]any{"start": 1.0, "end": 10.0})(5.0))
	assert.False(t, mk(OpBetweenNumeric, map[string]any{"start": 1.0, "end": 10.0})(50.0))
	assert.True(t, mk(OpEqual, map[string]any{"number": 7.0})(7))
}

func TestStringOperations(t *testing.T) {
	assert.True(t, buildOperation(OpStartsWith, map[string]any{"list": []any{"foo", "bar"}})("foobar"))
	assert.True(t, buildOperation(OpContains, map[string]any{"list": []any{"ob"}})("foobar"))
	assert.True(t, buildOperation(OpMatches, map[string]any{"string": "^f.*r$"})("foobar"))
	assert.False(t, buildOperation(OpMatches, map[string]any{"string": "^x"})("foobar"))
	assert.True(t, buildOperation(OpInList, map[string]any{"list": []any{"a", "b"}})([]any{"b"}))
}

func TestNegate(t *testing.T) {
	e := createConditionEvaluator(Condition{Attribute: "x", Op: OpEqual, Value: map[string]any{"number": 1.0}, Negate: true})
	assert.True(t, e(map[string]any{"x": 2.0}))
	assert.False(t, e(map[string]any{"x": 1.0}))
}

func TestMissingAttributeIsFalse(t *testing.T) {
	e := createConditionEvaluator(Condition{Attribute: "missing", Op: OpEqual, Value: map[string]any{"number": 1.0}})
	assert.False(t, e(map[string]any{}))
}

func TestOrLogic(t *testing.T) {
	r := Rule{
		ConditionLogic: LogicOr,
		Treatment:      TreatmentTrue,
		Conditions: []ConditionItem{
			cond("a", OpEqual, map[string]any{"number": 1.0}, false),
			cond("b", OpEqual, map[string]any{"number": 2.0}, false),
		},
	}
	assert.True(t, ruleTreatable(r, map[string]any{"b": 2.0}))
	assert.False(t, ruleTreatable(r, map[string]any{"a": 9.0}))
}

func TestPrepareAttributes(t *testing.T) {
	out := PrepareAttributes(Attributes{
		Custom: map[string]any{"customAttr": "v"},
		JWT:    map[string]any{"email": "u@e.com", "tenantId": "t-1", "nested": map[string]any{"k": "x"}},
	})
	assert.Equal(t, "v", out["customAttr"])
	assert.Equal(t, "u@e.com", out["frontegg.email"])
	assert.Equal(t, "t-1", out["frontegg.tenantId"])
	assert.Equal(t, "u@e.com", out["jwt.email"])
	assert.Equal(t, "x", out["jwt.nested.k"])
}

func TestCreatePermissionCheckRegex(t *testing.T) {
	re := CreatePermissionCheckRegex("foo.*")
	assert.True(t, re.MatchString("foo.read"))
	assert.True(t, re.MatchString("foo.write"))
	assert.False(t, re.MatchString("bar.read"))

	exact := CreatePermissionCheckRegex("foo.read")
	assert.True(t, exact.MatchString("foo.read"))
	assert.False(t, exact.MatchString("foo.readx"))
}
