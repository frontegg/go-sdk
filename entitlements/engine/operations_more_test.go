package engine

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestBooleanOperation(t *testing.T) {
	op := buildOperation(OpIs, map[string]any{"boolean": true})
	assert.True(t, op(true))
	assert.False(t, op(false))
	assert.False(t, op("not-a-bool"))

	// invalid sanitization => nil handler
	assert.Nil(t, buildOperation(OpIs, map[string]any{"boolean": "x"}))
}

func TestDateOperations(t *testing.T) {
	ref := "2030-06-01T00:00:00Z"
	refTime, _ := time.Parse(time.RFC3339, ref)
	before := refTime.Add(-time.Hour)
	after := refTime.Add(time.Hour)

	assert.True(t, buildOperation(OpOn, map[string]any{"date": ref})(refTime))
	assert.False(t, buildOperation(OpOn, map[string]any{"date": ref})(after))

	assert.True(t, buildOperation(OpOnOrAfter, map[string]any{"date": ref})(after))
	assert.True(t, buildOperation(OpOnOrAfter, map[string]any{"date": ref})(refTime))
	assert.False(t, buildOperation(OpOnOrAfter, map[string]any{"date": ref})(before))

	assert.True(t, buildOperation(OpOnOrBefore, map[string]any{"date": ref})(before))
	assert.False(t, buildOperation(OpOnOrBefore, map[string]any{"date": ref})(after))
}

func TestDateBetween(t *testing.T) {
	op := buildOperation(OpBetweenDate, map[string]any{"start": "2030-01-01T00:00:00Z", "end": "2030-12-31T00:00:00Z"})
	mid, _ := time.Parse(time.RFC3339, "2030-06-01T00:00:00Z")
	out, _ := time.Parse(time.RFC3339, "2031-06-01T00:00:00Z")
	assert.True(t, op(mid))
	assert.False(t, op(out))

	// string attribute is parsed too
	assert.True(t, op("2030-06-01T00:00:00Z"))

	// invalid range => nil handler
	assert.Nil(t, buildOperation(OpBetweenDate, map[string]any{"start": "bad", "end": "also-bad"}))
}

func TestDateInvalidSingle(t *testing.T) {
	assert.Nil(t, buildOperation(OpOn, map[string]any{"date": "not-a-date"}))
	assert.Nil(t, buildOperation(OpOn, map[string]any{}))
}

func TestNumericRangeInvalid(t *testing.T) {
	assert.Nil(t, buildOperation(OpBetweenNumeric, map[string]any{"start": "x", "end": 1.0}))
}

func TestStringListInvalid(t *testing.T) {
	// list contains a non-string => sanitizer fails => nil handler
	assert.Nil(t, buildOperation(OpInList, map[string]any{"list": []any{"ok", 5}}))
	assert.Nil(t, buildOperation(OpContains, map[string]any{}))
}

func TestMatchesInvalidRegexAlwaysFalse(t *testing.T) {
	op := buildOperation(OpMatches, map[string]any{"string": "([unclosed"})
	assert.NotNil(t, op)
	assert.False(t, op("anything"))
}

func TestToNumberVariants(t *testing.T) {
	for _, v := range []any{float64(3), float32(3), int(3), int64(3), int32(3)} {
		f, ok := toNumber(v)
		assert.True(t, ok)
		assert.Equal(t, float64(3), f)
	}
	_, ok := toNumber("3")
	assert.False(t, ok)
}

func TestToTimeAndParseDate(t *testing.T) {
	now := time.Now()
	got, ok := toTime(now)
	assert.True(t, ok)
	assert.Equal(t, now, got)

	_, ok = toTime("2030-01-02")
	assert.True(t, ok)

	_, ok = toTime(12345)
	assert.False(t, ok)

	_, ok = parseDate("nonsense")
	assert.False(t, ok)
}

func TestEvaluatePlan(t *testing.T) {
	p := Plan{
		DefaultTreatment: TreatmentFalse,
		Rules: []Rule{{
			ConditionLogic: LogicAnd,
			Treatment:      TreatmentTrue,
			Conditions:     []ConditionItem{{Condition: &Condition{Attribute: "tier", Op: OpInList, Value: map[string]any{"list": []any{"gold"}}}}},
		}},
	}
	assert.Equal(t, TreatmentTrue, EvaluatePlan(p, map[string]any{"tier": "gold"}).Treatment)
	assert.Equal(t, TreatmentFalse, EvaluatePlan(p, map[string]any{"tier": "bronze"}).Treatment)
	assert.Equal(t, TreatmentFalse, EvaluatePlan(Plan{DefaultTreatment: TreatmentFalse}, nil).Treatment)
}

func TestNestedConditionGroup(t *testing.T) {
	// (a == 1) AND (b == 2 OR c == 3)
	rule := Rule{
		ConditionLogic: LogicAnd,
		Treatment:      TreatmentTrue,
		Conditions: []ConditionItem{
			{Condition: &Condition{Attribute: "a", Op: OpEqual, Value: map[string]any{"number": 1.0}}},
			{Group: &ConditionGroup{
				ConditionLogic: LogicOr,
				Conditions: []ConditionItem{
					{Condition: &Condition{Attribute: "b", Op: OpEqual, Value: map[string]any{"number": 2.0}}},
					{Condition: &Condition{Attribute: "c", Op: OpEqual, Value: map[string]any{"number": 3.0}}},
				},
			}},
		},
	}
	assert.True(t, ruleTreatable(rule, map[string]any{"a": 1.0, "c": 3.0}))
	assert.False(t, ruleTreatable(rule, map[string]any{"a": 1.0, "b": 9.0}))
	assert.False(t, ruleTreatable(rule, map[string]any{"c": 3.0}))
}

func TestEmptyConditionItemIsFalse(t *testing.T) {
	// an item with neither Condition nor Group evaluates to false
	assert.False(t, evaluateGroup(LogicAnd, []ConditionItem{{}}, map[string]any{}))
}

func TestDefaultFronteggAttributesNilJWT(t *testing.T) {
	out := PrepareAttributes(Attributes{Custom: map[string]any{"k": "v"}})
	assert.Equal(t, "v", out["k"])
	assert.NotContains(t, out, "frontegg.email")
}
