package engine

import (
	"regexp"
	"strings"
	"time"
)

// operationHandler reports whether an attribute value satisfies an operation.
type operationHandler func(attribute any) bool

// buildOperation sanitizes the raw condition value for the given operation and
// returns a handler, or nil if the value is invalid for the operation (which the
// condition evaluator treats as always-false), mirroring the commons sanitizer +
// operation resolver.
func buildOperation(op Operation, value map[string]any) operationHandler {
	switch op {
	// --- string (single) ---
	case OpMatches:
		s, ok := singleString(value)
		if !ok {
			return nil
		}
		re, err := regexp.Compile(s)
		if err != nil {
			return func(any) bool { return false }
		}
		return func(a any) bool {
			str, ok := toString(a)
			return ok && re.MatchString(str)
		}

	// --- string (list) ---
	case OpContains, OpStartsWith, OpEndsWith, OpInList:
		list, ok := stringList(value)
		if !ok {
			return nil
		}
		return func(a any) bool {
			if op == OpInList {
				if arr, ok := a.([]any); ok {
					for _, item := range arr {
						if s, ok := toString(item); ok && containsStr(list, s) {
							return true
						}
					}
					return false
				}
				s, ok := toString(a)
				return ok && containsStr(list, s)
			}
			s, ok := toString(a)
			if !ok {
				return false
			}
			for _, v := range list {
				switch op {
				case OpContains:
					if strings.Contains(s, v) {
						return true
					}
				case OpStartsWith:
					if strings.HasPrefix(s, v) {
						return true
					}
				case OpEndsWith:
					if strings.HasSuffix(s, v) {
						return true
					}
				}
			}
			return false
		}

	// --- numeric (single) ---
	case OpEqual, OpGreaterThan, OpGreaterThanEqual, OpLesserThan, OpLesserThanEqual:
		n, ok := singleNumber(value)
		if !ok {
			return nil
		}
		return func(a any) bool {
			f, ok := toNumber(a)
			if !ok {
				return false
			}
			switch op {
			case OpEqual:
				return f == n
			case OpGreaterThan:
				return f > n
			case OpGreaterThanEqual:
				return f >= n
			case OpLesserThan:
				return f < n
			case OpLesserThanEqual:
				return f <= n
			}
			return false
		}

	case OpBetweenNumeric:
		start, end, ok := numberRange(value)
		if !ok {
			return nil
		}
		return func(a any) bool {
			f, ok := toNumber(a)
			return ok && f >= start && f <= end
		}

	// --- boolean ---
	case OpIs:
		b, ok := singleBool(value)
		if !ok {
			return nil
		}
		return func(a any) bool {
			ab, ok := a.(bool)
			return ok && ab == b
		}

	// --- date (single) ---
	case OpOn, OpOnOrAfter, OpOnOrBefore:
		d, ok := singleDate(value)
		if !ok {
			return nil
		}
		return func(a any) bool {
			at, ok := toTime(a)
			if !ok {
				return false
			}
			switch op {
			case OpOn:
				return at.Equal(d)
			case OpOnOrAfter:
				return !at.Before(d)
			case OpOnOrBefore:
				return !at.After(d)
			}
			return false
		}

	case OpBetweenDate:
		start, end, ok := dateRange(value)
		if !ok {
			return nil
		}
		return func(a any) bool {
			at, ok := toTime(a)
			return ok && !at.Before(start) && !at.After(end)
		}
	}
	return nil
}

// --- sanitizers ---

func singleString(v map[string]any) (string, bool) {
	s, ok := v["string"].(string)
	return s, ok
}

func stringList(v map[string]any) ([]string, bool) {
	raw, ok := v["list"].([]any)
	if !ok {
		return nil, false
	}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		s, ok := item.(string)
		if !ok {
			return nil, false
		}
		out = append(out, s)
	}
	return out, true
}

func singleNumber(v map[string]any) (float64, bool) { return toNumber(v["number"]) }

func numberRange(v map[string]any) (float64, float64, bool) {
	start, ok1 := toNumber(v["start"])
	end, ok2 := toNumber(v["end"])
	if !ok1 || !ok2 {
		return 0, 0, false
	}
	return start, end, true
}

func singleBool(v map[string]any) (bool, bool) {
	b, ok := v["boolean"].(bool)
	return b, ok
}

func singleDate(v map[string]any) (time.Time, bool) {
	return parseDate(v["date"])
}

func dateRange(v map[string]any) (time.Time, time.Time, bool) {
	start, ok1 := parseDate(v["start"])
	end, ok2 := parseDate(v["end"])
	if !ok1 || !ok2 {
		return time.Time{}, time.Time{}, false
	}
	return start, end, true
}

// --- coercion helpers ---

func toString(a any) (string, bool) {
	s, ok := a.(string)
	return s, ok
}

func toNumber(a any) (float64, bool) {
	switch n := a.(type) {
	case float64:
		return n, true
	case float32:
		return float64(n), true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case int32:
		return float64(n), true
	default:
		return 0, false
	}
}

func toTime(a any) (time.Time, bool) {
	switch t := a.(type) {
	case time.Time:
		return t, true
	case string:
		return parseDate(t)
	default:
		return time.Time{}, false
	}
}

func parseDate(a any) (time.Time, bool) {
	switch v := a.(type) {
	case time.Time:
		return v, true
	case string:
		for _, layout := range []string{time.RFC3339, time.RFC3339Nano, "2006-01-02"} {
			if ts, err := time.Parse(layout, v); err == nil {
				return ts, true
			}
		}
	}
	return time.Time{}, false
}

func containsStr(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
