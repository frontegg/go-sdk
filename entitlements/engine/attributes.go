package engine

// Attributes are the inputs to PrepareAttributes: arbitrary custom attributes
// plus the decoded JWT claims.
type Attributes struct {
	Custom map[string]any
	JWT    map[string]any
}

// PrepareAttributes merges custom and JWT attributes into the flat attribute map
// the engine evaluates against, mirroring commons prepareAttributes. Frontegg
// attributes are prefixed "frontegg." and flattened JWT claims "jwt.".
func PrepareAttributes(attrs Attributes) map[string]any {
	out := map[string]any{}

	for k, v := range attrs.Custom {
		out[k] = v
	}

	for k, v := range defaultFronteggAttributes(attrs.JWT) {
		if v != nil {
			out["frontegg."+k] = v
		}
	}

	for k, v := range flatten(attrs.JWT) {
		out["jwt."+k] = v
	}

	return out
}

func defaultFronteggAttributes(jwt map[string]any) map[string]any {
	if jwt == nil {
		return nil
	}
	return map[string]any{
		"email":         jwt["email"],
		"emailVerified": jwt["email_verified"],
		"tenantId":      jwt["tenantId"],
		"userId":        jwt["id"],
	}
}

// flatten flattens a nested map using "." as the delimiter, matching the commons
// flatten util. Non-empty nested maps are recursed; everything else is a leaf.
func flatten(target map[string]any) map[string]any {
	out := map[string]any{}
	var step func(obj map[string]any, prev string)
	step = func(obj map[string]any, prev string) {
		for key, value := range obj {
			newKey := key
			if prev != "" {
				newKey = prev + "." + key
			}
			if nested, ok := value.(map[string]any); ok && len(nested) > 0 {
				step(nested, newKey)
				continue
			}
			out[newKey] = value
		}
	}
	step(target, "")
	return out
}
