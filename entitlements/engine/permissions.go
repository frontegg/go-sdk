package engine

import (
	"regexp"
	"strings"
)

// CreatePermissionCheckRegex builds a regex from a permission key, treating "*"
// as a wildcard, mirroring commons createPermissionCheckRegex. Returns nil if the
// key does not compile.
func CreatePermissionCheckRegex(permissionKey string) *regexp.Regexp {
	escaped := strings.ReplaceAll(permissionKey, ".", `\.`)
	escaped = strings.ReplaceAll(escaped, "*", ".*")
	re, err := regexp.Compile("(?s)^" + escaped + "$")
	if err != nil {
		return nil
	}
	return re
}
