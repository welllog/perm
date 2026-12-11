package perm

import (
	"fmt"
	"math"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/welllog/golib/mapz"
)

func validateAppCode(val string) bool {
	if !validateCode(val) {
		return false
	}
	for _, r := range val {
		if r == ':' || unicode.IsSpace(r) {
			return false
		}
	}
	return true
}

func validateCode(val string) bool {
	return validateIdentifier(val, 64)
}

func validateRoleCode(val string) bool {
	return validateCode(val) && strings.IndexByte(val, ',') < 0
}

func validateUserID(userID string) bool {
	return validateIdentifier(userID, 128)
}

func validateSortOrder(sortOrder int) bool {
	v := int64(sortOrder)
	return v >= math.MinInt32 && v <= math.MaxInt32
}

func validateSubjectType(subjectType string) bool {
	return Sub(subjectType, "x").Valid()
}

func validateCodeSlice(vals []string, label string, valid func(string) bool) error {
	for i, val := range vals {
		if !valid(val) {
			return fmt.Errorf("%w: %s at index %d", ErrInvalid, label, i)
		}
	}
	return nil
}

func validateIdentifier(val string, maxLen int) bool {
	if val == "" || len(val) > maxLen || val != strings.TrimSpace(val) || !utf8.ValidString(val) {
		return false
	}
	return !hasControlChar(val)
}

func validateName(val string, maxLen int) bool {
	if val == "" || len(val) > maxLen || strings.TrimSpace(val) == "" || !utf8.ValidString(val) {
		return false
	}
	return !hasControlChar(val)
}

func normalizeName(val *string, maxLen int) bool {
	if !utf8.ValidString(*val) {
		return false
	}
	trimmed := strings.TrimSpace(*val)
	if trimmed == "" || len(trimmed) > maxLen || hasControlChar(trimmed) {
		return false
	}
	*val = trimmed
	return true
}

func validateText(val string, maxLen int) bool {
	if len(val) > maxLen || !utf8.ValidString(val) {
		return false
	}
	for i := 0; i < len(val); i++ {
		b := val[i]
		if b == '\t' || b == '\n' || b == '\r' {
			continue
		}
		if b < 0x20 || b == 0x7f {
			return false
		}
	}
	return true
}

func defaultStatus(status *Status) error {
	if *status == "" {
		*status = Enabled
	}
	if *status != Enabled && *status != Disabled {
		return fmt.Errorf("%w: status", ErrInvalid)
	}
	return nil
}

func optionalStatus(status Status) error {
	if status == "" || status == Enabled || status == Disabled {
		return nil
	}
	return fmt.Errorf("%w: status", ErrInvalid)
}

func hasControlChar(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func sortedMapKeys[V any](m map[string]V) []string {
	keys := mapz.Keys(m)
	slices.Sort(keys)
	return keys
}
