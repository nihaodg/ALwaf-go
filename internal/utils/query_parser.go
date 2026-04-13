package utils

import (
	"net/url"
	"regexp"
	"strings"
)

var operatorPattern = regexp.MustCompile(`(?i)\b(AND|OR|NOT|UNION|SELECT|FROM|WHERE|JOIN|INSERT|UPDATE|DELETE|DROP|CREATE|ALTER)\b`)

func ParseQuery(query string) (map[string]interface{}, error) {
	values, err := url.ParseQuery(query)
	if err != nil {
		return nil, err
	}

	result := make(map[string]interface{})
	for key, vals := range values {
		if len(vals) == 1 {
			result[key] = vals[0]
		} else {
			result[key] = vals
		}
	}

	return result, nil
}

func Evaluate(expr string, data map[string]interface{}) bool {
	expr = strings.TrimSpace(expr)

	if strings.HasPrefix(expr, "{") && strings.HasSuffix(expr, "}") {
		expr = expr[1 : len(expr)-1]
	}

	conditions := strings.Split(expr, "&&")
	for _, cond := range conditions {
		cond = strings.TrimSpace(cond)
		if strings.HasPrefix(cond, "{") && strings.HasSuffix(cond, "}") {
			cond = cond[1 : len(cond)-1]
		}

		if strings.Contains(cond, "!=") {
			parts := strings.SplitN(cond, "!=", 2)
			key := strings.TrimSpace(parts[0])
			val := strings.TrimSpace(strings.Trim(parts[1], "\""))
			if v, ok := data[key]; ok && v != val {
				continue
			}
			return false
		}

		if strings.Contains(cond, "==") {
			parts := strings.SplitN(cond, "==", 2)
			key := strings.TrimSpace(parts[0])
			val := strings.TrimSpace(strings.Trim(parts[1], "\""))
			if v, ok := data[key]; !ok || v != val {
				return false
			}
			continue
		}
	}

	return true
}

func ContainsSQLKeywords(s string) bool {
	return operatorPattern.MatchString(s)
}
