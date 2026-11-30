package app

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestDecodedRuntimeSchemaParity(t *testing.T) {
	t.Parallel()

	const validRoute = `{"routes":[{"path":"/","handler":{"protocol":"http","hostname":"example.test","port":8080,"path":"/","ipv4_addresses":["192.0.2.1"]}}]}`
	for _, tt := range []struct {
		name, input string
		valid       bool
	}{
		{name: "empty routes", input: `{"routes":[]}`},
		{name: "valid handler", input: validRoute, valid: true},
		{name: "paired handler and redirect", input: strings.Replace(validRoute, `"handler":`, `"redirect":"/home","handler":`, 1), valid: true},
		{name: "redirect with handler-only rewrite", input: `{"routes":[{"path":"/","redirect":"/home","rewrite_base_href":false}]}`},
		{name: "integral exponent", input: strings.Replace(validRoute, "8080", "8.08e3", 1), valid: true},
		{name: "unknown property", input: `{"extra":true,` + validRoute[1:]},
		{name: "null routes", input: `{"routes":null}`},
		{name: "fractional port", input: strings.Replace(validRoute, "8080", "80.5", 1)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var decoded any
			if err := json.Unmarshal([]byte(tt.input), &decoded); err != nil {
				t.Fatal(err)
			}
			normalized, direct := ValidateRuntimeConfig(decoded), ValidateDecodedRuntimeConfig(decoded)
			if (normalized == nil) != tt.valid || (direct == nil) != tt.valid {
				t.Fatalf("normalized = %v, direct = %v, want valid = %t", normalized, direct, tt.valid)
			}
			if normalized != nil && normalized.Error() != direct.Error() {
				t.Fatalf("schema error changed: normalized = %v, direct = %v", normalized, direct)
			}
		})
	}
}
