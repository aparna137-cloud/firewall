package sanitizer

import (
	"net/http"
	"regexp"
	"strings"
)

var sensitiveHeaders = map[string]bool{
	"authorization":       true,
	"cookie":              true,
	"set-cookie":          true,
	"x-api-key":           true,
	"x-auth-token":        true,
	"proxy-authorization": true,
	"x-csrf-token":        true,
}

var secretFieldRe = regexp.MustCompile(`(?i)(["']?(?:password|passwd|pwd|secret|token|access_token|refresh_token|api_key|cookie|jwt)["']?\s*[:=]\s*)(["']?)([^"'&\s,}]+)`)

// RedactHeaders masks sensitive HTTP headers before sending events to logs.
func RedactHeaders(h http.Header) map[string]string {
	out := make(map[string]string, len(h))
	for k, vals := range h {
		if sensitiveHeaders[strings.ToLower(k)] {
			out[k] = "[REDACTED]"
		} else {
			out[k] = RedactText(strings.Join(vals, ", "))
		}
	}
	return out
}

// RedactText masks credentials or tokens inside URLs, query strings, or body snippets.
func RedactText(input string) string {
	if input == "" {
		return ""
	}
	cleaned := secretFieldRe.ReplaceAllString(input, "${1}${2}[REDACTED]")
	if len(cleaned) > 320 {
		return cleaned[:320] + "...[truncated]"
	}
	return cleaned
}
