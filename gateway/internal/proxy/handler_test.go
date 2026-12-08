package proxy

import (
	"testing"

	"github.com/sentinelwaf/gateway/internal/intel"
)

func TestURLPatternMatchesDomainAndPathBoundaries(t *testing.T) {
	tests := []struct {
		name     string
		host     string
		fullURL  string
		pattern  string
		expected bool
	}{
		{"domain matches subdomain", "docs.example.com", "/guide", "example.com", true},
		{"domain substring does not match", "evil-example.com", "/", "example.com", false},
		{"path and subpath match", "example.com", "/private/account", "https://example.com/private", true},
		{"sibling path does not match", "example.com", "/privateer", "https://example.com/private", false},
		{"URL text in query does not match another host", "evil.example", "/?next=example.com/private", "https://example.com/private", false},
		{"scheme does not change host and path match", "example.com", "http://example.com/private", "https://example.com/private", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if actual := urlPatternMatches(tt.host, tt.fullURL, tt.pattern); actual != tt.expected {
				t.Fatalf("urlPatternMatches(%q, %q, %q) = %t, want %t", tt.host, tt.fullURL, tt.pattern, actual, tt.expected)
			}
		})
	}
}

func TestCheckWebControlUsesPathSpecificRules(t *testing.T) {
	policy := intel.WebControlConfig{
		URLMode:      "whitelist_only",
		URLWhitelist: []string{"https://approved.example/safe"},
	}

	if allowed, _, _ := checkWebControl(policy, "approved.example", "/safe/page"); !allowed {
		t.Fatal("expected whitelisted path to be allowed")
	}
	if allowed, category, _ := checkWebControl(policy, "approved.example", "/safest"); allowed || category != "URL Filtering" {
		t.Fatal("expected sibling path to be blocked by whitelist-only mode")
	}
}

func TestCheckWebControlBlacklistOverridesWhitelist(t *testing.T) {
	policy := intel.WebControlConfig{
		URLWhitelist: []string{"blocked.example"},
		URLBlacklist: []string{"blocked.example"},
	}

	if allowed, category, _ := checkWebControl(policy, "blocked.example", "/"); allowed || category != "URL Filtering" {
		t.Fatal("expected explicit blacklist rule to override the whitelist")
	}
}
