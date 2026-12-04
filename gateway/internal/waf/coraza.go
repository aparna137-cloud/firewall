package waf

import (
	"fmt"
	"os"

	crs "github.com/corazawaf/coraza-coreruleset/crs/v4"
	"github.com/corazawaf/coraza/v3"
)

// NewCorazaEngine initializes Coraza WAF with OWASP Core Rule Set v4 and SentinelWAF default SecLang rules.
func NewCorazaEngine(customRulesPath string) (coraza.WAF, error) {
	cfg := coraza.NewWAFConfig().
		WithRootFS(crs.FS).
		WithDirectives("Include @crs-setup.conf.example").
		WithDirectives("Include @owasp_crs/*.conf")

	if customRulesPath != "" {
		if raw, err := os.ReadFile(customRulesPath); err == nil {
			cfg = cfg.WithDirectives(string(raw))
		}
	}

	engine, err := coraza.NewWAF(cfg)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize Coraza WAF with OWASP CRS: %w", err)
	}
	return engine, nil
}
