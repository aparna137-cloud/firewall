package intel

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

type WebsiteConfig struct {
	ID                int    `json:"id"`
	Domain            string `json:"domain"`
	OriginURL         string `json:"origin_url"`
	ProtectionEnabled bool   `json:"protection_enabled"`
	Status            string `json:"status"`
}

type WebControlConfig struct {
	URLMode                   string   `json:"url_mode"`
	URLWhitelist              []string `json:"url_whitelist"`
	URLBlacklist              []string `json:"url_blacklist"`
	BlockedCategories         []string `json:"blocked_categories"`
	BlockedApps               []string `json:"blocked_apps"`
	PhishingProtectionEnabled bool     `json:"phishing_protection_enabled"`
	MalwareProtectionEnabled  bool     `json:"malware_protection_enabled"`
	BlockDangerousDownloads   bool     `json:"block_dangerous_downloads"`
	BlockedExtensions         []string `json:"blocked_extensions"`
	MaxDownloadMB             int      `json:"max_download_mb"`
	LimitStreaming            bool     `json:"limit_streaming"`
}

type GatewayConfig struct {
	OrgID                  int              `json:"org_id"`
	Mode                   string           `json:"mode"`
	RateLimitRequests      int              `json:"rate_limit_requests"`
	RateLimitWindowSeconds int              `json:"rate_limit_window_seconds"`
	IPAllowlist            []string         `json:"ip_allowlist"`
	IPBlocklist            []string         `json:"ip_blocklist"`
	BlockedPorts           []int            `json:"blocked_ports"`
	MLSensitivity          float64          `json:"ml_sensitivity"`
	Websites               []WebsiteConfig  `json:"websites"`
	WebControl             WebControlConfig `json:"web_control"`
}

type AnalyzeRequest struct {
	Method              string            `json:"method"`
	Endpoint            string            `json:"endpoint"`
	Query               string            `json:"query"`
	Headers             map[string]string `json:"headers"`
	Body                string            `json:"body"`
	MatchedRuleSeverity *string           `json:"matched_rule_severity"`
	RuleHitCount        int               `json:"rule_hit_count"`
	RequestRateRatio    float64           `json:"request_rate_ratio"`
	MLSensitivity       float64           `json:"ml_sensitivity"`
}

type AnalyzeResponse struct {
	MLAnomalyScore         float64 `json:"ml_anomaly_score"`
	RiskScore              float64 `json:"risk_score"`
	RiskLevel              string  `json:"risk_level"`
	AnomalousBehavior      bool    `json:"anomalous_behavior"`
	FalsePositiveMitigated bool    `json:"false_positive_mitigated"`
}

type EventIngest struct {
	OrgID                  int               `json:"org_id"`
	WebsiteDomain          string            `json:"website_domain"`
	SourceIP               string            `json:"source_ip"`
	Method                 string            `json:"method"`
	Endpoint               string            `json:"endpoint"`
	AttackType             string            `json:"attack_type"`
	RiskLevel              string            `json:"risk_level"`
	RiskScore              float64           `json:"risk_score"`
	MLAnomalyScore         float64           `json:"ml_anomaly_score"`
	MatchedRule            string            `json:"matched_rule"`
	ActionTaken            string            `json:"action_taken"`
	FalsePositiveMitigated bool              `json:"false_positive_mitigated"`
	Headers                map[string]string `json:"headers"`
	Snippet                string            `json:"snippet"`
}

type Client struct {
	baseURL    string
	gatewayKey string
	httpClient *http.Client
}

func NewClient(baseURL, gatewayKey string) *Client {
	return &Client{
		baseURL:    baseURL,
		gatewayKey: gatewayKey,
		httpClient: &http.Client{Timeout: 3 * time.Second},
	}
}

func (c *Client) FetchConfig(ctx context.Context, orgID int) (*GatewayConfig, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("%s/api/gateway/config?org_id=%d", c.baseURL, orgID), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Gateway-Key", c.gatewayKey)
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("gateway config status %d", resp.StatusCode)
	}
	var cfg GatewayConfig
	if err := json.NewDecoder(resp.Body).Decode(&cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func (c *Client) AnalyzeThreat(ctx context.Context, payload AnalyzeRequest) (*AnalyzeResponse, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, fmt.Sprintf("%s/api/threat-intel/analyze", c.baseURL), bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Gateway-Key", c.gatewayKey)
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("threat-intel status %d", resp.StatusCode)
	}
	var out AnalyzeResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) LogEvent(ctx context.Context, event EventIngest) {
	raw, err := json.Marshal(event)
	if err != nil {
		return
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, fmt.Sprintf("%s/api/gateway/events", c.baseURL), bytes.NewReader(raw))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Gateway-Key", c.gatewayKey)
	resp, err := c.httpClient.Do(req)
	if err == nil {
		resp.Body.Close()
	}
}
