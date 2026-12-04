package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/corazawaf/coraza/v3"
	"github.com/sentinelwaf/gateway/internal/config"
	"github.com/sentinelwaf/gateway/internal/intel"
	"github.com/sentinelwaf/gateway/internal/ratelimit"
	"github.com/sentinelwaf/gateway/internal/sanitizer"
)

// GatewayHandler executes: Visitor -> IP/Rate Check -> Coraza CRS -> ML Threat Intel -> Policy -> Origin.
type GatewayHandler struct {
	cfg         config.Config
	wafEngine   coraza.WAF
	limiter     *ratelimit.Limiter
	intelClient *intel.Client
	mu          sync.RWMutex
	liveConfig  *intel.GatewayConfig
}

func NewGatewayHandler(cfg config.Config, wafEngine coraza.WAF, limiter *ratelimit.Limiter, intelClient *intel.Client) *GatewayHandler {
	h := &GatewayHandler{
		cfg:         cfg,
		wafEngine:   wafEngine,
		limiter:     limiter,
		intelClient: intelClient,
		liveConfig: &intel.GatewayConfig{
			OrgID:                  cfg.OrgID,
			Mode:                   "blocking",
			RateLimitRequests:      60,
			RateLimitWindowSeconds: 60,
			MLSensitivity:          0.65,
		},
	}
	go h.syncLoop()
	return h
}

func (h *GatewayHandler) syncLoop() {
	syncOnce := func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		if fetched, err := h.intelClient.FetchConfig(ctx, h.cfg.OrgID); err == nil {
			h.mu.Lock()
			h.liveConfig = fetched
			h.mu.Unlock()
		}
		cancel()
	}

	syncOnce()
	ticker := time.NewTicker(h.cfg.SyncInterval)
	defer ticker.Stop()
	for {
		<-ticker.C
		syncOnce()
	}
}

func (h *GatewayHandler) getConfig() *intel.GatewayConfig {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.liveConfig
}

func clientIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		return strings.TrimSpace(strings.Split(xff, ",")[0])
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func containsIP(list []string, ip string) bool {
	for _, entry := range list {
		if strings.TrimSpace(entry) == ip {
			return true
		}
	}
	return false
}

func (h *GatewayHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/healthz" {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok","service":"sentinel-gateway"}`))
		return
	}

	gwCfg := h.getConfig()
	srcIP := clientIP(r)
	domain := strings.ToLower(strings.Split(r.Host, ":")[0])

	originURL := h.cfg.DefaultOrigin
	protectionEnabled := true
	for _, site := range gwCfg.Websites {
		if strings.ToLower(site.Domain) == domain {
			originURL = site.OriginURL
			protectionEnabled = site.ProtectionEnabled
			break
		}
	}

	bodyBytes, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	r.Body = io.NopCloser(bytes.NewReader(bodyBytes))
	safeHeaders := sanitizer.RedactHeaders(r.Header)

	if protectionEnabled {
		if !containsIP(gwCfg.IPAllowlist, srcIP) && containsIP(gwCfg.IPBlocklist, srcIP) {
			h.logAsync(domain, srcIP, r, "Blocked IP", "high", 90, 0.9, "IP-BLOCKLIST", "blocked", false, safeHeaders, string(bodyBytes))
			writeBlocked(w, http.StatusForbidden, "Blocked by SentinelWAF IP policy")
			return
		}

		allowed, rateRatio := h.limiter.Allow(r.Context(), gwCfg.OrgID, srcIP, gwCfg.RateLimitRequests, gwCfg.RateLimitWindowSeconds)
		if !allowed && !containsIP(gwCfg.IPAllowlist, srcIP) {
			action := "rate_limited"
			if gwCfg.Mode == "monitoring" {
				action = "monitored"
			}
			h.logAsync(domain, srcIP, r, "Rate Limit", "high", 80, 0.8, "RATE-LIMIT", action, false, safeHeaders, string(bodyBytes))
			if gwCfg.Mode == "blocking" {
				writeBlocked(w, http.StatusTooManyRequests, "Rate limit exceeded")
				return
			}
		}

		tx := h.wafEngine.NewTransaction()
		defer func() {
			tx.ProcessLogging()
			_ = tx.Close()
		}()

		tx.ProcessConnection(srcIP, 0, "0.0.0.0", 8080)
		tx.ProcessURI(r.URL.RequestURI(), r.Method, r.Proto)
		for k, vals := range r.Header {
			for _, v := range vals {
				tx.AddRequestHeader(k, v)
			}
		}
		var corazaMatched bool
		var matchedRule string
		if it := tx.ProcessRequestHeaders(); it != nil {
			corazaMatched = true
			matchedRule = "CORAZA-PHASE1"
		}
		if !corazaMatched && len(bodyBytes) > 0 {
			_, _, _ = tx.WriteRequestBody(bodyBytes)
			if it, _ := tx.ProcessRequestBody(); it != nil {
				corazaMatched = true
				matchedRule = "CORAZA-PHASE2"
			}
		}

		var sev *string
		hitCount := 0
		if corazaMatched {
			s := "critical"
			sev = &s
			hitCount = 1
		}

		mlResp, err := h.intelClient.AnalyzeThreat(r.Context(), intel.AnalyzeRequest{
			Method:              r.Method,
			Endpoint:            r.URL.Path,
			Query:               r.URL.RawQuery,
			Headers:             safeHeaders,
			Body:                sanitizer.RedactText(string(bodyBytes)),
			MatchedRuleSeverity: sev,
			RuleHitCount:        hitCount,
			RequestRateRatio:    rateRatio,
			MLSensitivity:       gwCfg.MLSensitivity,
		})
		if err != nil {
			mlResp = &intel.AnalyzeResponse{RiskLevel: "low", RiskScore: 10}
		}

		if corazaMatched || mlResp.AnomalousBehavior {
			attackType := "Coraza OWASP CRS"
			if !corazaMatched {
				attackType = "Anomalous Traffic"
			}
			action := "blocked"
			if gwCfg.Mode == "monitoring" {
				action = "monitored"
			}
			h.logAsync(domain, srcIP, r, attackType, mlResp.RiskLevel, mlResp.RiskScore, mlResp.MLAnomalyScore, matchedRule, action, mlResp.FalsePositiveMitigated, safeHeaders, string(bodyBytes))
			if gwCfg.Mode == "blocking" && !mlResp.FalsePositiveMitigated {
				writeBlocked(w, http.StatusForbidden, "Request blocked by SentinelWAF")
				return
			}
		} else {
			h.logAsync(domain, srcIP, r, "None", mlResp.RiskLevel, mlResp.RiskScore, mlResp.MLAnomalyScore, "", "allowed", false, safeHeaders, "")
		}
	}

	target, err := url.Parse(originURL)
	if err != nil {
		http.Error(w, "Invalid origin server configured", http.StatusBadGateway)
		return
	}
	rp := httputil.NewSingleHostReverseProxy(target)
	rp.ServeHTTP(w, r)
}

func (h *GatewayHandler) logAsync(
	domain, srcIP string,
	r *http.Request,
	attackType, riskLevel string,
	riskScore, mlScore float64,
	matchedRule, action string,
	fpMitigated bool,
	safeHeaders map[string]string,
	body string,
) {
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		h.intelClient.LogEvent(ctx, intel.EventIngest{
			OrgID:                  h.cfg.OrgID,
			WebsiteDomain:          domain,
			SourceIP:               srcIP,
			Method:                 r.Method,
			Endpoint:               sanitizer.RedactText(r.URL.RequestURI()),
			AttackType:             attackType,
			RiskLevel:              riskLevel,
			RiskScore:              riskScore,
			MLAnomalyScore:         mlScore,
			MatchedRule:            matchedRule,
			ActionTaken:            action,
			FalsePositiveMitigated: fpMitigated,
			Headers:                safeHeaders,
			Snippet:                sanitizer.RedactText(body),
		})
	}()
}

func writeBlocked(w http.ResponseWriter, statusCode int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"blocked": true,
		"service": "SentinelWAF",
		"message": message,
	})
	log.Printf("SentinelWAF blocked request status=%d reason=%s", statusCode, message)
}
