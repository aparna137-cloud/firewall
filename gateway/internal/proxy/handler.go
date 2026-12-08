package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"html"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/corazawaf/coraza/v3"
	"github.com/sentinelwaf/gateway/internal/config"
	"github.com/sentinelwaf/gateway/internal/intel"
	"github.com/sentinelwaf/gateway/internal/ratelimit"
	"github.com/sentinelwaf/gateway/internal/sanitizer"
)

// GatewayHandler executes: Visitor -> IP/Port/Destination Check -> Coraza CRS -> ML Threat Intel -> Policy -> Origin.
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

func containsValue(list []string, target string) bool {
	t := strings.ToLower(strings.TrimSpace(target))
	if t == "" {
		return false
	}
	for _, entry := range list {
		if strings.ToLower(strings.TrimSpace(entry)) == t {
			return true
		}
	}
	return false
}

func containsPort(ports []int, port int) bool {
	if port <= 0 {
		return false
	}
	for _, p := range ports {
		if p == port {
			return true
		}
	}
	return false
}

func parseHostAndPort(hostHeader, scheme string) (string, int) {
	if host, portStr, err := net.SplitHostPort(hostHeader); err == nil {
		p, _ := strconv.Atoi(portStr)
		return strings.ToLower(host), p
	}
	if strings.EqualFold(scheme, "https") {
		return strings.ToLower(hostHeader), 443
	}
	return strings.ToLower(hostHeader), 80
}

func isDestinationBlocked(blocklist []string, host string) bool {
	if containsValue(blocklist, host) {
		return true
	}
	// Also check if any resolved IP of the destination hostname is in the blocklist
	ips, err := net.LookupIP(host)
	if err == nil {
		for _, ip := range ips {
			if containsValue(blocklist, ip.String()) {
				return true
			}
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
	reqHost, reqPort := parseHostAndPort(r.Host, r.URL.Scheme)
	if r.Method == http.MethodConnect {
		reqHost, reqPort = parseHostAndPort(r.Host, "https")
	}

	// Determine upstream origin URL
	originURL := h.cfg.DefaultOrigin
	protectionEnabled := true
	if r.URL.IsAbs() {
		originURL = r.URL.Scheme + "://" + r.URL.Host
	} else {
		for _, site := range gwCfg.Websites {
			if strings.ToLower(site.Domain) == reqHost {
				originURL = site.OriginURL
				protectionEnabled = site.ProtectionEnabled
				break
			}
		}
	}

	target, err := url.Parse(originURL)
	targetHost := reqHost
	targetPort := reqPort
	if err == nil && target.Hostname() != "" {
		targetHost = strings.ToLower(target.Hostname())
		if pStr := target.Port(); pStr != "" {
			if p, pErr := strconv.Atoi(pStr); pErr == nil {
				targetPort = p
			}
		} else if strings.EqualFold(target.Scheme, "https") {
			targetPort = 443
		} else if strings.EqualFold(target.Scheme, "http") {
			targetPort = 80
		}
	}

	safeHeaders := sanitizer.RedactHeaders(r.Header)

	if protectionEnabled {
		// 1. Check Blocked Ports (both requested host port and upstream target port)
		if containsPort(gwCfg.BlockedPorts, reqPort) || containsPort(gwCfg.BlockedPorts, targetPort) {
			blockedP := reqPort
			if containsPort(gwCfg.BlockedPorts, targetPort) {
				blockedP = targetPort
			}
			h.logAsync(reqHost, srcIP, r, "Blocked Port", "high", 92, 0.9, "PORT-BLOCKLIST", "blocked", false, safeHeaders, "")
			writeBlocked(w, r, http.StatusForbidden, "Port "+strconv.Itoa(blockedP)+" blocked by SentinelWAF policy")
			return
		}

		// 2. Check Source IP Blocklist (unless allowlisted) & Destination Host/IP Blocklist
		if !containsValue(gwCfg.IPAllowlist, srcIP) && containsValue(gwCfg.IPBlocklist, srcIP) {
			h.logAsync(reqHost, srcIP, r, "Blocked IP", "high", 90, 0.9, "IP-BLOCKLIST", "blocked", false, safeHeaders, "")
			writeBlocked(w, r, http.StatusForbidden, "Source IP blocked by SentinelWAF IP policy")
			return
		}
		if isDestinationBlocked(gwCfg.IPBlocklist, reqHost) || isDestinationBlocked(gwCfg.IPBlocklist, targetHost) {
			h.logAsync(reqHost, srcIP, r, "Blocked Destination", "high", 92, 0.9, "DEST-BLOCKLIST", "blocked", false, safeHeaders, "")
			writeBlocked(w, r, http.StatusForbidden, "Destination "+reqHost+" blocked by SentinelWAF policy")
			return
		}
	}

	// Support HTTPS forward-proxy CONNECT tunneling when SentinelWAF is configured as browser/system proxy
	if r.Method == http.MethodConnect {
		destConn, dialErr := net.DialTimeout("tcp", r.Host, 10*time.Second)
		if dialErr != nil {
			http.Error(w, dialErr.Error(), http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		hijacker, ok := w.(http.Hijacker)
		if !ok {
			_ = destConn.Close()
			http.Error(w, "Hijacking not supported", http.StatusInternalServerError)
			return
		}
		clientConn, _, hijackErr := hijacker.Hijack()
		if hijackErr != nil {
			_ = destConn.Close()
			return
		}
		h.logAsync(reqHost, srcIP, r, "None", "low", 5, 0.05, "", "allowed", false, safeHeaders, "")
		go func() {
			defer destConn.Close()
			defer clientConn.Close()
			_, _ = io.Copy(destConn, clientConn)
		}()
		go func() {
			defer destConn.Close()
			defer clientConn.Close()
			_, _ = io.Copy(clientConn, destConn)
		}()
		return
	}

	bodyBytes, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	r.Body = io.NopCloser(bytes.NewReader(bodyBytes))

	if protectionEnabled {
		allowed, rateRatio := h.limiter.Allow(r.Context(), gwCfg.OrgID, srcIP, gwCfg.RateLimitRequests, gwCfg.RateLimitWindowSeconds)
		if !allowed && !containsValue(gwCfg.IPAllowlist, srcIP) {
			action := "rate_limited"
			if gwCfg.Mode == "monitoring" {
				action = "monitored"
			}
			h.logAsync(reqHost, srcIP, r, "Rate Limit", "high", 80, 0.8, "RATE-LIMIT", action, false, safeHeaders, string(bodyBytes))
			if gwCfg.Mode == "blocking" {
				writeBlocked(w, r, http.StatusTooManyRequests, "Rate limit exceeded")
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

		mlResp, mlErr := h.intelClient.AnalyzeThreat(r.Context(), intel.AnalyzeRequest{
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
		if mlErr != nil {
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
			h.logAsync(reqHost, srcIP, r, attackType, mlResp.RiskLevel, mlResp.RiskScore, mlResp.MLAnomalyScore, matchedRule, action, mlResp.FalsePositiveMitigated, safeHeaders, string(bodyBytes))
			if gwCfg.Mode == "blocking" && !mlResp.FalsePositiveMitigated {
				writeBlocked(w, r, http.StatusForbidden, "Request blocked by SentinelWAF")
				return
			}
		} else {
			h.logAsync(reqHost, srcIP, r, "None", mlResp.RiskLevel, mlResp.RiskScore, mlResp.MLAnomalyScore, "", "allowed", false, safeHeaders, "")
		}
	}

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

func writeBlocked(w http.ResponseWriter, r *http.Request, statusCode int, message string) {
	if strings.Contains(r.Header.Get("Accept"), "text/html") {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(statusCode)
		_, _ = w.Write([]byte(`<!doctype html><html><head><title>Blocked by SentinelWAF</title></head><body style="margin:0;font-family:system-ui,sans-serif;background:#020617;color:#f8fafc;display:flex;align-items:center;justify-content:center;min-height:100vh;"><div style="max-width:480px;padding:32px;border-radius:16px;border:1px solid #e11d48;background:#0f172a;text-align:center;"><div style="font-size:13px;font-weight:700;color:#fb7185;letter-spacing:1px;text-transform:uppercase;">SentinelWAF Security Shield</div><h1 style="margin:12px 0 8px;font-size:24px;">Request Blocked (` + strconv.Itoa(statusCode) + `)</h1><p style="color:#cbd5e1;font-size:14px;line-height:1.5;">` + html.EscapeString(message) + `</p></div></body></html>`))
	} else {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(statusCode)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"blocked": true,
			"service": "SentinelWAF",
			"message": message,
		})
	}
	log.Printf("SentinelWAF blocked request status=%d reason=%s", statusCode, message)
}
