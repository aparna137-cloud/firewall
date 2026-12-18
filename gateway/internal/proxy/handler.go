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
	"regexp"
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

var (
	phishingDomainRe = regexp.MustCompile(`(?i)(paypa1|g00gle|micros0ft|faceb00k|amaz0n|app1e|secure-login|verify-account|wallet-restore|update-kyc|^xn--)`)
	categoryDomains  = map[string][]string{
		"social_media":     {"facebook.com", "fb.com", "fbcdn.net", "instagram.com", "cdninstagram.com", "threads.net", "twitter.com", "x.com", "t.co", "twimg.com", "tiktok.com", "reddit.com", "redd.it", "snapchat.com", "linkedin.com"},
		"gaming":           {"crazygames.com", "roblox.com", "steampowered.com", "epicgames.com", "twitch.tv", "poki.com", "miniclip.com", "chess.com", "friv.com", "y8.com", "kongregate.com", "coolmathgames.com"},
		"adult":            {"pornhub.com", "xvideos.com", "xnxx.com", "onlyfans.com"},
		"gambling":         {"bet365.com", "draftkings.com", "pokerstars.com", "1xbet.com", "stake.com"},
		"streaming":        {"youtube.com", "youtu.be", "netflix.com", "primevideo.com", "hotstar.com", "spotify.com", "twitch.tv"},
		"education":        {"wikipedia.org", "khanacademy.org", "coursera.org", "edx.org", "stackoverflow.com"},
		"shopping":         {"amazon.com", "amazon.in", "flipkart.com", "ebay.com", "walmart.com", "myntra.com"},
		"malware_phishing": {"malware-c2.example", "phish-login.test", "evil-download.test", "fake-bank-verify.com"},
	}
	appDomains = map[string][]string{
		"youtube":       {"youtube.com", "youtu.be", "googlevideo.com"},
		"facebook":      {"facebook.com", "fb.com", "fbcdn.net"},
		"instagram":     {"instagram.com", "cdninstagram.com"},
		"telegram":      {"telegram.org", "web.telegram.org", "t.me"},
		"online_gaming": {"crazygames.com", "poki.com", "roblox.com", "steampowered.com", "epicgames.com", "fortnite.com"},
		"cloud_storage": {"drive.google.com", "dropbox.com", "onedrive.live.com", "mega.nz"},
		"remote_access": {"anydesk.com", "teamviewer.com", "remotedesktop.google.com"},
	}
)

// GatewayHandler executes: Visitor -> IP/Port/URL/Category/App/Phishing/Malware Check -> Coraza CRS -> ML Threat Intel -> Policy -> Origin.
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

func hostMatchesPattern(host, pattern string) bool {
	p := strings.ToLower(strings.TrimSpace(pattern))
	if p == "" {
		return false
	}
	if strings.HasPrefix(p, "https://") || strings.HasPrefix(p, "http://") {
		parsed, err := url.Parse(p)
		if err != nil {
			return false
		}
		p = parsed.Hostname()
	} else {
		parsed, err := url.Parse("//" + strings.SplitN(p, "/", 2)[0])
		if err != nil {
			return false
		}
		p = parsed.Hostname()
	}
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	p = strings.TrimSuffix(p, ".")
	return p != "" && (host == p || strings.HasSuffix(host, "."+p))
}

func urlPatternMatches(host, fullURL, pattern string) bool {
	entry := strings.TrimSpace(pattern)
	if entry == "" {
		return false
	}
	if !strings.HasPrefix(strings.ToLower(entry), "http://") && !strings.HasPrefix(strings.ToLower(entry), "https://") {
		return hostMatchesPattern(host, entry)
	}

	patternURL, err := url.Parse(entry)
	if err != nil || patternURL.Hostname() == "" || !hostMatchesPattern(host, patternURL.Hostname()) {
		return false
	}
	requestURL, err := url.Parse(fullURL)
	if err != nil {
		return false
	}
	patternPath := patternURL.Path
	if patternPath == "" {
		patternPath = "/"
	}
	requestPath := requestURL.Path
	if requestPath == "" {
		requestPath = "/"
	}
	return requestPath == patternPath ||
		(strings.HasSuffix(patternPath, "/") && strings.HasPrefix(requestPath, patternPath)) ||
		strings.HasPrefix(requestPath, strings.TrimSuffix(patternPath, "/")+"/")
}

func matchesURLPattern(list []string, host, fullURL string) bool {
	for _, item := range list {
		if urlPatternMatches(host, fullURL, item) {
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

func checkWebControl(wc intel.WebControlConfig, host, fullURL string) (bool, string, string) {
	whitelisted := matchesURLPattern(wc.URLWhitelist, host, fullURL)
	if matchesURLPattern(wc.URLBlacklist, host, fullURL) {
		return false, "URL Filtering", "URL/domain '" + host + "' is in your Blacklist."
	}
	if wc.URLMode == "whitelist_only" && !whitelisted && host != "localhost" && host != "127.0.0.1" && host != "::1" {
		return false, "URL Filtering", "Domain '" + host + "' is not in your approved Whitelist."
	}
	if wc.PhishingProtectionEnabled && !whitelisted && phishingDomainRe.MatchString(host) {
		return false, "Phishing Protection", "Suspicious phishing/lookalike domain '" + host + "' blocked."
	}
	for _, cat := range wc.BlockedCategories {
		for _, d := range categoryDomains[cat] {
			if hostMatchesPattern(host, d) && !whitelisted {
				return false, "Category Filtering", "Blocked category '" + cat + "' for '" + host + "'."
			}
		}
	}
	for _, app := range wc.BlockedApps {
		for _, d := range appDomains[app] {
			if hostMatchesPattern(host, d) && !whitelisted {
				return false, "Application Control", "Application '" + app + "' is blocked."
			}
		}
	}
	if wc.MalwareProtectionEnabled && wc.BlockDangerousDownloads {
		lowerPath := strings.ToLower(fullURL)
		for _, ext := range wc.BlockedExtensions {
			if ext != "" && strings.HasSuffix(lowerPath, strings.ToLower(ext)) {
				return false, "Malware Protection", "Dangerous file download (" + ext + ") blocked."
			}
		}
	}
	return true, "", ""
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

	// Determine upstream origin URL (supports /proxy/<website_id>/... for Vercel & external sites)
	isForwardProxy := r.Method == http.MethodConnect || r.URL.IsAbs()
	originURL := h.cfg.DefaultOrigin
	protectionEnabled := true
	if r.Method == http.MethodConnect {
		originURL = "https://" + r.Host
	} else if r.URL.IsAbs() {
		originURL = r.URL.Scheme + "://" + r.URL.Host
	} else if strings.HasPrefix(r.URL.Path, "/proxy/") {
		trimmed := strings.TrimPrefix(r.URL.Path, "/proxy/")
		parts := strings.SplitN(trimmed, "/", 2)
		if siteID, idErr := strconv.Atoi(parts[0]); idErr == nil {
			for _, site := range gwCfg.Websites {
				if site.ID == siteID {
					originURL = site.OriginURL
					protectionEnabled = site.ProtectionEnabled
					reqHost = strings.ToLower(site.Domain)
					if len(parts) == 2 {
						r.URL.Path = "/" + parts[1]
					} else {
						r.URL.Path = "/"
					}
					break
				}
			}
		}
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
		// 1. Check Blocked Ports
		if containsPort(gwCfg.BlockedPorts, reqPort) || containsPort(gwCfg.BlockedPorts, targetPort) {
			blockedP := reqPort
			if containsPort(gwCfg.BlockedPorts, targetPort) {
				blockedP = targetPort
			}
			h.logAsync(gwCfg.OrgID, reqHost, srcIP, r, "Blocked Port", "high", 92, 0.9, "PORT-BLOCKLIST", "blocked", false, safeHeaders, "")
			writeBlocked(w, r, http.StatusForbidden, "Port "+strconv.Itoa(blockedP)+" blocked by SentinelWAF policy")
			return
		}

		// 2. Check Source IP Blocklist & Destination Host/IP Blocklist
		if !containsValue(gwCfg.IPAllowlist, srcIP) && containsValue(gwCfg.IPBlocklist, srcIP) {
			h.logAsync(gwCfg.OrgID, reqHost, srcIP, r, "Blocked IP", "high", 90, 0.9, "IP-BLOCKLIST", "blocked", false, safeHeaders, "")
			writeBlocked(w, r, http.StatusForbidden, "Source IP blocked by SentinelWAF IP policy")
			return
		}
		if isDestinationBlocked(gwCfg.IPBlocklist, reqHost) || isDestinationBlocked(gwCfg.IPBlocklist, targetHost) {
			h.logAsync(gwCfg.OrgID, reqHost, srcIP, r, "Blocked Destination", "high", 92, 0.9, "DEST-BLOCKLIST", "blocked", false, safeHeaders, "")
			writeBlocked(w, r, http.StatusForbidden, "Destination "+reqHost+" blocked by SentinelWAF policy")
			return
		}

		// 3. Check Web Filtering (URL Blacklist/Whitelist, Categories, Apps, Phishing, Malware Downloads)
		requestURL := "http://" + r.Host + r.URL.RequestURI()
		if r.Method == http.MethodConnect {
			requestURL = "https://" + reqHost + "/"
		} else if r.URL.IsAbs() {
			requestURL = r.URL.String()
		}
		if ok, wcCat, wcReason := checkWebControl(gwCfg.WebControl, reqHost, requestURL); !ok {
			h.logAsync(gwCfg.OrgID, reqHost, srcIP, r, wcCat, "high", 88, 0.85, "WEB-CONTROL", "blocked", false, safeHeaders, "")
			writeBlocked(w, r, http.StatusForbidden, wcReason)
			return
		}
		if targetHost != reqHost {
			if ok, wcCat, wcReason := checkWebControl(gwCfg.WebControl, targetHost, requestURL); !ok {
				h.logAsync(gwCfg.OrgID, reqHost, srcIP, r, wcCat, "high", 88, 0.85, "WEB-CONTROL", "blocked", false, safeHeaders, "")
				writeBlocked(w, r, http.StatusForbidden, wcReason)
				return
			}
		}
	}

	// Support HTTPS forward-proxy CONNECT tunneling when SentinelWAF is configured as browser/system proxy
	if r.Method == http.MethodConnect {
		destConn, dialErr := net.DialTimeout("tcp", r.Host, 10*time.Second)
		if dialErr != nil {
			http.Error(w, dialErr.Error(), http.StatusServiceUnavailable)
			return
		}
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
		_, _ = clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
		h.logAsync(gwCfg.OrgID, reqHost, srcIP, r, "None", "low", 5, 0.05, "", "allowed", false, safeHeaders, "")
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

	if protectionEnabled && isForwardProxy {
		h.logAsync(gwCfg.OrgID, reqHost, srcIP, r, "None", "low", 5, 0.05, "", "allowed", false, safeHeaders, "")
	} else if protectionEnabled {
		allowed, rateRatio := h.limiter.Allow(r.Context(), gwCfg.OrgID, srcIP, gwCfg.RateLimitRequests, gwCfg.RateLimitWindowSeconds)
		if !allowed && !containsValue(gwCfg.IPAllowlist, srcIP) {
			action := "rate_limited"
			if gwCfg.Mode == "monitoring" {
				action = "monitored"
			}
			h.logAsync(gwCfg.OrgID, reqHost, srcIP, r, "Rate Limit", "high", 80, 0.8, "RATE-LIMIT", action, false, safeHeaders, string(bodyBytes))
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
			h.logAsync(gwCfg.OrgID, reqHost, srcIP, r, attackType, mlResp.RiskLevel, mlResp.RiskScore, mlResp.MLAnomalyScore, matchedRule, action, mlResp.FalsePositiveMitigated, safeHeaders, string(bodyBytes))
			if gwCfg.Mode == "blocking" && !mlResp.FalsePositiveMitigated {
				writeBlocked(w, r, http.StatusForbidden, "Request blocked by SentinelWAF")
				return
			}
		} else {
			h.logAsync(gwCfg.OrgID, reqHost, srcIP, r, "None", mlResp.RiskLevel, mlResp.RiskScore, mlResp.MLAnomalyScore, "", "allowed", false, safeHeaders, "")
		}
	}

	if err != nil {
		http.Error(w, "Invalid origin server configured", http.StatusBadGateway)
		return
	}
	rp := httputil.NewSingleHostReverseProxy(target)
	origDirector := rp.Director
	rp.Director = func(req *http.Request) {
		origDirector(req)
		req.Host = target.Host
		req.Header.Del("Proxy-Connection")
	}
	// Bandwidth Management: cap response download size if max_download_mb is configured
	if gwCfg.WebControl.MaxDownloadMB > 0 {
		maxBytes := int64(gwCfg.WebControl.MaxDownloadMB) * 1024 * 1024
		rp.ModifyResponse = func(resp *http.Response) error {
			if resp.ContentLength > maxBytes {
				resp.Body.Close()
				return http.ErrAbortHandler
			}
			return nil
		}
	}
	rp.ServeHTTP(w, r)
}

func (h *GatewayHandler) logAsync(
	orgID int,
	domain, srcIP string,
	r *http.Request,
	attackType, riskLevel string,
	riskScore, mlScore float64,
	matchedRule, action string,
	fpMitigated bool,
	safeHeaders map[string]string,
	body string,
) {
	if orgID <= 0 {
		orgID = h.cfg.OrgID
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		h.intelClient.LogEvent(ctx, intel.EventIngest{
			OrgID:                  orgID,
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
