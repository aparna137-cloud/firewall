package main

import (
	"log"
	"net/http"
	"time"

	"github.com/sentinelwaf/gateway/internal/config"
	"github.com/sentinelwaf/gateway/internal/intel"
	"github.com/sentinelwaf/gateway/internal/proxy"
	"github.com/sentinelwaf/gateway/internal/ratelimit"
	"github.com/sentinelwaf/gateway/internal/waf"
)

func main() {
	cfg := config.Load()

	wafEngine, err := waf.NewCorazaEngine(cfg.RulesPath)
	if err != nil {
		log.Fatalf("Coraza WAF initialization error: %v", err)
	}

	limiter := ratelimit.NewLimiter(cfg.RedisURL)
	intelClient := intel.NewClient(cfg.BackendURL, cfg.GatewayKey)
	handler := proxy.NewGatewayHandler(cfg, wafEngine, limiter, intelClient)

	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}

	log.Printf("SentinelWAF Go + Coraza Gateway listening on %s", cfg.ListenAddr)
	if err := srv.ListenAndServe(); err != nil {
		log.Fatalf("Gateway server error: %v", err)
	}
}
