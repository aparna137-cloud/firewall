package config

import (
	"os"
	"strconv"
	"time"
)

// Config holds runtime settings for the SentinelWAF Go Gateway.
type Config struct {
	ListenAddr     string
	BackendURL     string
	GatewayKey     string
	RedisURL       string
	DefaultOrigin  string
	OrgID          int
	RulesPath      string
	SyncInterval   time.Duration
}

func Load() Config {
	orgID, err := strconv.Atoi(getEnv("SENTINEL_ORG_ID", "1"))
	if err != nil || orgID < 1 {
		orgID = 1
	}
	return Config{
		ListenAddr:    getEnv("GATEWAY_LISTEN_ADDR", ":8080"),
		BackendURL:    getEnv("BACKEND_URL", "http://backend:8000"),
		GatewayKey:    getEnv("GATEWAY_SHARED_KEY", "sentinel-gateway-internal-key"),
		RedisURL:      getEnv("REDIS_URL", "redis:6379"),
		DefaultOrigin: getEnv("DEFAULT_ORIGIN_URL", "http://localhost:9000"),
		OrgID:         orgID,
		RulesPath:     getEnv("SENTINEL_RULES_PATH", "./rules/sentinel-default.conf"),
		SyncInterval:  15 * time.Second,
	}
}

func getEnv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
