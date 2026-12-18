package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
)

type Config struct {
	AgentName                 string `json:"agent_name"`
	AgentVersion              string `json:"agent_version"`
	BackendURL                string `json:"backend_url"`
	HeartbeatIntervalSeconds  int    `json:"heartbeat_interval_seconds"`
	PolicySyncIntervalSeconds int    `json:"policy_sync_interval_seconds"`
	LogLevel                  string `json:"log_level"`
}

func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read configuration: %w", err)
	}

	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse configuration: %w", err)
	}

	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	return &cfg, nil
}

func (c *Config) Validate() error {
	if strings.TrimSpace(c.AgentName) == "" {
		return errors.New("agent_name cannot be empty")
	}

	if strings.TrimSpace(c.AgentVersion) == "" {
		return errors.New("agent_version cannot be empty")
	}

	u, err := url.ParseRequestURI(c.BackendURL)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return errors.New("backend_url must be a valid HTTP or HTTPS URL")
	}

	if c.HeartbeatIntervalSeconds < 10 {
		return errors.New("heartbeat_interval_seconds must be at least 10")
	}

	if c.PolicySyncIntervalSeconds < 30 {
		return errors.New("policy_sync_interval_seconds must be at least 30")
	}

	switch strings.ToLower(c.LogLevel) {
	case "debug", "info", "warn", "error":
	default:
		return errors.New("log_level must be debug, info, warn, or error")
	}

	return nil
}
