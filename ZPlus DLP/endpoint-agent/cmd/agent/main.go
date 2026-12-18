package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"time"

	"github.com/ayushlegend-123/zplus-dlp-agent/internal/agent"
	"github.com/ayushlegend-123/zplus-dlp-agent/internal/backend"
	"github.com/ayushlegend-123/zplus-dlp-agent/internal/config"
	"github.com/ayushlegend-123/zplus-dlp-agent/internal/logger"
)

func main() {
	cfg, err := config.Load(".\\configs\\agent.json")
	if err != nil {
		fmt.Fprintf(os.Stderr, "Configuration error: %v\n", err)
		os.Exit(1)
	}

	agentLogger, err := logger.New(cfg.LogLevel, ".\\logs")
	if err != nil {
		fmt.Fprintf(os.Stderr, "Logger initialization failed: %v\n", err)
		os.Exit(1)
	}

	hostname, err := os.Hostname()
	if err != nil {
		hostname = "unknown"
	}

	agentLogger.Info("ZPLUS-DLP agent starting",
		"agent_name", cfg.AgentName,
		"version", cfg.AgentVersion,
		"hostname", hostname,
		"os", runtime.GOOS,
		"architecture", runtime.GOARCH,
	)

	// Read enrollment credential from environment.
	token := os.Getenv("ZPLUS_AGENT_TOKEN")
	if token == "" {
		agentLogger.Error("Agent token is missing",
			"required_variable", "ZPLUS_AGENT_TOKEN",
		)
		fmt.Println("ERROR: ZPLUS_AGENT_TOKEN environment variable is not set.")
		os.Exit(1)
	}

	// Initialize backend client.
	apiClient, err := backend.NewClient(cfg.BackendURL, token)
	if err != nil {
		agentLogger.Error("Backend client initialization failed", "error", err)
		os.Exit(1)
	}

	// Do not retain an unnecessary copy of the token.
	token = ""

	fmt.Println("======================================")
	fmt.Println("          ZPLUS-DLP AGENT")
	fmt.Println("======================================")
	fmt.Printf("Agent Name:       %s\n", cfg.AgentName)
	fmt.Printf("Agent Version:    %s\n", cfg.AgentVersion)
	fmt.Printf("Hostname:         %s\n", hostname)
	fmt.Printf("Operating System: %s\n", runtime.GOOS)
	fmt.Printf("Architecture:     %s\n", runtime.GOARCH)
	fmt.Printf("Backend URL:      %s\n", cfg.BackendURL)
	fmt.Printf("Heartbeat:        %d seconds\n", cfg.HeartbeatIntervalSeconds)
	fmt.Println("Agent Status:     CONNECTING")
	fmt.Println("======================================")

	ctx, stop := signal.NotifyContext(
		context.Background(),
		os.Interrupt,
	)
	defer stop()
	// Start Windows process monitoring independently of heartbeat.
	go agent.RunProcessMonitor(ctx, apiClient, agentLogger)

	// Send the first heartbeat immediately.
	sendHeartbeat(ctx, apiClient, agentLogger)

	// Continue sending heartbeats at the configured interval.
	ticker := time.NewTicker(
		time.Duration(cfg.HeartbeatIntervalSeconds) * time.Second,
	)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			agentLogger.Info("ZPLUS-DLP agent shutting down")
			fmt.Println("\nZPLUS-DLP agent stopped.")
			return

		case <-ticker.C:
			sendHeartbeat(ctx, apiClient, agentLogger)
		}
	}
}

func sendHeartbeat(
	ctx context.Context,
	apiClient *backend.Client,
	agentLogger interface {
		Info(string, ...any)
		Error(string, ...any)
	},
) {
	response, err := apiClient.Heartbeat(ctx)
	if err != nil {
		agentLogger.Error("Heartbeat failed", "error", err)
		fmt.Println("Heartbeat failed:", err)
		return
	}

	agentLogger.Info("Heartbeat successful",
		"endpoint_id", response.EndpointID,
		"status", response.Status,
	)

	fmt.Printf(
		"Heartbeat successful | Endpoint ID: %d | Status: %s | Server Time: %s\n",
		response.EndpointID,
		response.Status,
		response.ServerTime,
	)
}
