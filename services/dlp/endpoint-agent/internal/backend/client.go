package backend

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

type Client struct {
	baseURL    string
	token      string
	httpClient *http.Client
}

type HeartbeatResponse struct {
	EndpointID int    `json:"endpoint_id"`
	Status     string `json:"status"`
	ServerTime string `json:"server_time"`
	Message    string `json:"message"`
}

type ProcessEvent struct {
	Username        string    `json:"username,omitempty"`
	ProcessName     string    `json:"process_name"`
	ProcessID       uint32    `json:"process_id"`
	ParentProcessID uint32    `json:"parent_process_id"`
	ExecutablePath  string    `json:"executable_path,omitempty"`
	OccurredAt      time.Time `json:"occurred_at"`
}

func NewClient(baseURL, token string) (*Client, error) {
	baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	token = strings.TrimSpace(token)

	if baseURL == "" {
		return nil, fmt.Errorf("backend URL cannot be empty")
	}

	if token == "" {
		return nil, fmt.Errorf("agent token cannot be empty")
	}

	return &Client{
		baseURL: baseURL,
		token:   token,
		httpClient: &http.Client{
			Timeout: 10 * time.Second,
		},
	}, nil
}

func (c *Client) Heartbeat(ctx context.Context) (*HeartbeatResponse, error) {
	url := c.baseURL + "/agent/heartbeat"

	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodPost,
		url,
		bytes.NewReader([]byte("{}")),
	)
	if err != nil {
		return nil, fmt.Errorf("create heartbeat request: %w", err)
	}

	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("send heartbeat request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf(
			"heartbeat rejected by backend: HTTP %d",
			resp.StatusCode,
		)
	}

	var result HeartbeatResponse

	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("decode heartbeat response: %w", err)
	}

	return &result, nil
}

func (c *Client) SendProcessEvent(
	ctx context.Context,
	event ProcessEvent,
) error {
	url := c.baseURL + "/agent/events"

	body, err := json.Marshal(event)
	if err != nil {
		return fmt.Errorf("encode process event: %w", err)
	}

	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodPost,
		url,
		bytes.NewReader(body),
	)
	if err != nil {
		return fmt.Errorf("create process event request: %w", err)
	}

	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("send process event: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusCreated {
		return fmt.Errorf(
			"process event rejected by backend: HTTP %d",
			resp.StatusCode,
		)
	}

	return nil
}
