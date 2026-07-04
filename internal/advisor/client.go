package advisor

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// Client is the LLM seam. Everything above it (prompting, caching, the
// verify-the-fix loop) is model-agnostic and unit-tested with a fake Client.
type Client interface {
	// Complete sends a system+user prompt and returns the model's text. A
	// non-nil error means the caller should degrade gracefully (skip advice).
	Complete(ctx context.Context, system, user string) (string, error)
	// Model reports the model id the client targets (for labeling + cache key).
	Model() string
}

// HTTPClient talks to an OpenAI-compatible /chat/completions endpoint — the
// contract Ollama, llama.cpp, vLLM, LM Studio and hosted APIs all expose. The
// same client serves both the LOCAL (on-host, no key) and REMOTE (external, API
// key) providers; only BaseURL/APIKey/provider differ. temperature=0 + a fixed
// seed make output as reproducible as the backend allows; combined with the
// on-disk cache, a given finding yields a stable recommendation. Resilience
// mirrors the OSV client (timeout, retries, graceful failure — never fail the
// scan).
type HTTPClient struct {
	BaseURL    string // e.g. http://localhost:11434/v1 or https://api.openai.com/v1
	ModelID    string
	APIKey     string // empty for local; Bearer token for remote
	provider   string // "local" | "remote" (labels advice + auditability)
	HTTP       *http.Client
	MaxRetries int
	Backoff    time.Duration
	Seed       int
}

// NewLocalClient returns a client for an on-host OpenAI-compatible endpoint
// (no API key). The model runs ON THE HOST; nothing leaves the machine.
func NewLocalClient(baseURL, model string) *HTTPClient {
	return &HTTPClient{
		BaseURL:    strings.TrimRight(baseURL, "/"),
		ModelID:    model,
		provider:   "local",
		HTTP:       &http.Client{Timeout: 60 * time.Second}, // local inference can be slow
		MaxRetries: 1,
		Backoff:    300 * time.Millisecond,
		Seed:       42,
	}
}

// NewRemoteClient returns a client for an EXTERNAL OpenAI-compatible endpoint
// authenticated with an API key. Findings are sent off-host — the caller must
// have obtained explicit egress consent before constructing this.
func NewRemoteClient(baseURL, model, apiKey string) *HTTPClient {
	return &HTTPClient{
		BaseURL:    strings.TrimRight(baseURL, "/"),
		ModelID:    model,
		APIKey:     apiKey,
		provider:   "remote",
		HTTP:       &http.Client{Timeout: 60 * time.Second},
		MaxRetries: 2,
		Backoff:    400 * time.Millisecond,
		Seed:       42,
	}
}

func (c *HTTPClient) Model() string { return c.ModelID }

// Provider reports "local" or "remote" (used to label advice + for auditability).
func (c *HTTPClient) Provider() string { return c.provider }

type chatReq struct {
	Model       string        `json:"model"`
	Messages    []chatMessage `json:"messages"`
	Temperature float64       `json:"temperature"`
	Seed        int           `json:"seed"`
	Stream      bool          `json:"stream"`
}

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type chatResp struct {
	Choices []struct {
		Message chatMessage `json:"message"`
	} `json:"choices"`
}

// Complete posts the prompt and returns the assistant text.
func (c *HTTPClient) Complete(ctx context.Context, system, user string) (string, error) {
	body, err := json.Marshal(chatReq{
		Model: c.ModelID,
		Messages: []chatMessage{
			{Role: "system", Content: system},
			{Role: "user", Content: user},
		},
		Temperature: 0,
		Seed:        c.Seed,
		Stream:      false,
	})
	if err != nil {
		return "", err
	}
	url := c.BaseURL + "/chat/completions"

	attempts := c.MaxRetries + 1
	if attempts < 1 {
		attempts = 1
	}
	var lastErr error
	for attempt := 0; attempt < attempts; attempt++ {
		if attempt > 0 {
			if err := sleepCtx(ctx, c.Backoff*time.Duration(1<<(attempt-1))); err != nil {
				return "", err
			}
		}
		text, retryable, err := c.do(ctx, url, body)
		if err == nil {
			return text, nil
		}
		lastErr = err
		if !retryable {
			return "", err
		}
	}
	return "", lastErr
}

func (c *HTTPClient) do(ctx context.Context, url string, body []byte) (string, bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return "", false, err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.APIKey)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return "", true, err // connectivity: retryable, then degrade
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		retryable := resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500
		return "", retryable, fmt.Errorf("advisor: %s model %s", c.provider, resp.Status)
	}
	var cr chatResp
	if err := json.NewDecoder(resp.Body).Decode(&cr); err != nil {
		return "", false, err
	}
	if len(cr.Choices) == 0 {
		return "", false, fmt.Errorf("advisor: empty completion")
	}
	return strings.TrimSpace(cr.Choices[0].Message.Content), false, nil
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
