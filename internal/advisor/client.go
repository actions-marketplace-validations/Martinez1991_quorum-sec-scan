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

// LocalClient talks to an OpenAI-compatible /chat/completions endpoint — the
// contract Ollama, llama.cpp, vLLM and LM Studio all expose — so the model runs
// ON THE HOST. temperature=0 + a fixed seed make output as reproducible as the
// backend allows; combined with the on-disk cache, a given finding yields a
// stable recommendation. Resilience mirrors the OSV client (timeout, retries,
// graceful failure — never fail the scan).
type LocalClient struct {
	BaseURL    string // e.g. http://localhost:11434/v1
	ModelID    string
	HTTP       *http.Client
	MaxRetries int
	Backoff    time.Duration
	Seed       int
}

// NewLocalClient returns a client with CI-sane defaults for an Ollama endpoint.
func NewLocalClient(baseURL, model string) *LocalClient {
	return &LocalClient{
		BaseURL:    strings.TrimRight(baseURL, "/"),
		ModelID:    model,
		HTTP:       &http.Client{Timeout: 60 * time.Second}, // local inference can be slow
		MaxRetries: 1,
		Backoff:    300 * time.Millisecond,
		Seed:       42,
	}
}

func (c *LocalClient) Model() string { return c.ModelID }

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
func (c *LocalClient) Complete(ctx context.Context, system, user string) (string, error) {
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

func (c *LocalClient) do(ctx context.Context, url string, body []byte) (string, bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return "", false, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return "", true, err // connectivity: retryable, then degrade
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		retryable := resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500
		return "", retryable, fmt.Errorf("advisor: local model %s", resp.Status)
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
