package client

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	defaultRequestTimeout = 120 * time.Second
	maxJSONResponseBytes  = 32 << 20 // 32 MiB cap to guard against unbounded reads
	maxSSELineBytes       = 1 << 20  // 1 MiB max SSE line size
)

// Client is a concurrency-safe pure-Go HTTP/JSON and SSE client for hyperion-core.
type Client struct {
	baseURL      string
	httpClient   *http.Client
	streamClient *http.Client
}

// NewClient constructs a Client bound to the given hyperion-core base URL.
func NewClient(baseURL string) (*Client, error) {
	trimmed := strings.TrimSpace(baseURL)
	if trimmed == "" {
		return nil, errors.New("hyperion-core base URL must not be empty")
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("invalid hyperion-core base URL %q: %w", trimmed, err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return nil, fmt.Errorf("hyperion-core base URL must use http or https, got %q", parsed.Scheme)
	}
	if parsed.Host == "" {
		return nil, fmt.Errorf("hyperion-core base URL %q missing host", trimmed)
	}

	transport := &http.Transport{
		MaxIdleConns:        128,
		MaxIdleConnsPerHost: 128,
		IdleConnTimeout:     60 * time.Second,
	}

	return &Client{
		baseURL: strings.TrimRight(parsed.String(), "/"),
		httpClient: &http.Client{
			Timeout:   defaultRequestTimeout,
			Transport: transport,
		},
		streamClient: &http.Client{
			Timeout:   0,
			Transport: transport.Clone(),
		},
	}, nil
}

// BaseURL returns the normalized base URL of the connected hyperion-core engine.
func (c *Client) BaseURL() string {
	return c.baseURL
}

// Health calls GET /api/v1/health.
func (c *Client) Health(ctx context.Context) (*HealthResponse, error) {
	var out HealthResponse
	if err := c.doJSON(ctx, http.MethodGet, "/api/v1/health", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// FuzzTargets calls GET /api/v1/fuzz/targets.
func (c *Client) FuzzTargets(ctx context.Context) (*FuzzTargetsResponse, error) {
	var out FuzzTargetsResponse
	if err := c.doJSON(ctx, http.MethodGet, "/api/v1/fuzz/targets", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// RunFuzzCampaign calls POST /api/v1/fuzz/campaign.
func (c *Client) RunFuzzCampaign(ctx context.Context, req FuzzCampaignRequest) (*FuzzCampaignResponse, error) {
	if strings.TrimSpace(req.TargetID) == "" {
		return nil, errors.New("target_id must not be empty")
	}
	var out FuzzCampaignResponse
	if err := c.doJSON(ctx, http.MethodPost, "/api/v1/fuzz/campaign", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// CompareFuzzers calls POST /api/v1/fuzz/compare.
func (c *Client) CompareFuzzers(ctx context.Context, req FuzzCompareRequest) (*FuzzCompareResponse, error) {
	var out FuzzCompareResponse
	if err := c.doJSON(ctx, http.MethodPost, "/api/v1/fuzz/compare", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// DecompileSamples calls GET /api/v1/decompile/samples.
func (c *Client) DecompileSamples(ctx context.Context) (*DecompileSamplesResponse, error) {
	var out DecompileSamplesResponse
	if err := c.doJSON(ctx, http.MethodGet, "/api/v1/decompile/samples", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// DecompileSample calls POST /api/v1/decompile/sample.
func (c *Client) DecompileSample(ctx context.Context, sampleID string) (*DecompileItemResponse, error) {
	trimmed := strings.TrimSpace(sampleID)
	if trimmed == "" {
		return nil, errors.New("sample_id must not be empty")
	}
	var out DecompileItemResponse
	req := DecompileSampleRequest{SampleID: trimmed}
	if err := c.doJSON(ctx, http.MethodPost, "/api/v1/decompile/sample", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// DecompileAll calls POST /api/v1/decompile/all.
func (c *Client) DecompileAll(ctx context.Context) (*DecompileAllResponse, error) {
	var out DecompileAllResponse
	if err := c.doJSON(ctx, http.MethodPost, "/api/v1/decompile/all", struct{}{}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// DecompileCustom calls POST /api/v1/decompile/custom.
func (c *Client) DecompileCustom(ctx context.Context, frontend, bytecodeHex string) (*DecompileItemResponse, error) {
	if strings.TrimSpace(frontend) == "" {
		return nil, errors.New("frontend must not be empty")
	}
	if strings.TrimSpace(bytecodeHex) == "" {
		return nil, errors.New("bytecode_hex must not be empty")
	}
	var out DecompileItemResponse
	req := DecompileCustomRequest{
		Frontend:    strings.TrimSpace(frontend),
		BytecodeHex: strings.TrimSpace(bytecodeHex),
	}
	if err := c.doJSON(ctx, http.MethodPost, "/api/v1/decompile/custom", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// RunShowcase calls POST /api/v1/showcase.
func (c *Client) RunShowcase(ctx context.Context, req ShowcaseRequest) (*ShowcaseReport, error) {
	var out ShowcaseReport
	if err := c.doJSON(ctx, http.MethodPost, "/api/v1/showcase", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// VerifyVault calls GET /api/v1/vault/verify.
func (c *Client) VerifyVault(ctx context.Context) (*VaultVerificationReport, error) {
	var out VaultVerificationReport
	if err := c.doJSON(ctx, http.MethodGet, "/api/v1/vault/verify", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Reset calls POST /api/v1/reset.
func (c *Client) Reset(ctx context.Context) (*ResetResponse, error) {
	var out ResetResponse
	if err := c.doJSON(ctx, http.MethodPost, "/api/v1/reset", struct{}{}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// StreamEvents connects to GET /api/v1/stream and streams Server-Sent Events until
// ctx is canceled or the server terminates the connection. Both returned channels are
// closed cleanly when streaming ends.
func (c *Client) StreamEvents(ctx context.Context) (<-chan SSEMessage, <-chan error) {
	msgCh := make(chan SSEMessage, 32)
	errCh := make(chan error, 1)

	go func() {
		defer close(msgCh)
		defer close(errCh)

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/api/v1/stream", nil)
		if err != nil {
			errCh <- fmt.Errorf("create SSE request: %w", err)
			return
		}
		req.Header.Set("Accept", "text/event-stream")
		req.Header.Set("Cache-Control", "no-cache")

		resp, err := c.streamClient.Do(req)
		if err != nil {
			if ctx.Err() == nil {
				errCh <- fmt.Errorf("connect SSE stream: %w", err)
			}
			return
		}
		defer resp.Body.Close()

		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
			errCh <- parseAPIError(resp.StatusCode, raw)
			return
		}

		if err := readSSEFrames(ctx, resp.Body, msgCh); err != nil && ctx.Err() == nil {
			errCh <- err
		}
	}()

	return msgCh, errCh
}

func readSSEFrames(ctx context.Context, r io.Reader, out chan<- SSEMessage) error {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 16*1024), maxSSELineBytes)

	var eventName string
	var dataLines []string

	flushFrame := func() bool {
		if eventName == "" && len(dataLines) == 0 {
			return true
		}
		payload := strings.Join(dataLines, "\n")
		msg := SSEMessage{
			Event: eventName,
			Data:  payload,
		}
		if payload != "" {
			var parsed StreamEvent
			if err := json.Unmarshal([]byte(payload), &parsed); err == nil {
				msg.Parsed = &parsed
				if msg.Event == "" {
					msg.Event = parsed.EventType
				}
			}
		}
		eventName = ""
		dataLines = dataLines[:0]

		select {
		case out <- msg:
			return true
		case <-ctx.Done():
			return false
		}
	}

	for scanner.Scan() {
		line := strings.TrimRight(scanner.Text(), "\r")
		if line == "" {
			if !flushFrame() {
				return ctx.Err()
			}
			continue
		}
		if strings.HasPrefix(line, ":") {
			// SSE comment / heartbeat
			continue
		}
		field, value, hasColon := strings.Cut(line, ":")
		if hasColon && strings.HasPrefix(value, " ") {
			value = value[1:]
		}
		switch field {
		case "event":
			eventName = value
		case "data":
			dataLines = append(dataLines, value)
		}
	}

	if err := scanner.Err(); err != nil {
		return err
	}
	_ = flushFrame()
	return nil
}

func (c *Client) doJSON(ctx context.Context, method, path string, reqBody any, respOut any) error {
	var bodyReader io.Reader
	if reqBody != nil {
		encoded, err := json.Marshal(reqBody)
		if err != nil {
			return fmt.Errorf("marshal %s %s request: %w", method, path, err)
		}
		bodyReader = bytes.NewReader(encoded)
	}

	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bodyReader)
	if err != nil {
		return fmt.Errorf("build %s %s request: %w", method, path, err)
	}
	req.Header.Set("Accept", "application/json")
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("%s %s failed: %w", method, path, err)
	}
	defer resp.Body.Close()

	limited := io.LimitReader(resp.Body, maxJSONResponseBytes+1)
	raw, err := io.ReadAll(limited)
	if err != nil {
		return fmt.Errorf("read %s %s response: %w", method, path, err)
	}
	if len(raw) > maxJSONResponseBytes {
		return fmt.Errorf("%s %s response exceeded %d byte safety limit", method, path, maxJSONResponseBytes)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return parseAPIError(resp.StatusCode, raw)
	}

	if respOut == nil {
		return nil
	}
	if err := json.Unmarshal(raw, respOut); err != nil {
		return fmt.Errorf("decode %s %s JSON response: %w", method, path, err)
	}
	return nil
}

func parseAPIError(statusCode int, raw []byte) *APIError {
	apiErr := &APIError{
		StatusCode: statusCode,
		RawBody:    strings.TrimSpace(string(raw)),
	}
	var body APIErrorBody
	if err := json.Unmarshal(raw, &body); err == nil {
		apiErr.Code = body.Error
		apiErr.Message = body.Message
	}
	return apiErr
}
