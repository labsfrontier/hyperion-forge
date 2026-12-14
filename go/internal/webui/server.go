// Package webui serves the embedded "HYPERION-FORGE" Dark-Ops Web Studio static
// assets, Go control-plane endpoints (/api/v1/control/*), and an unbuffered
// HTTP/SSE reverse proxy to the live Rust hyperion-core engine.
//
// Author: LIMITLESS (Barbu Mario-Mihael)
package webui

import (
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httputil"
	"net/url"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/limitless-mario/hyperion-forge/go/internal/client"
	"github.com/limitless-mario/hyperion-forge/go/internal/orchestrator"
	"github.com/limitless-mario/hyperion-forge/go/internal/report"
)

//go:embed static/*
var embeddedStaticFS embed.FS

const (
	strictUICSP       = "default-src 'self'; style-src 'self'; script-src 'self'"
	standaloneHTMLCSP = "default-src 'none'; style-src 'unsafe-inline'"
	maxProxyReqBytes  = 2 << 20  // 2 MiB max intercepted request body
	maxProxyRespBytes = 32 << 20 // 32 MiB max intercepted response body
)

// ControlStatus is the JSON response for GET /api/v1/control/status.
type ControlStatus struct {
	Status         string                        `json:"status"`
	Author         string                        `json:"author"`
	Platform       string                        `json:"platform"`
	ControlPlane   string                        `json:"control_plane"`
	Version        string                        `json:"version"`
	GoVersion      string                        `json:"go_version"`
	EngineURL      string                        `json:"engine_url"`
	EngineHealthy  bool                          `json:"engine_healthy"`
	Engine         *client.HealthResponse        `json:"engine,omitempty"`
	CachedShowcase *orchestrator.ShowcaseSummary `json:"cached_showcase,omitempty"`
}

// Server serves the embedded HYPERION-FORGE Web Studio, Go control-plane API,
// and unbuffered HTTP/SSE reverse proxy to hyperion-core.
type Server struct {
	engineURL    *url.URL
	orch         *orchestrator.Orchestrator
	proxy        *httputil.ReverseProxy
	apiClient    *http.Client
	streamClient *http.Client
	staticSubFS  fs.FS
	mux          *http.ServeMux

	reportGenMu sync.Mutex
}

// NewServer constructs a HYPERION-FORGE Studio Server backed by the given Orchestrator.
func NewServer(orch *orchestrator.Orchestrator) (*Server, error) {
	if orch == nil || orch.Client() == nil {
		return nil, errors.New("orchestrator with valid hyperion-core client is required")
	}

	parsedURL, err := url.Parse(orch.Client().BaseURL())
	if err != nil {
		return nil, fmt.Errorf("parse engine base URL: %w", err)
	}

	subFS, err := fs.Sub(embeddedStaticFS, "static")
	if err != nil {
		return nil, fmt.Errorf("mount embedded static assets: %w", err)
	}

	transport := &http.Transport{
		MaxIdleConns:        64,
		MaxIdleConnsPerHost: 64,
		IdleConnTimeout:     60 * time.Second,
	}

	proxy := httputil.NewSingleHostReverseProxy(parsedURL)
	proxy.Transport = transport
	proxy.FlushInterval = -1
	proxy.ErrorHandler = func(w http.ResponseWriter, _ *http.Request, proxyErr error) {
		if errors.Is(proxyErr, context.Canceled) {
			return
		}
		writeJSONError(w, http.StatusBadGateway, "proxy_error", fmt.Sprintf("hyperion-core proxy error: %v", proxyErr))
	}

	s := &Server{
		engineURL: parsedURL,
		orch:      orch,
		proxy:     proxy,
		apiClient: &http.Client{
			Timeout:   120 * time.Second,
			Transport: transport,
		},
		streamClient: &http.Client{
			Timeout:   0,
			Transport: transport.Clone(),
		},
		staticSubFS: subFS,
		mux:         http.NewServeMux(),
	}

	s.registerRoutes()
	return s, nil
}

// Handler returns the root http.Handler wrapped with strict security headers.
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		applyBaseSecurityHeaders(w)
		s.mux.ServeHTTP(w, r)
	})
}

func applyBaseSecurityHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Security-Policy", strictUICSP)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
}

func (s *Server) registerRoutes() {
	// Go control-plane endpoints
	s.mux.HandleFunc("GET /api/v1/control/status", s.handleControlStatus)
	s.mux.HandleFunc("GET /api/v1/control/report", s.handleControlReport)

	// Unbuffered SSE proxy
	s.mux.HandleFunc("GET /api/v1/stream", s.handleSSEProxy)

	// Cache-aware proxy routes for showcase, compare, decompile, and reset
	s.mux.HandleFunc("POST /api/v1/showcase", s.handleShowcaseProxy)
	s.mux.HandleFunc("POST /api/v1/fuzz/compare", s.handleCompareProxy)
	s.mux.HandleFunc("POST /api/v1/decompile/all", s.handleDecompileAllProxy)
	s.mux.HandleFunc("POST /api/v1/decompile/sample", s.handleDecompileSampleProxy)
	s.mux.HandleFunc("POST /api/v1/reset", s.handleResetProxy)

	// Transparent reverse proxy for all remaining /api/v1/* endpoints
	s.mux.Handle("/api/v1/", s.proxy)

	// Embedded Web Studio static assets
	fileServer := http.FileServer(http.FS(s.staticSubFS))
	s.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			writeJSONError(w, http.StatusNotFound, "not_found", "unknown API endpoint")
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed", "only GET and HEAD are supported for static assets")
			return
		}
		if r.URL.Path == "/" || r.URL.Path == "/index.html" {
			w.Header().Set("Cache-Control", "no-cache")
		}
		fileServer.ServeHTTP(w, r)
	})
}

func (s *Server) handleControlStatus(w http.ResponseWriter, r *http.Request) {
	healthCtx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	health, err := s.orch.Client().Health(healthCtx)
	cancel()

	healthy := err == nil && health != nil && strings.EqualFold(health.Status, "ok")
	if !healthy {
		health = nil
	}

	resp := ControlStatus{
		Status:         "ok",
		Author:         client.AuthorAttribution,
		Platform:       client.PlatformName,
		ControlPlane:   client.ControlPlaneName,
		Version:        client.Version,
		GoVersion:      runtime.Version(),
		EngineURL:      s.orch.Client().BaseURL(),
		EngineHealthy:  healthy,
		Engine:         health,
		CachedShowcase: s.orch.CachedSummary(),
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(resp)
}

func (s *Server) handleControlReport(w http.ResponseWriter, r *http.Request) {
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "html"
	}
	switch format {
	case "html", "md", "markdown", "json":
	default:
		writeJSONError(w, http.StatusBadRequest, "invalid_format", fmt.Sprintf("unsupported report format %q (expected html, md, or json)", format))
		return
	}

	refresh := r.URL.Query().Get("refresh") == "1" || strings.EqualFold(r.URL.Query().Get("refresh"), "true")
	bundle, err := s.ensureBundle(r.Context(), refresh)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, "report_generation_failed", fmt.Sprintf("generate showcase report: %v", err))
		return
	}

	disposition := "inline"
	if r.URL.Query().Get("download") == "1" || strings.EqualFold(r.URL.Query().Get("download"), "true") {
		disposition = "attachment"
	}

	w.Header().Set("Cache-Control", "no-store")
	switch format {
	case "html":
		out, err := report.RenderHTML(bundle)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "render_error", fmt.Sprintf("render HTML report: %v", err))
			return
		}
		w.Header().Set("Content-Security-Policy", standaloneHTMLCSP)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Disposition", disposition+`; filename="hyperion-forge-report.html"`)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, out)
	case "md", "markdown":
		out, err := report.RenderMarkdown(bundle)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "render_error", fmt.Sprintf("render Markdown report: %v", err))
			return
		}
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		w.Header().Set("Content-Disposition", disposition+`; filename="hyperion-forge-report.md"`)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, out)
	case "json":
		out, err := report.RenderJSON(bundle)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "render_error", fmt.Sprintf("render JSON report: %v", err))
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Disposition", disposition+`; filename="hyperion-forge-report.json"`)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(out)
	}
}

func (s *Server) ensureBundle(ctx context.Context, refresh bool) (*orchestrator.ForgeBundle, error) {
	if !refresh {
		if b := s.orch.CachedBundle(); b != nil && b.Showcase != nil {
			return b, nil
		}
	}

	s.reportGenMu.Lock()
	defer s.reportGenMu.Unlock()

	if !refresh {
		if b := s.orch.CachedBundle(); b != nil && b.Showcase != nil {
			return b, nil
		}
	}
	return s.orch.RunFullShowcase(ctx, client.DefaultSeed, client.DefaultBudget)
}

func (s *Server) handleSSEProxy(w http.ResponseWriter, r *http.Request) {
	upstreamURL := s.engineURL.ResolveReference(&url.URL{Path: "/api/v1/stream", RawQuery: r.URL.RawQuery})
	upReq, err := http.NewRequestWithContext(r.Context(), http.MethodGet, upstreamURL.String(), nil)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "sse_request_error", err.Error())
		return
	}
	upReq.Header.Set("Accept", "text/event-stream")
	upReq.Header.Set("Cache-Control", "no-cache")

	upResp, err := s.streamClient.Do(upReq)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return
		}
		writeJSONError(w, http.StatusBadGateway, "sse_upstream_error", fmt.Sprintf("connect hyperion-core stream: %v", err))
		return
	}
	defer upResp.Body.Close()

	if upResp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(io.LimitReader(upResp.Body, 8192))
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(upResp.StatusCode)
		_, _ = w.Write(raw)
		return
	}

	flusher, hasFlusher := w.(http.Flusher)
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	if hasFlusher {
		flusher.Flush()
	}

	buf := make([]byte, 4096)
	for {
		n, readErr := upResp.Body.Read(buf)
		if n > 0 {
			if _, writeErr := w.Write(buf[:n]); writeErr != nil {
				return
			}
			if hasFlusher {
				flusher.Flush()
			}
		}
		if readErr != nil {
			return
		}
	}
}

func (s *Server) handleShowcaseProxy(w http.ResponseWriter, r *http.Request) {
	s.proxyAndInspectJSON(w, r, "/api/v1/showcase", func(raw []byte) {
		var showcase client.ShowcaseReport
		if err := json.Unmarshal(raw, &showcase); err == nil {
			s.orch.RecordShowcase(&showcase)
		}
	})
}

func (s *Server) handleCompareProxy(w http.ResponseWriter, r *http.Request) {
	s.proxyAndInspectJSON(w, r, "/api/v1/fuzz/compare", func(raw []byte) {
		var cmp client.FuzzCompareResponse
		if err := json.Unmarshal(raw, &cmp); err == nil {
			s.orch.RecordCompare(&cmp)
		}
	})
}

func (s *Server) handleDecompileAllProxy(w http.ResponseWriter, r *http.Request) {
	s.proxyAndInspectJSON(w, r, "/api/v1/decompile/all", func(raw []byte) {
		var dec client.DecompileAllResponse
		if err := json.Unmarshal(raw, &dec); err == nil {
			s.orch.RecordDecompileAll(&dec)
		}
	})
}

func (s *Server) handleDecompileSampleProxy(w http.ResponseWriter, r *http.Request) {
	s.proxyAndInspectJSON(w, r, "/api/v1/decompile/sample", func(raw []byte) {
		var item client.DecompileItemResponse
		if err := json.Unmarshal(raw, &item); err == nil {
			s.orch.RecordDecompileItem(&item)
		}
	})
}

func (s *Server) handleResetProxy(w http.ResponseWriter, r *http.Request) {
	s.proxyAndInspectJSON(w, r, "/api/v1/reset", func(_ []byte) {
		s.orch.ClearCache()
	})
}

func (s *Server) proxyAndInspectJSON(w http.ResponseWriter, r *http.Request, targetPath string, onSuccess func(raw []byte)) {
	reqBody, err := io.ReadAll(io.LimitReader(r.Body, maxProxyReqBytes+1))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "read_error", fmt.Sprintf("read request body: %v", err))
		return
	}
	if len(reqBody) > maxProxyReqBytes {
		writeJSONError(w, http.StatusRequestEntityTooLarge, "body_too_large", "request body exceeds safety limit")
		return
	}

	upstreamURL := s.engineURL.ResolveReference(&url.URL{Path: targetPath, RawQuery: r.URL.RawQuery})
	upReq, err := http.NewRequestWithContext(r.Context(), r.Method, upstreamURL.String(), bytes.NewReader(reqBody))
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "proxy_build_error", err.Error())
		return
	}
	if ct := r.Header.Get("Content-Type"); ct != "" {
		upReq.Header.Set("Content-Type", ct)
	} else if len(reqBody) > 0 {
		upReq.Header.Set("Content-Type", "application/json")
	}
	upReq.Header.Set("Accept", "application/json")

	upResp, err := s.apiClient.Do(upReq)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, "proxy_error", fmt.Sprintf("hyperion-core request failed: %v", err))
		return
	}
	defer upResp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(upResp.Body, maxProxyRespBytes+1))
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, "proxy_read_error", fmt.Sprintf("read hyperion-core response: %v", err))
		return
	}
	if len(respBody) > maxProxyRespBytes {
		writeJSONError(w, http.StatusBadGateway, "proxy_overflow", "hyperion-core response exceeded safety limit")
		return
	}

	if upResp.StatusCode >= 200 && upResp.StatusCode < 300 && onSuccess != nil {
		onSuccess(respBody)
	}

	if ct := upResp.Header.Get("Content-Type"); ct != "" {
		w.Header().Set("Content-Type", ct)
	} else {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(upResp.StatusCode)
	_, _ = w.Write(respBody)
}

func writeJSONError(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(client.APIErrorBody{
		Error:   code,
		Message: msg,
	})
}
