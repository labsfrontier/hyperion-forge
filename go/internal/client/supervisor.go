package client

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	listenAnnouncementPrefix = "HYPERION_FORGE_LISTEN="
	defaultStartupTimeout    = 15 * time.Second
	defaultShutdownTimeout   = 5 * time.Second
	maxStderrTailBytes       = 16 * 1024
)

// lockedTailBuffer retains the most recent N bytes written to it safely across goroutines.
type lockedTailBuffer struct {
	mu  sync.Mutex
	max int
	buf []byte
}

func newLockedTailBuffer(maxBytes int) *lockedTailBuffer {
	if maxBytes <= 0 {
		maxBytes = maxStderrTailBytes
	}
	return &lockedTailBuffer{max: maxBytes}
}

func (b *lockedTailBuffer) AppendLine(line string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.buf = append(b.buf, line...)
	b.buf = append(b.buf, '\n')
	if len(b.buf) > b.max {
		excess := len(b.buf) - b.max
		copy(b.buf, b.buf[excess:])
		b.buf = b.buf[:b.max]
	}
}

func (b *lockedTailBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return strings.TrimSpace(string(b.buf))
}

// DiscoverEngineBinary locates the Rust hyperion-core binary using explicit override,
// HYPERION_CORE_BIN environment variable, common repository release/debug paths, or PATH.
func DiscoverEngineBinary(overridePath string) (string, error) {
	if trimmed := strings.TrimSpace(overridePath); trimmed != "" {
		abs, err := resolveExecutableFile(trimmed)
		if err != nil {
			return "", fmt.Errorf("explicit engine binary %q: %w", trimmed, err)
		}
		return abs, nil
	}

	if envPath := strings.TrimSpace(os.Getenv("HYPERION_CORE_BIN")); envPath != "" {
		abs, err := resolveWithAncestorFallback(envPath)
		if err != nil {
			return "", fmt.Errorf("HYPERION_CORE_BIN=%q: %w", envPath, err)
		}
		return abs, nil
	}

	candidates := buildDiscoveryCandidates()
	for _, cand := range candidates {
		if abs, err := resolveExecutableFile(cand); err == nil {
			return abs, nil
		}
	}

	if pathBin, err := exec.LookPath("hyperion-core"); err == nil {
		if abs, absErr := resolveExecutableFile(pathBin); absErr == nil {
			return abs, nil
		}
		return pathBin, nil
	}

	return "", errors.New("hyperion-core binary not found; set HYPERION_CORE_BIN, pass --engine-bin, or build rust/target/release/hyperion-core")
}

func buildDiscoveryCandidates() []string {
	relPaths := []string{
		filepath.Join("rust", "target", "release", "hyperion-core"),
		filepath.Join("rust", "target", "debug", "hyperion-core"),
		filepath.Join("..", "rust", "target", "release", "hyperion-core"),
		filepath.Join("..", "rust", "target", "debug", "hyperion-core"),
		filepath.Join("hyperion-forge", "rust", "target", "release", "hyperion-core"),
		filepath.Join("hyperion-forge", "rust", "target", "debug", "hyperion-core"),
	}

	var roots []string
	if cwd, err := os.Getwd(); err == nil && cwd != "" {
		cur := cwd
		for depth := 0; depth < 5; depth++ {
			roots = append(roots, cur)
			parent := filepath.Dir(cur)
			if parent == cur {
				break
			}
			cur = parent
		}
	}
	if exePath, err := os.Executable(); err == nil && exePath != "" {
		exeDir := filepath.Dir(exePath)
		roots = append(roots, exeDir, filepath.Dir(exeDir), filepath.Dir(filepath.Dir(exeDir)))
	}

	seen := make(map[string]struct{}, len(roots)*len(relPaths))
	var out []string
	for _, root := range roots {
		for _, rel := range relPaths {
			full := filepath.Clean(filepath.Join(root, rel))
			if _, ok := seen[full]; ok {
				continue
			}
			seen[full] = struct{}{}
			out = append(out, full)
		}
	}
	return out
}

func resolveWithAncestorFallback(path string) (string, error) {
	abs, firstErr := resolveExecutableFile(path)
	if firstErr == nil || filepath.IsAbs(path) {
		return abs, firstErr
	}
	cwd, err := os.Getwd()
	if err != nil || cwd == "" {
		return "", firstErr
	}
	cur := cwd
	for depth := 0; depth < 6; depth++ {
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
		candidate := filepath.Clean(filepath.Join(cur, path))
		if resolved, err := resolveExecutableFile(candidate); err == nil {
			return resolved, nil
		}
	}
	return "", firstErr
}

func resolveExecutableFile(path string) (string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if info.IsDir() {
		return "", errors.New("path is a directory")
	}
	if info.Mode()&0o111 == 0 {
		return "", errors.New("file is not executable")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return filepath.Clean(path), nil
	}
	return abs, nil
}

// ManagedEngine supervises a child hyperion-core HTTP/SSE daemon process.
type ManagedEngine struct {
	binaryPath string
	listenAddr string
	baseURL    string
	client     *Client

	cmd        *exec.Cmd
	stderrTail *lockedTailBuffer
	doneCh     chan error
	ioWG       sync.WaitGroup

	stopOnce sync.Once
	stopErr  error
}

// StartManagedEngine spawns `hyperion-core serve --bind 127.0.0.1:0`, parses
// `HYPERION_FORGE_LISTEN=<addr>` from stderr, and gates readiness on GET /api/v1/health.
func StartManagedEngine(ctx context.Context, binaryPath string) (*ManagedEngine, error) {
	resolvedBin, err := DiscoverEngineBinary(binaryPath)
	if err != nil {
		return nil, err
	}

	startupCtx := ctx
	var cancel context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		startupCtx, cancel = context.WithTimeout(ctx, defaultStartupTimeout)
		defer cancel()
	}

	cmd := exec.Command(resolvedBin, "serve", "--bind", "127.0.0.1:0")
	cmd.Stdin = nil

	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("create hyperion-core stdout pipe: %w", err)
	}
	stderrPipe, err := cmd.StderrPipe()
	if err != nil {
		return nil, fmt.Errorf("create hyperion-core stderr pipe: %w", err)
	}

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start hyperion-core (%s): %w", resolvedBin, err)
	}

	m := &ManagedEngine{
		binaryPath: resolvedBin,
		cmd:        cmd,
		stderrTail: newLockedTailBuffer(maxStderrTailBytes),
		doneCh:     make(chan error, 1),
	}

	addrCh := make(chan string, 1)

	m.ioWG.Add(2)
	go func() {
		defer m.ioWG.Done()
		_, _ = io.Copy(io.Discard, stdoutPipe)
	}()

	go func() {
		defer m.ioWG.Done()
		scanner := bufio.NewScanner(stderrPipe)
		scanner.Buffer(make([]byte, 0, 16*1024), 256*1024)
		sentAddr := false
		for scanner.Scan() {
			line := scanner.Text()
			m.stderrTail.AppendLine(line)
			if !sentAddr {
				if addr, ok := parseListenAnnouncement(line); ok {
					sentAddr = true
					addrCh <- addr
				}
			}
		}
	}()

	go func() {
		waitErr := cmd.Wait()
		m.ioWG.Wait()
		m.doneCh <- waitErr
		close(m.doneCh)
	}()

	var listenAddr string
	select {
	case addr := <-addrCh:
		listenAddr = addr
	case exitErr := <-m.doneCh:
		return nil, fmt.Errorf("hyperion-core exited before announcing listen address (%v): %s", exitErr, m.stderrTail.String())
	case <-startupCtx.Done():
		_ = m.Stop(context.Background())
		return nil, fmt.Errorf("timed out waiting for %s from hyperion-core (%w): %s", listenAnnouncementPrefix, startupCtx.Err(), m.stderrTail.String())
	}

	baseURL := normalizeListenURL(listenAddr)
	cli, err := NewClient(baseURL)
	if err != nil {
		_ = m.Stop(context.Background())
		return nil, fmt.Errorf("create client for %q: %w", baseURL, err)
	}

	m.listenAddr = listenAddr
	m.baseURL = baseURL
	m.client = cli

	if err := m.waitForHealthy(startupCtx); err != nil {
		_ = m.Stop(context.Background())
		return nil, fmt.Errorf("hyperion-core failed health gate at %s (%w): %s", baseURL, err, m.stderrTail.String())
	}

	return m, nil
}

func parseListenAnnouncement(line string) (string, bool) {
	idx := strings.Index(line, listenAnnouncementPrefix)
	if idx < 0 {
		return "", false
	}
	raw := strings.TrimSpace(line[idx+len(listenAnnouncementPrefix):])
	if raw == "" {
		return "", false
	}
	// Strip any trailing whitespace-delimited tokens if present.
	if sp := strings.IndexAny(raw, " \t\r\n"); sp >= 0 {
		raw = raw[:sp]
	}
	if raw == "" {
		return "", false
	}
	return raw, true
}

func normalizeListenURL(listenAddr string) string {
	trimmed := strings.TrimSpace(listenAddr)
	if strings.HasPrefix(trimmed, "http://") || strings.HasPrefix(trimmed, "https://") {
		return strings.TrimRight(trimmed, "/")
	}
	return "http://" + strings.TrimRight(trimmed, "/")
}

func (m *ManagedEngine) waitForHealthy(ctx context.Context) error {
	backoff := 20 * time.Millisecond
	const maxBackoff = 150 * time.Millisecond
	var lastErr error

	for {
		probeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		health, err := m.client.Health(probeCtx)
		cancel()
		if err == nil && health != nil && (health.Status == "" || strings.EqualFold(health.Status, "ok") || strings.EqualFold(health.Status, "healthy")) {
			return nil
		}
		if err != nil {
			lastErr = err
		} else {
			lastErr = fmt.Errorf("unexpected health status: %+v", health)
		}

		timer := time.NewTimer(backoff)
		select {
		case exitErr, ok := <-m.doneCh:
			timer.Stop()
			if !ok {
				return errors.New("hyperion-core process already terminated")
			}
			return fmt.Errorf("hyperion-core terminated during health gate: %v", exitErr)
		case <-ctx.Done():
			timer.Stop()
			if lastErr != nil {
				return fmt.Errorf("%w (last health error: %v)", ctx.Err(), lastErr)
			}
			return ctx.Err()
		case <-timer.C:
		}
		if backoff < maxBackoff {
			backoff *= 2
			if backoff > maxBackoff {
				backoff = maxBackoff
			}
		}
	}
}

// BinaryPath returns the resolved path to the spawned hyperion-core binary.
func (m *ManagedEngine) BinaryPath() string {
	return m.binaryPath
}

// ListenAddr returns the host:port announced by hyperion-core.
func (m *ManagedEngine) ListenAddr() string {
	return m.listenAddr
}

// BaseURL returns the HTTP base URL for the managed hyperion-core engine.
func (m *ManagedEngine) BaseURL() string {
	return m.baseURL
}

// Client returns the typed HTTP/SSE client bound to the managed engine.
func (m *ManagedEngine) Client() *Client {
	return m.client
}

// StderrTail returns the trailing stderr output captured from hyperion-core.
func (m *ManagedEngine) StderrTail() string {
	if m.stderrTail == nil {
		return ""
	}
	return m.stderrTail.String()
}

// Stop gracefully shuts down the managed hyperion-core child process via SIGTERM,
// escalating to SIGKILL if it does not exit within the shutdown deadline.
// Stop is idempotent and guarantees the child process is reaped (zero zombies).
func (m *ManagedEngine) Stop(ctx context.Context) error {
	if m == nil {
		return nil
	}
	m.stopOnce.Do(func() {
		if m.cmd == nil || m.cmd.Process == nil {
			return
		}

		// Already exited?
		select {
		case err, ok := <-m.doneCh:
			if ok && !isExpectedShutdownError(err) {
				m.stopErr = err
			}
			return
		default:
		}

		shutdownCtx := ctx
		var cancel context.CancelFunc
		if shutdownCtx == nil {
			shutdownCtx = context.Background()
		}
		if _, hasDeadline := shutdownCtx.Deadline(); !hasDeadline {
			shutdownCtx, cancel = context.WithTimeout(shutdownCtx, defaultShutdownTimeout)
			defer cancel()
		}

		if sigErr := m.cmd.Process.Signal(syscall.SIGTERM); sigErr != nil && !errors.Is(sigErr, os.ErrProcessDone) {
			_ = m.cmd.Process.Kill()
		}

		select {
		case err, ok := <-m.doneCh:
			if ok && !isExpectedShutdownError(err) {
				m.stopErr = err
			}
			return
		case <-shutdownCtx.Done():
			_ = m.cmd.Process.Kill()
			err, ok := <-m.doneCh
			if ok && !isExpectedShutdownError(err) {
				m.stopErr = err
			}
		}
	})
	return m.stopErr
}

func isExpectedShutdownError(err error) bool {
	if err == nil {
		return true
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		if status, ok := exitErr.Sys().(syscall.WaitStatus); ok {
			if status.Signaled() {
				sig := status.Signal()
				return sig == syscall.SIGTERM || sig == syscall.SIGKILL || sig == syscall.SIGINT
			}
		}
	}
	// Some shells/wrappers exit cleanly or with non-zero on signal.
	return bytes.Contains([]byte(err.Error()), []byte("signal: terminated")) ||
		bytes.Contains([]byte(err.Error()), []byte("signal: killed"))
}
