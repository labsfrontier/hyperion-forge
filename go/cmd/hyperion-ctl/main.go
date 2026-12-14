// Command hyperion-ctl is the zero-dependency pure-Go orchestrator, Rust IPC
// supervisor, concurrent decompilation stress engine, executive report
// generator, and embedded "HYPERION-FORGE" Dark-Ops Web Studio server.
//
// Author: LIMITLESS (Barbu Mario-Mihael)
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/limitless-mario/hyperion-forge/go/internal/client"
	"github.com/limitless-mario/hyperion-forge/go/internal/orchestrator"
	"github.com/limitless-mario/hyperion-forge/go/internal/report"
	"github.com/limitless-mario/hyperion-forge/go/internal/webui"
)

const studioListenPrefix = "HYPERION_STUDIO_LISTEN="

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}

	switch args[0] {
	case "showcase":
		return runShowcase(ctx, args[1:], stdout, stderr)
	case "serve":
		return runServe(ctx, args[1:], stdout, stderr)
	case "verify":
		return runVerify(ctx, args[1:], stdout, stderr)
	case "version", "--version", "-v":
		return runVersion(args[1:], stdout, stderr)
	case "help", "-h", "--help":
		printUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "hyperion-ctl: unknown subcommand %q\n\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintf(w, `%s // %s %s
Author: %s

Usage:
  hyperion-ctl <command> [flags]

Commands:
  showcase   Run 4-target comparative QA fuzzing + 5-sample 3-frontend decompilation + vault verification
             Flags: [--engine-bin <path>] [--engine-url <url>] [--seed 2026] [--budget 4000]
                    [--stress] [--stress-workers 8] [--stress-requests 10]
                    [--json] [--report-html <path>] [--report-md <path>]

  serve      Launch the embedded HYPERION-FORGE Dark-Ops Web Studio & reverse proxy
             Flags: [--bind 127.0.0.1:8999] [--engine-bin <path>] [--engine-url <url>]

  verify     Independently verify the BLAKE3 Merkle Tree & Ed25519 Signed Tree Head audit vault
             Flags: [--engine-url <url>] [--engine-bin <path>] [--json]

  version    Print hyperion-ctl version, Go runtime, and attribution
             Flags: [--json]
`, client.PlatformName, client.ControlPlaneName, client.Version, client.AuthorAttribution)
}

func connectOrStartEngine(ctx context.Context, engineURL, engineBin string) (*client.Client, func(), error) {
	if trimmedURL := strings.TrimSpace(engineURL); trimmedURL != "" {
		cli, err := client.NewClient(trimmedURL)
		if err != nil {
			return nil, func() {}, err
		}
		return cli, func() {}, nil
	}

	managed, err := client.StartManagedEngine(ctx, engineBin)
	if err != nil {
		return nil, func() {}, err
	}
	cleanup := func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = managed.Stop(stopCtx)
	}
	return managed.Client(), cleanup, nil
}

func runShowcase(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("showcase", flag.ContinueOnError)
	fs.SetOutput(stderr)

	engineBin := fs.String("engine-bin", "", "Path to Rust hyperion-core binary (defaults to auto-discovery)")
	engineURL := fs.String("engine-url", "", "Connect to an already-running hyperion-core base URL instead of spawning one")
	seed := fs.Uint64("seed", client.DefaultSeed, "Deterministic PRNG seed for comparative QA fuzzing")
	budget := fs.Int("budget", client.DefaultBudget, "Execution budget per target and mode")
	stress := fs.Bool("stress", false, "Run concurrent Go->Rust universal decompilation stress benchmark")
	stressWorkers := fs.Int("stress-workers", orchestrator.DefaultStressWorkers, "Concurrent worker goroutines when --stress is enabled")
	stressRequests := fs.Int("stress-requests", orchestrator.DefaultStressRequestsPerWorker, "Decompilation requests per worker when --stress is enabled")
	asJSON := fs.Bool("json", false, "Emit structured JSON report instead of ASCII executive report")
	reportHTML := fs.String("report-html", "", "Write standalone dark-ops HTML executive report to file path")
	reportMD := fs.String("report-md", "", "Write GFM Markdown executive report to file path")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *budget <= 0 {
		fmt.Fprintf(stderr, "hyperion-ctl showcase: --budget must be > 0, got %d\n", *budget)
		return 2
	}

	cli, cleanup, err := connectOrStartEngine(ctx, *engineURL, *engineBin)
	if err != nil {
		fmt.Fprintf(stderr, "hyperion-ctl showcase: engine startup failed: %v\n", err)
		return 1
	}
	defer cleanup()

	orch, err := orchestrator.New(cli)
	if err != nil {
		fmt.Fprintf(stderr, "hyperion-ctl showcase: %v\n", err)
		return 1
	}

	bundle, err := orch.RunFullShowcase(ctx, *seed, *budget)
	if err != nil {
		fmt.Fprintf(stderr, "hyperion-ctl showcase: %v\n", err)
		return 1
	}

	if *stress {
		stressRes, err := orch.RunDecompileStress(ctx, *stressWorkers, *stressRequests)
		if err != nil {
			fmt.Fprintf(stderr, "hyperion-ctl showcase: decompile stress failed: %v\n", err)
			return 1
		}
		orch.AttachStress(bundle, stressRes)
		if !stressRes.AllEquivalent || !stressRes.AllZeroGoto {
			fmt.Fprintf(stderr, "hyperion-ctl showcase: stress invariants failed (ok=%d/%d equiv=%d zero_goto=%d err=%s)\n",
				stressRes.SucceededRequests, stressRes.TotalRequests, stressRes.EquivalencePassedCount, stressRes.ZeroGotoCount, stressRes.FirstError)
			return 1
		}
		if vaultAfter, vErr := cli.VerifyVault(ctx); vErr == nil && vaultAfter.Valid {
			bundle.VaultCheck = vaultAfter
		}
	}

	if path := strings.TrimSpace(*reportHTML); path != "" {
		htmlOut, err := report.RenderHTML(bundle)
		if err != nil {
			fmt.Fprintf(stderr, "hyperion-ctl showcase: render HTML report: %v\n", err)
			return 1
		}
		if err := writeArtifactFile(path, []byte(htmlOut)); err != nil {
			fmt.Fprintf(stderr, "hyperion-ctl showcase: write HTML report: %v\n", err)
			return 1
		}
		fmt.Fprintf(stderr, "Wrote standalone HTML report to %s\n", path)
	}

	if path := strings.TrimSpace(*reportMD); path != "" {
		mdOut, err := report.RenderMarkdown(bundle)
		if err != nil {
			fmt.Fprintf(stderr, "hyperion-ctl showcase: render Markdown report: %v\n", err)
			return 1
		}
		if err := writeArtifactFile(path, []byte(mdOut)); err != nil {
			fmt.Fprintf(stderr, "hyperion-ctl showcase: write Markdown report: %v\n", err)
			return 1
		}
		fmt.Fprintf(stderr, "Wrote GFM Markdown report to %s\n", path)
	}

	if *asJSON {
		raw, err := report.RenderJSON(bundle)
		if err != nil {
			fmt.Fprintf(stderr, "hyperion-ctl showcase: render JSON report: %v\n", err)
			return 1
		}
		_, _ = stdout.Write(raw)
		return 0
	}

	asciiOut, err := report.RenderASCII(bundle)
	if err != nil {
		fmt.Fprintf(stderr, "hyperion-ctl showcase: render ASCII report: %v\n", err)
		return 1
	}
	_, _ = io.WriteString(stdout, asciiOut)
	return 0
}

func runServe(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)

	bindAddr := fs.String("bind", "127.0.0.1:8999", "TCP listen address for the HYPERION-FORGE Web Studio")
	engineBin := fs.String("engine-bin", "", "Path to Rust hyperion-core binary (defaults to auto-discovery)")
	engineURL := fs.String("engine-url", "", "External hyperion-core base URL (disables child process supervision)")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	cli, cleanup, err := connectOrStartEngine(ctx, *engineURL, *engineBin)
	if err != nil {
		fmt.Fprintf(stderr, "hyperion-ctl serve: engine startup failed: %v\n", err)
		return 1
	}
	defer cleanup()

	orch, err := orchestrator.New(cli)
	if err != nil {
		fmt.Fprintf(stderr, "hyperion-ctl serve: %v\n", err)
		return 1
	}

	studio, err := webui.NewServer(orch)
	if err != nil {
		fmt.Fprintf(stderr, "hyperion-ctl serve: %v\n", err)
		return 1
	}

	ln, err := net.Listen("tcp", *bindAddr)
	if err != nil {
		fmt.Fprintf(stderr, "hyperion-ctl serve: listen %q failed: %v\n", *bindAddr, err)
		return 1
	}
	defer ln.Close()

	studioURL := "http://" + ln.Addr().String()
	fmt.Fprintf(stderr, "%s%s\n", studioListenPrefix, studioURL)
	fmt.Fprintf(stdout, "%s Web Studio listening on %s (engine: %s | author: %s)\n",
		client.PlatformName, studioURL, cli.BaseURL(), client.AuthorAttribution)

	httpSrv := &http.Server{
		Handler:           studio.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	serveErrCh := make(chan error, 1)
	go func() {
		err := httpSrv.Serve(ln)
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			serveErrCh <- err
			return
		}
		serveErrCh <- nil
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutCtx)
		if err := <-serveErrCh; err != nil {
			fmt.Fprintf(stderr, "hyperion-ctl serve: shutdown error: %v\n", err)
			return 1
		}
		return 0
	case err := <-serveErrCh:
		if err != nil {
			fmt.Fprintf(stderr, "hyperion-ctl serve: server error: %v\n", err)
			return 1
		}
		return 0
	}
}

func runVerify(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(stderr)

	engineURL := fs.String("engine-url", "", "Running hyperion-core base URL to verify")
	engineBin := fs.String("engine-bin", "", "Path to hyperion-core binary if --engine-url is not set")
	asJSON := fs.Bool("json", false, "Emit verification report as JSON")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	cli, cleanup, err := connectOrStartEngine(ctx, *engineURL, *engineBin)
	if err != nil {
		fmt.Fprintf(stderr, "hyperion-ctl verify: %v\n", err)
		return 1
	}
	defer cleanup()

	vault, err := cli.VerifyVault(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "hyperion-ctl verify: %v\n", err)
		return 1
	}

	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(vault)
	} else {
		status := "VERIFIED"
		if !vault.Valid {
			status = "INVALID"
		}
		fmt.Fprintf(stdout, "%s Audit Vault Verification: %s\n", client.PlatformName, status)
		fmt.Fprintf(stdout, "  Author:            %s\n", client.AuthorAttribution)
		fmt.Fprintf(stdout, "  Engine URL:        %s\n", cli.BaseURL())
		fmt.Fprintf(stdout, "  Tree Size:         %d (%d inclusion proofs verified)\n", vault.TreeSize, vault.VerifiedLeaves)
		fmt.Fprintf(stdout, "  Signature Valid:   %v\n", vault.SignatureValid)
		fmt.Fprintf(stdout, "  Root Match:        %v\n", vault.RootRecomputedMatch)
		fmt.Fprintf(stdout, "  Inclusion Proofs:  %v\n", vault.AllInclusionProofsValid)
		fmt.Fprintf(stdout, "  Consistency Proof: %v\n", vault.ConsistencyProofValid)
		fmt.Fprintf(stdout, "  BLAKE3 Root:       %s\n", vault.RootHashHex)
		fmt.Fprintf(stdout, "  Ed25519 PubKey:    %s\n", vault.PublicKeyHex)
		if len(vault.Errors) > 0 {
			fmt.Fprintf(stdout, "  Errors:            %s\n", strings.Join(vault.Errors, "; "))
		}
	}

	if !vault.Valid {
		return 1
	}
	return 0
}

func runVersion(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("version", flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "Emit version metadata as JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	if *asJSON {
		payload := map[string]string{
			"name":       client.ControlPlaneName,
			"platform":   client.PlatformName,
			"version":    client.Version,
			"author":     client.AuthorAttribution,
			"go_version": runtime.Version(),
			"os_arch":    runtime.GOOS + "/" + runtime.GOARCH,
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(payload)
		return 0
	}

	fmt.Fprintf(stdout, "%s %s (%s) — Author: %s — %s (%s/%s)\n",
		client.ControlPlaneName, client.Version, client.PlatformName,
		client.AuthorAttribution, runtime.Version(), runtime.GOOS, runtime.GOARCH)
	return 0
}

func writeArtifactFile(path string, data []byte) error {
	clean := filepath.Clean(path)
	dir := filepath.Dir(clean)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("create output directory %q: %w", dir, err)
		}
	}
	if err := os.WriteFile(clean, data, 0o644); err != nil {
		return fmt.Errorf("write %q: %w", clean, err)
	}
	return nil
}
