// headscale-sts is a small security token service (STS) that federates
// workload identities into headscale preauth keys: a workload (e.g. a GitHub
// Actions job) presents the OIDC token issued by its platform, headscale-sts
// verifies it against the configured trusted issuers and claim rules, and
// responds with a freshly minted (typically single-use, short-lived, tagged)
// headscale preauth key.
package main

import (
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"runtime/debug"
	"time"
)

// version is stamped at build time with -ldflags "-X main.version=..." (the
// release builds do this); for binaries built from a module version without
// it, e.g. via `go install ...@v1.2.3`, the version embedded in the build
// info is used instead.
var version = "dev"

func buildVersion() string {
	if version != "dev" {
		return version
	}
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return info.Main.Version
	}
	return version
}

func main() {
	setupLogging()

	configPath := flag.String("config", "/etc/headscale-sts/config.yaml", "path to the configuration file")
	checkConfig := flag.Bool("check-config", false, "validate the configuration without reading the client secret and exit")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println(buildVersion())
		os.Exit(0)
	}
	if *checkConfig {
		if _, err := parseConfigFile(*configPath); err != nil {
			slog.Error("checking config", "error", err)
			os.Exit(1)
		}
		return
	}

	cfg, err := LoadConfig(*configPath)
	if err != nil {
		slog.Error("loading config", "error", err)
		os.Exit(1)
	}

	srv := NewServer(NewOIDCVerifier(cfg.Trusts), NewHeadscaleClient(cfg.Headscale))
	httpServer := &http.Server{
		Addr:              cfg.Listen,
		Handler:           srv,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
	}
	slog.Info("listening", "version", buildVersion(), "addr", cfg.Listen, "trusts", len(cfg.Trusts))
	err = httpServer.ListenAndServe()
	slog.Error("serving", "error", err)
	os.Exit(1)
}

// setupLogging logs in logfmt style (key=value pairs), which quotes and
// escapes values such as claims from tokens, so that they cannot forge log
// entries.
func setupLogging() {
	opts := &slog.HandlerOptions{}
	// systemd sets $JOURNAL_STREAM when stderr goes to the journal, which
	// timestamps entries itself; drop the duplicate timestamps.
	if os.Getenv("JOURNAL_STREAM") != "" {
		opts.ReplaceAttr = func(groups []string, a slog.Attr) slog.Attr {
			if len(groups) == 0 && a.Key == slog.TimeKey {
				return slog.Attr{}
			}
			return a
		}
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, opts)))
}
