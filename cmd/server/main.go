package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	_ "time/tzdata"

	"data-security-assessor/internal/agent"
	"data-security-assessor/internal/api"
	"data-security-assessor/internal/assess"
	"data-security-assessor/internal/asset"
	"data-security-assessor/internal/builtin"
	"data-security-assessor/internal/llmprov"
	"data-security-assessor/internal/mcpdatabase"
	"data-security-assessor/internal/mcphost"
	"data-security-assessor/internal/mcpmanager"
	"data-security-assessor/internal/mcpsystem"
	"data-security-assessor/internal/report"
	"data-security-assessor/internal/retrieval"
	"data-security-assessor/internal/skills"
	"data-security-assessor/internal/store"
)

func envOr(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func main() {
	var (
		port        = flag.String("port", envOr("PORT", "8092"), "HTTP listen port")
		dataDir     = flag.String("data", envOr("DATA_DIR", "./data"), "data directory")
		skillsDir   = flag.String("skills", envOr("SKILLS_DIR", "./skills"), "built-in skills directory")
		healthcheck = flag.Bool("healthcheck", false, "check local health endpoint and exit")
		mcpMode     = flag.String("mcp", "", "run built-in stdio MCP server: database")
	)
	flag.Parse()

	if *healthcheck {
		client := &http.Client{Timeout: 3 * time.Second}
		resp, err := client.Get(fmt.Sprintf("http://127.0.0.1:%s/api/health", *port))
		if err != nil || resp.StatusCode != http.StatusOK {
			os.Exit(1)
		}
		resp.Body.Close()
		os.Exit(0)
	}

	if mode := strings.ToLower(strings.TrimSpace(*mcpMode)); mode != "" {
		switch mode {
		case "database":
			if err := mcpdatabase.RunStdio(context.Background(), *dataDir); err != nil {
				log.Fatalf("database mcp server failed: %v", err)
			}
			return
		case "system":
			if err := mcpsystem.RunStdio(context.Background(), *dataDir); err != nil {
				log.Fatalf("system mcp server failed: %v", err)
			}
			return
		case "host":
			if err := mcphost.RunStdio(context.Background(), *dataDir); err != nil {
				log.Fatalf("host mcp server failed: %v", err)
			}
			return
		default:
			log.Fatalf("unsupported built-in MCP server: %s", mode)
		}
	}

	if err := run(*port, *dataDir, *skillsDir); err != nil {
		log.Fatalf("startup failed: %v", err)
	}
}

func run(port, dataDir, skillsDir string) error {
	absData, absErr := filepath.Abs(dataDir)
	if absErr == nil {
		dataDir = absData
	}
	st, err := store.New(dataDir)
	if err != nil {
		return fmt.Errorf("init store: %w", err)
	}
	if err := builtin.Seed(st); err != nil {
		log.Printf("error: seed builtin standards: %v", err)
		return fmt.Errorf("seed builtin standards: %w", err)
	}
	log.Printf("builtin standards seeded")
	if err := report.SeedTemplates(st); err != nil {
		log.Printf("error: seed report templates: %v", err)
		return fmt.Errorf("seed report templates: %w", err)
	}
	log.Printf("report templates seeded")
	reportSvc := report.NewService(st)
	lm, err := llmprov.New(st)
	if err != nil {
		return fmt.Errorf("init llm manager: %w", err)
	}
	retr := retrieval.New(st)
	assetSvc := asset.New(st, retr)
	as := assess.New(st, retr, lm)
	sk, err := skills.New(skillsDir, st.UserSkillsDir())
	if err != nil {
		return fmt.Errorf("init skills: %w", err)
	}
	mc := mcpmanager.New(st)
	if exe, exeErr := os.Executable(); exeErr == nil {
		if seedErr := mcpmanager.EnsureBuiltinDatabaseServer(st, exe, dataDir); seedErr != nil {
			log.Printf("warning: seed builtin database mcp: %v", seedErr)
		}
	}
	initCtx, initCancel := context.WithTimeout(context.Background(), 40*time.Second)
	if err := mc.Reload(initCtx); err != nil {
		log.Printf("warning: load MCP servers: %v", err)
	}
	initCancel()
	ag := agent.New(st, retr, lm, as, sk, mc, reportSvc, assetSvc)
	srv := api.New(st, lm, retr, as, sk, mc, ag, reportSvc, assetSvc)

	httpSrv := &http.Server{
		Addr:              ":" + port,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdownCtx)
		ag.ResetSessions()
		mc.Close()
	}()

	if pc, err := lm.Active(); err == nil {
		log.Printf("zhijian-assessor listening on :%s (provider=%s model=%s data=%s)", port, pc.Name, pc.Model, dataDir)
	} else {
		log.Printf("zhijian-assessor listening on :%s (no model configured yet; open /#/settings) data=%s", port, dataDir)
	}
	if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
