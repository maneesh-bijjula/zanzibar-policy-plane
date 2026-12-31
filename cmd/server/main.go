package main

import (
	"context"
	"io/fs"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/maneesh-bijjula/zanzibar-policy-plane/internal/config"
	"github.com/maneesh-bijjula/zanzibar-policy-plane/internal/engine"
	"github.com/maneesh-bijjula/zanzibar-policy-plane/internal/server"
	"github.com/maneesh-bijjula/zanzibar-policy-plane/internal/store"
)

func main() {
	cfg := config.Load()
	ctx := context.Background()

	st, err := store.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		log.Fatalf("open store: %v", err)
	}
	defer func() { _ = st.Close() }()

	st.SetWebhookSecret(cfg.WebhookSecret)
	if cfg.SeedOnStartup {
		if err := st.SeedIfEmpty(ctx); err != nil {
			log.Fatalf("seed store: %v", err)
		}
	}

	eng := engine.New(st, cfg.MaxEvalDepth, cfg.CacheSize, cfg.CacheTTLSec)

	var webFS fs.FS
	for _, cand := range []string{"web/dist", "../web/dist", "/app/web/dist"} {
		if stat, err := os.Stat(cand); err == nil && stat.IsDir() {
			webFS = os.DirFS(cand)
			break
		}
	}

	srv := server.New(st, eng, webFS)
	srv.SetAuth(cfg.AdminAPIKey, cfg.AllowedOrigins)
	srv.SetWebhook(cfg.WebhookURL, cfg.WebhookSecret)
	srv.SetAccessLog(true)

	httpSrv := &http.Server{
		Addr:              ":" + cfg.Port,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		log.Printf("zanzibar-policy-plane v%s listening on :%s (db=%s)", server.Version, cfg.Port, st.Dialect())
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("server error: %v", err)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutdownCtx)
	log.Println("zanzibar-policy-plane stopped cleanly.")
}
