package config

import (
	"os"
	"strconv"
	"strings"
)

// Config holds runtime settings loaded from environment variables.
type Config struct {
	Port           string
	DatabaseURL    string
	AdminAPIKey    string
	AllowedOrigins []string
	SeedOnStartup  bool
	CacheSize      int
	CacheTTLSec    int
	MaxEvalDepth   int
	WebhookURL     string
	WebhookSecret  string
}

func Load() Config {
	port := envOr("ZPP_PORT", envOr("PORT", "8090"))
	return Config{
		Port:           port,
		DatabaseURL:    envOr("DATABASE_URL", "sqlite:///data/zpp.db"),
		AdminAPIKey:    strings.TrimSpace(os.Getenv("ZPP_ADMIN_KEY")),
		AllowedOrigins: splitCSV(os.Getenv("ZPP_ALLOWED_ORIGINS")),
		SeedOnStartup:  envBool("SEED_ON_STARTUP", true),
		CacheSize:      envInt("ZPP_CACHE_SIZE", 4096),
		CacheTTLSec:    envInt("ZPP_CACHE_TTL_SEC", 60),
		MaxEvalDepth:   envInt("ZPP_MAX_EVAL_DEPTH", 16),
		WebhookURL:     strings.TrimSpace(os.Getenv("ZPP_WEBHOOK_URL")),
		WebhookSecret:  strings.TrimSpace(os.Getenv("ZPP_WEBHOOK_SECRET")),
	}
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envInt(key string, fallback int) int {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback
	}
	v, err := strconv.Atoi(raw)
	if err != nil || v <= 0 {
		return fallback
	}
	return v
}

func envBool(key string, fallback bool) bool {
	raw := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	if raw == "" {
		return fallback
	}
	return raw == "1" || raw == "true" || raw == "yes"
}

func splitCSV(raw string) []string {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}
