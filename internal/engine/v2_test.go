package engine_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/maneesh-bijjula/zanzibar-policy-plane/internal/caveat"
	"github.com/maneesh-bijjula/zanzibar-policy-plane/internal/engine"
	"github.com/maneesh-bijjula/zanzibar-policy-plane/internal/server"
)

func TestCaveatFailClosedAndContextCacheIsolation(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "v2.db")
	_, eng := openTestEnv(t, "sqlite://"+dbPath)
	ctx := context.Background()

	// 1. Missing context fails closed and surfaces exact caveat reason.
	rMissing, err := eng.Check(ctx, engine.CheckRequest{
		TenantID: "acme", Object: "doc:board-deck", Relation: "viewer", Subject: "user:dave", Explain: true,
	})
	if err != nil || rMissing.Allowed || rMissing.DenialReason == "" || rMissing.DenialReason == "no grant path found for doc:board-deck#viewer" {
		t.Fatalf("expected missing caveat context to DENY with caveat reason, got %+v err=%v", rMissing, err)
	}

	// 2. Partial context (MFA false or external IP) fails closed with CIDR detail.
	rBadIP, err := eng.Check(ctx, engine.CheckRequest{
		TenantID: "acme", Object: "doc:board-deck", Relation: "viewer", Subject: "user:dave",
		Context: map[string]any{"mfa_verified": true, "client_ip": "203.0.113.5", "clearance": 5},
	})
	if err != nil || rBadIP.Allowed || rBadIP.DenialReason == "" || rBadIP.DenialReason == "no grant path found for doc:board-deck#viewer" {
		t.Fatalf("expected external IP to fail CIDR caveat with reason, got %+v err=%v", rBadIP, err)
	}

	// 3. Valid context ALLOWS (and must NOT collide with cached DENY from different context!).
	goodCtx := map[string]any{"mfa_verified": true, "client_ip": "10.24.1.9", "clearance": 4}
	rAllow, err := eng.Check(ctx, engine.CheckRequest{
		TenantID: "acme", Object: "doc:board-deck", Relation: "viewer", Subject: "user:dave", Context: goodCtx, Explain: true,
	})
	if err != nil || !rAllow.Allowed || rAllow.Proof == nil {
		t.Fatalf("expected valid caveat context to ALLOW, got %+v err=%v", rAllow, err)
	}

	// 4. Same call without explain hits context-scoped cache.
	rAllow2, _ := eng.Check(ctx, engine.CheckRequest{
		TenantID: "acme", Object: "doc:board-deck", Relation: "viewer", Subject: "user:dave", Context: goodCtx,
	})
	rAllow3, _ := eng.Check(ctx, engine.CheckRequest{
		TenantID: "acme", Object: "doc:board-deck", Relation: "viewer", Subject: "user:dave", Context: goodCtx,
	})
	if !rAllow2.Allowed || !rAllow3.CacheHit {
		t.Fatalf("expected context-scoped cache hit, got r2=%+v r3=%+v", rAllow2, rAllow3)
	}

	// 5. Overnight hour-window predicate test.
	sp, err := caveat.Parse(`{"name":"night_shift","start_hour_utc":22,"end_hour_utc":6}`)
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := sp.Evaluate("night_shift", map[string]any{"hour_utc": 23}); !ok {
		t.Fatal("expected 23 UTC inside overnight 22..06 window")
	}
	if ok, _ := sp.Evaluate("night_shift", map[string]any{"hour_utc": 12}); ok {
		t.Fatal("expected 12 UTC outside overnight 22..06 window")
	}
}

func TestAdvisorAndVerifyConsistencyAPI(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "v2api.db")
	st, eng := openTestEnv(t, "sqlite://"+dbPath)
	srv := server.New(st, eng, nil)
	h := srv.Handler()

	// Health version check.
	hr := httptest.NewRecorder()
	h.ServeHTTP(hr, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	var hz map[string]any
	_ = json.Unmarshal(hr.Body.Bytes(), &hz)
	if hz["version"] != "2.0.0" {
		t.Fatalf("expected version 2.0.0, got %v", hz["version"])
	}

	// Least-privilege advisor finds cycle, shadowed exclusion, uncaveated dataset, and expiring grant.
	ar := httptest.NewRecorder()
	h.ServeHTTP(ar, httptest.NewRequest(http.MethodGet, "/api/advisor?tenant_id=acme", nil))
	if ar.Code != http.StatusOK {
		t.Fatalf("advisor HTTP %d: %s", ar.Code, ar.Body.String())
	}
	var report engine.AdvisorReport
	_ = json.Unmarshal(ar.Body.Bytes(), &report)
	cats := map[string]bool{}
	for _, f := range report.Findings {
		cats[f.Category] = true
	}
	for _, need := range []string{"cycle", "shadowed_exclusion", "uncaveated_sensitive", "expiring_grant"} {
		if !cats[need] {
			t.Fatalf("advisor missing expected finding category %q in %+v", need, report.Findings)
		}
	}

	// Live New-Enemy consistency probe.
	vr := httptest.NewRecorder()
	h.ServeHTTP(vr, httptest.NewRequest(http.MethodPost, "/api/v1/verify-consistency", bytes.NewReader([]byte(`{}`))))
	if vr.Code != http.StatusOK {
		t.Fatalf("verify-consistency HTTP %d: %s", vr.Code, vr.Body.String())
	}
	var vres map[string]any
	_ = json.Unmarshal(vr.Body.Bytes(), &vres)
	if vres["passed"] != true || vres["stale_allows"] != float64(0) {
		t.Fatalf("consistency probe failed: %+v", vres)
	}
}
