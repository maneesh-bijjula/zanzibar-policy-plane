package engine_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/maneesh-bijjula/zanzibar-policy-plane/internal/engine"
	"github.com/maneesh-bijjula/zanzibar-policy-plane/internal/schema"
	"github.com/maneesh-bijjula/zanzibar-policy-plane/internal/server"
	"github.com/maneesh-bijjula/zanzibar-policy-plane/internal/store"
)

func openTestEnv(t *testing.T, rawURL string) (*store.Store, *engine.Engine) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, rawURL)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.SeedIfEmpty(ctx); err != nil {
		t.Fatalf("seed: %v", err)
	}
	return st, engine.New(st, 16, 4096, 60)
}

func TestReBACSemanticsExclusionCycleAndIsolation(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test.db")
	_, eng := openTestEnv(t, "sqlite://"+dbPath)
	ctx := context.Background()

	// 1. Arrow inheritance: bob is in group:data-eng -> editor of folder:clinical-trials -> viewer of doc:patient-cohort-a.
	res, err := eng.Check(ctx, engine.CheckRequest{TenantID: "acme", Object: "doc:patient-cohort-a", Relation: "viewer", Subject: "user:bob", Explain: true})
	if err != nil || !res.Allowed || res.Proof == nil {
		t.Fatalf("expected bob ALLOWED via folder arrow, got err=%v resp=%+v", err, res)
	}

	// 2. Exclusion ("but not"): carol is in group:auditors -> viewer of folder:finance-q4 -> BANNED on doc:board-deck.
	deny, err := eng.Check(ctx, engine.CheckRequest{TenantID: "acme", Object: "doc:board-deck", Relation: "viewer", Subject: "user:carol", Explain: true})
	if err != nil || deny.Allowed || deny.DenialReason == "" {
		t.Fatalf("expected carol DENIED by exclusion, got err=%v resp=%+v", err, deny)
	}

	// 3. Cross-tenant isolation: globex user eve cannot view acme docs even though she is admin of globex.
	iso, err := eng.Check(ctx, engine.CheckRequest{TenantID: "acme", Object: "doc:board-deck", Relation: "viewer", Subject: "user:eve"})
	if err != nil || iso.Allowed {
		t.Fatalf("cross-tenant leak detected! got err=%v resp=%+v", err, iso)
	}

	// 4. Circular group membership halts safely with CycleDetected=true.
	cyc, err := eng.Check(ctx, engine.CheckRequest{TenantID: "acme", Object: "group:loop-a", Relation: "member", Subject: "user:nobody", Explain: true})
	if err != nil || cyc.Allowed || !cyc.CycleDetected {
		t.Fatalf("expected cycle detected and safe deny, got err=%v resp=%+v", err, cyc)
	}

	// 5. ListObjects reverse lookup.
	docs, _, err := eng.ListObjects(ctx, "acme", "user:alice", "viewer", "doc")
	if err != nil || len(docs) != 2 {
		t.Fatalf("expected alice to see 2 docs, got %v err=%v", docs, err)
	}
}

func TestZookieNewEnemyConsistencyAndSnapshotReads(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "zookie.db")
	st, eng := openTestEnv(t, "sqlite://"+dbPath)
	ctx := context.Background()

	_, grantRev, err := st.WriteTuple(ctx, "acme", "doc:board-deck", "viewer", "user:frank", "", "test")
	if err != nil {
		t.Fatal(err)
	}
	eng.InvalidateCache()

	// Warm ALLOW in decision cache.
	pre, err := eng.Check(ctx, engine.CheckRequest{TenantID: "acme", Object: "doc:board-deck", Relation: "viewer", Subject: "user:frank"})
	if err != nil || !pre.Allowed {
		t.Fatalf("expected frank allowed before revoke, got %+v err=%v", pre, err)
	}
	// Cache hit check.
	cached, _ := eng.Check(ctx, engine.CheckRequest{TenantID: "acme", Object: "doc:board-deck", Relation: "viewer", Subject: "user:frank"})
	if !cached.CacheHit {
		t.Fatal("expected second identical check to hit cache")
	}

	// Revoke tuple and check with new zookie (must NEVER serve stale ALLOW).
	revRev, deleted, err := st.DeleteTuple(ctx, "acme", "doc:board-deck", "viewer", "user:frank", "test")
	if err != nil || !deleted {
		t.Fatalf("delete failed: deleted=%v err=%v", deleted, err)
	}
	eng.InvalidateCache()

	post, err := eng.Check(ctx, engine.CheckRequest{
		TenantID:          "acme",
		Object:            "doc:board-deck",
		Relation:          "viewer",
		Subject:           "user:frank",
		ConsistencyZookie: store.FormatZookie(revRev),
	})
	if err != nil || post.Allowed {
		t.Fatalf("new-enemy stale allow! got %+v err=%v", post, err)
	}

	// Historical MVCC Zookie read at grantRev still sees frank ALLOWED.
	hist, err := eng.Check(ctx, engine.CheckRequest{
		TenantID: "acme",
		Object:   "doc:board-deck",
		Relation: "viewer",
		Subject:  "user:frank",
		AtZookie: store.FormatZookie(grantRev),
	})
	if err != nil || !hist.Allowed {
		t.Fatalf("expected historical snapshot at %s to allow frank, got %+v err=%v", store.FormatZookie(grantRev), hist, err)
	}
}

func TestShadowPolicyBlastRadiusDiff(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "diff.db")
	_, eng := openTestEnv(t, "sqlite://"+dbPath)
	ctx := context.Background()

	// Candidate removes #banned exclusion from doc#viewer -> should grant carol access to doc:board-deck!
	cand := schema.DefaultEnterpriseSchema()
	cand.Name = "remove-ban-test"
	docNS := cand.Namespaces["doc"]
	docNS.Relations["viewer"] = schema.RewriteRule{
		Kind: "union",
		Children: []schema.RewriteRule{
			{Kind: "direct"},
			{Kind: "computed", Relation: "editor"},
			{Kind: "arrow", Tupleset: "parent", ComputedRelation: "viewer"},
		},
	}
	cand.Namespaces["doc"] = docNS

	diff, err := eng.DiffPolicy(ctx, "acme", cand)
	if err != nil {
		t.Fatal(err)
	}
	if diff.GrantedCount < 1 {
		t.Fatalf("expected removing ban exclusion to grant >=1 permission, got %+v", diff)
	}
}

func TestHTTPAuthConcurrentRaceAndMetrics(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "http.db")
	st, eng := openTestEnv(t, "sqlite://"+dbPath)
	srv := server.New(st, eng, nil)
	srv.SetAuth("admin-secret", []string{"https://console.example.com"})
	h := srv.Handler()

	// Unauthorized write blocked.
	b, _ := json.Marshal(map[string]any{"tenant_id": "acme", "object": "doc:x", "relation": "owner", "subject": "user:z"})
	r1 := httptest.NewRecorder()
	req1 := httptest.NewRequest(http.MethodPost, "/api/tuples", bytes.NewReader(b))
	h.ServeHTTP(r1, req1)
	if r1.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without admin key, got %d", r1.Code)
	}

	// Concurrent checks under -race.
	var wg sync.WaitGroup
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cb := []byte(`{"tenant_id":"acme","object":"doc:board-deck","relation":"viewer","subject":"user:bob"}`)
			rr := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, "/api/v1/check", bytes.NewReader(cb))
			h.ServeHTTP(rr, req)
			if rr.Code != http.StatusOK {
				t.Errorf("check failed: %d", rr.Code)
			}
		}()
	}
	wg.Wait()

	mr := httptest.NewRecorder()
	mreq := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	mreq.Header.Set("X-Admin-Key", "admin-secret")
	h.ServeHTTP(mr, mreq)
	if mr.Code != http.StatusOK || !bytes.Contains(mr.Body.Bytes(), []byte("zpp_checks_total")) {
		t.Fatalf("expected prometheus metrics, got %d body=%s", mr.Code, mr.Body.String())
	}
}

func TestPostgresIntegration(t *testing.T) {
	pgURL := os.Getenv("TEST_POSTGRES_URL")
	if pgURL == "" {
		t.Skip("TEST_POSTGRES_URL not set")
	}
	st, eng := openTestEnv(t, pgURL)
	ctx := context.Background()
	res, err := eng.Check(ctx, engine.CheckRequest{TenantID: "acme", Object: "doc:board-deck", Relation: "viewer", Subject: "user:carol"})
	if err != nil || res.Allowed {
		t.Fatalf("postgres check unexpected: %+v err=%v", res, err)
	}
	if _, _, err := st.WriteTuple(ctx, "acme", "doc:pg-test", "owner", "user:alice", "", "ci"); err != nil {
		t.Fatalf("postgres write failed: %v", err)
	}
}
