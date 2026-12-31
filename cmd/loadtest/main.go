package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/maneesh-bijjula/zanzibar-policy-plane/internal/engine"
	"github.com/maneesh-bijjula/zanzibar-policy-plane/internal/server"
	"github.com/maneesh-bijjula/zanzibar-policy-plane/internal/store"
)

func pct(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	idx := int((p / 100.0) * float64(len(sorted)-1))
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}

func bench(name, url, method string, body []byte, total, conc int, client *http.Client) {
	lats := make([]float64, total)
	var errs atomic.Int64
	var idx atomic.Int64
	start := time.Now()
	var wg sync.WaitGroup
	for w := 0; w < conc; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				i := int(idx.Add(1) - 1)
				if i >= total {
					return
				}
				t0 := time.Now()
				req, _ := http.NewRequest(method, url, bytes.NewReader(body))
				req.Header.Set("Content-Type", "application/json")
				resp, err := client.Do(req)
				if err != nil {
					errs.Add(1)
					lats[i] = float64(time.Since(t0).Microseconds()) / 1000.0
					continue
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				if resp.StatusCode >= 400 {
					errs.Add(1)
				}
				lats[i] = float64(time.Since(t0).Microseconds()) / 1000.0
			}
		}()
	}
	wg.Wait()
	elapsed := time.Since(start).Seconds()
	sort.Float64s(lats)
	fmt.Printf("| %s | `c=%d` | `n=%d` | **%.0f** | %.2f | %.2f | %.2f | %d |\n",
		name, conc, total, float64(total)/elapsed, pct(lats, 50), pct(lats, 95), pct(lats, 99), errs.Load())
}

func main() {
	tmpDir, err := os.MkdirTemp("", "zpp-lt-*")
	if err != nil {
		panic(err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	ctx := context.Background()
	st, err := store.Open(ctx, "sqlite://"+filepath.Join(tmpDir, "lt.db"))
	if err != nil {
		panic(err)
	}
	defer func() { _ = st.Close() }()
	if err := st.SeedIfEmpty(ctx); err != nil {
		panic(err)
	}

	eng := engine.New(st, 16, 4096, 60)
	srv := server.New(st, eng, nil)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			MaxIdleConns:        128,
			MaxIdleConnsPerHost: 128,
		},
	}

	checkCached := []byte(`{"tenant_id":"acme","object":"doc:board-deck","relation":"viewer","subject":"user:bob"}`)
	checkExplain := []byte(`{"tenant_id":"acme","object":"doc:board-deck","relation":"viewer","subject":"user:carol","explain":true}`)
	listObjs := []byte(`{"tenant_id":"acme","subject":"user:bob","relation":"viewer","namespace":"doc"}`)
	listSubs := []byte(`{"tenant_id":"acme","object":"doc:board-deck","relation":"viewer","subject_type":"user","limit":20}`)
	diffBody, _ := json.Marshal(map[string]any{"tenant_id": "acme", "candidate_schema": func() any { s, _ := st.ActiveSchema(ctx); return s.Schema }()})

	// Warm decision cache once.
	resp, _ := client.Post(ts.URL+"/api/v1/check", "application/json", bytes.NewReader(checkCached))
	if resp != nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}

	fmt.Println("| Scenario (Live TCP SQLite WAL) | Concurrency | Requests | RPS | p50 (ms) | p95 (ms) | p99 (ms) | Errors |")
	fmt.Println("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
	bench("Check (decision cache hit)", ts.URL+"/api/v1/check", http.MethodPost, checkCached, 400, 16, client)
	bench("Check (explain=true exclusion proof)", ts.URL+"/api/v1/check", http.MethodPost, checkExplain, 400, 16, client)
	bench("ListObjects (reverse lookup)", ts.URL+"/api/v1/list-objects", http.MethodPost, listObjs, 400, 16, client)
	bench("ListSubjects (who-has-access)", ts.URL+"/api/v1/list-subjects", http.MethodPost, listSubs, 400, 16, client)
	bench("GET /api/v1/evals (12 assertions)", ts.URL+"/api/v1/evals", http.MethodGet, nil, 160, 8, client)
	bench("GET /api/outbox (SIEM ledger)", ts.URL+"/api/outbox", http.MethodGet, nil, 400, 16, client)
	bench("Shadow policy blast-radius diff", ts.URL+"/api/policies/diff", http.MethodPost, diffBody, 120, 8, client)
	bench("GET /healthz", ts.URL+"/healthz", http.MethodGet, nil, 400, 16, client)

	// Verify New-Enemy consistency right after revocation over live HTTP.
	grantBody := []byte(`{"tenant_id":"acme","object":"doc:board-deck","relation":"viewer","subject":"user:temp"}`)
	_, _ = client.Post(ts.URL+"/api/tuples", "application/json", bytes.NewReader(grantBody))
	chkBody := []byte(`{"tenant_id":"acme","object":"doc:board-deck","relation":"viewer","subject":"user:temp"}`)
	r1, _ := client.Post(ts.URL+"/api/v1/check", "application/json", bytes.NewReader(chkBody))
	var c1 engine.CheckResponse
	_ = json.NewDecoder(r1.Body).Decode(&c1)
	_ = r1.Body.Close()

	delReq, _ := http.NewRequest(http.MethodDelete, ts.URL+"/api/tuples", bytes.NewReader(grantBody))
	delReq.Header.Set("Content-Type", "application/json")
	dr, _ := client.Do(delReq)
	var delResp struct{ Zookie string }
	_ = json.NewDecoder(dr.Body).Decode(&delResp)
	_ = dr.Body.Close()

	chk2Body, _ := json.Marshal(map[string]any{"tenant_id": "acme", "object": "doc:board-deck", "relation": "viewer", "subject": "user:temp", "consistency_zookie": delResp.Zookie})
	r2, _ := client.Post(ts.URL+"/api/v1/check", "application/json", bytes.NewReader(chk2Body))
	var c2 engine.CheckResponse
	_ = json.NewDecoder(r2.Body).Decode(&c2)
	_ = r2.Body.Close()

	fmt.Printf("\nNew-Enemy consistency check: pre_revoke=%v (%s) -> post_revoke=%v (%s) [stale_allows=%d]\n",
		c1.Allowed, c1.Zookie, c2.Allowed, c2.Zookie, func() int { if c2.Allowed { return 1 }; return 0 }())
	if !c1.Allowed || c2.Allowed {
		os.Exit(1)
	}
}
