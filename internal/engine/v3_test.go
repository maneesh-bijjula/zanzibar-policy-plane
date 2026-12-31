package engine_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/maneesh-bijjula/zanzibar-policy-plane/internal/engine"
	"github.com/maneesh-bijjula/zanzibar-policy-plane/internal/schema"
	"github.com/maneesh-bijjula/zanzibar-policy-plane/internal/server"
	"github.com/maneesh-bijjula/zanzibar-policy-plane/internal/store"
)

func TestWriteTxPreconditionsAndAtomicCommit(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "v3tx.db")
	st, eng := openTestEnv(t, "sqlite://"+dbPath)
	srv := server.New(st, eng, nil)
	h := srv.Handler()
	ctx := context.Background()

	curRev, _ := st.CurrentRevision(ctx)
	curZookie := store.FormatZookie(curRev)

	// 1. Stale expected_zookie -> 409 Conflict, zero partial mutation.
	staleBody := fmt.Sprintf(`{
		"tenant_id":"acme",
		"expected_zookie":"zk-1",
		"mutations":[{"operation":"touch","object":"doc:board-deck","relation":"owner","subject":"user:frank"}]
	}`)
	r1 := httptest.NewRecorder()
	h.ServeHTTP(r1, httptest.NewRequest(http.MethodPost, "/api/v1/write-tx", strings.NewReader(staleBody)))
	if r1.Code != http.StatusConflict {
		t.Fatalf("expected 409 for stale expected_zookie, got %d: %s", r1.Code, r1.Body.String())
	}

	// 2. must_exist failure -> 409 Conflict, zero partial mutation.
	missBody := fmt.Sprintf(`{
		"tenant_id":"acme",
		"expected_zookie":%q,
		"preconditions":[{"operation":"must_exist","object":"doc:board-deck","relation":"owner","subject":"user:ghost"}],
		"mutations":[{"operation":"touch","object":"doc:board-deck","relation":"owner","subject":"user:frank"}]
	}`, curZookie)
	r2 := httptest.NewRecorder()
	h.ServeHTTP(r2, httptest.NewRequest(http.MethodPost, "/api/v1/write-tx", strings.NewReader(missBody)))
	if r2.Code != http.StatusConflict {
		t.Fatalf("expected 409 for must_exist failure, got %d: %s", r2.Code, r2.Body.String())
	}
	if chk, _ := eng.Check(ctx, engine.CheckRequest{TenantID: "acme", Object: "doc:board-deck", Relation: "owner", Subject: "user:frank"}); chk.Allowed {
		t.Fatal("failed WriteTx must not partially grant user:frank")
	}

	// 3. Atomic ownership transfer: must_exist(alice) & must_not_exist(frank) -> delete alice + add frank.
	okBody := fmt.Sprintf(`{
		"tenant_id":"acme",
		"expected_zookie":%q,
		"preconditions":[
			{"operation":"must_exist","object":"doc:board-deck","relation":"owner","subject":"user:alice"},
			{"operation":"must_not_exist","object":"doc:board-deck","relation":"owner","subject":"user:frank"}
		],
		"mutations":[
			{"operation":"delete","object":"doc:board-deck","relation":"owner","subject":"user:alice"},
			{"operation":"touch","object":"doc:board-deck","relation":"owner","subject":"user:frank"}
		]
	}`, curZookie)
	r3 := httptest.NewRecorder()
	h.ServeHTTP(r3, httptest.NewRequest(http.MethodPost, "/api/v1/write-tx", strings.NewReader(okBody)))
	if r3.Code != http.StatusCreated {
		t.Fatalf("expected 201 on valid WriteTx, got %d: %s", r3.Code, r3.Body.String())
	}
	var txResp struct {
		Applied  int    `json:"applied"`
		Revision int64  `json:"revision"`
		Zookie   string `json:"zookie"`
	}
	_ = json.Unmarshal(r3.Body.Bytes(), &txResp)
	if txResp.Applied != 2 || txResp.Revision != curRev+1 {
		t.Fatalf("expected 2 mutations at single revision bump %d, got %+v", curRev+1, txResp)
	}
	chkFrank, _ := eng.Check(ctx, engine.CheckRequest{TenantID: "acme", Object: "doc:board-deck", Relation: "owner", Subject: "user:frank"})
	chkAlice, _ := eng.Check(ctx, engine.CheckRequest{TenantID: "acme", Object: "doc:board-deck", Relation: "owner", Subject: "user:alice"})
	if !chkFrank.Allowed || chkAlice.Allowed {
		t.Fatalf("expected atomic transfer alice->frank, got alice=%v frank=%v", chkAlice.Allowed, chkFrank.Allowed)
	}

	// Verify tx conflict counter exported on /metrics.
	mr := httptest.NewRecorder()
	h.ServeHTTP(mr, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if !strings.Contains(mr.Body.String(), "zpp_tx_conflicts_total 2") {
		t.Fatalf("expected zpp_tx_conflicts_total 2 in metrics:\n%s", mr.Body.String())
	}
}

func TestListSubjectsPaginationAndEvals(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "v3evals.db")
	st, eng := openTestEnv(t, "sqlite://"+dbPath)
	srv := server.New(st, eng, nil)
	h := srv.Handler()

	// 12-case Policy Regression Suite.
	er := httptest.NewRecorder()
	h.ServeHTTP(er, httptest.NewRequest(http.MethodGet, "/api/v1/evals", nil))
	if er.Code != http.StatusOK {
		t.Fatalf("evals HTTP %d: %s", er.Code, er.Body.String())
	}
	var report engine.PolicyEvalReport
	if err := json.Unmarshal(er.Body.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if report.TotalCases != 12 || report.PassedCases != 12 || report.FailedCases != 0 {
		t.Fatalf("expected 12/12 evals passed, got %+v", report)
	}

	// ListSubjects includes alice (unconditional) and dave (conditional caveat), excludes carol (#banned).
	sr := httptest.NewRecorder()
	h.ServeHTTP(sr, httptest.NewRequest(http.MethodPost, "/api/v1/list-subjects", strings.NewReader(`{"tenant_id":"acme","object":"doc:board-deck","relation":"viewer","subject_type":"user","limit":1}`)))
	if sr.Code != http.StatusOK {
		t.Fatalf("list-subjects HTTP %d: %s", sr.Code, sr.Body.String())
	}
	var page1 struct {
		Subjects   []engine.SubjectMatch `json:"subjects"`
		NextCursor string                `json:"next_cursor"`
	}
	_ = json.Unmarshal(sr.Body.Bytes(), &page1)
	if len(page1.Subjects) != 1 || page1.NextCursor == "" {
		t.Fatalf("expected paginated first page of subjects, got %+v", page1)
	}

	srAll := httptest.NewRecorder()
	h.ServeHTTP(srAll, httptest.NewRequest(http.MethodPost, "/api/v1/list-subjects", strings.NewReader(`{"tenant_id":"acme","object":"doc:board-deck","relation":"viewer","subject_type":"user"}`)))
	var all struct {
		Subjects []engine.SubjectMatch `json:"subjects"`
	}
	_ = json.Unmarshal(srAll.Body.Bytes(), &all)
	foundAlice, foundDave, foundCarol := false, false, false
	for _, m := range all.Subjects {
		switch m.Subject {
		case "user:alice":
			foundAlice = !m.Conditional
		case "user:dave":
			foundDave = m.Conditional && m.CaveatName == "board_window_mfa"
		case "user:carol":
			foundCarol = true
		}
	}
	if !foundAlice || !foundDave || foundCarol {
		t.Fatalf("unexpected ListSubjects matches: %+v", all.Subjects)
	}

	// Paginated ListObjects.
	lr := httptest.NewRecorder()
	h.ServeHTTP(lr, httptest.NewRequest(http.MethodPost, "/api/v1/list-objects", strings.NewReader(`{"tenant_id":"acme","subject":"user:alice","relation":"viewer","namespace":"doc","limit":1}`)))
	var lo struct {
		Objects    []string `json:"objects"`
		Total      int      `json:"total"`
		NextCursor string   `json:"next_cursor"`
	}
	_ = json.Unmarshal(lr.Body.Bytes(), &lo)
	if len(lo.Objects) != 1 || lo.Total < 2 || lo.NextCursor == "" {
		t.Fatalf("expected paginated ListObjects, got %+v", lo)
	}
}

func TestSchemaRollbackAndSignedOutboxLifecycle(t *testing.T) {
	var failWebhook atomic.Bool
	failWebhook.Store(true)
	var gotSig, gotIdem atomic.Value
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotSig.Store(r.Header.Get("X-Signature-SHA256"))
		gotIdem.Store(r.Header.Get("X-Idempotency-Key"))
		if failWebhook.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer hook.Close()

	dbPath := filepath.Join(t.TempDir(), "v3outbox.db")
	st, eng := openTestEnv(t, "sqlite://"+dbPath)
	srv := server.New(st, eng, nil)
	srv.SetWebhook(hook.URL, "super-secret-hmac")
	h := srv.Handler()
	ctx := context.Background()

	// Publish schema v2 that removes #banned on doc:viewer.
	ps := schema.DefaultEnterpriseSchema()
	ps.Name = "unban-v2"
	ps.Namespaces["doc"].Relations["viewer"] = schema.RewriteRule{
		Kind: "union",
		Children: []schema.RewriteRule{
			{Kind: "direct"},
			{Kind: "computed", Relation: "editor"},
			{Kind: "arrow", Tupleset: "parent", ComputedRelation: "viewer"},
		},
	}
	raw, _ := json.Marshal(ps)
	pr := httptest.NewRecorder()
	h.ServeHTTP(pr, httptest.NewRequest(http.MethodPost, "/api/schemas", bytes.NewReader(raw)))
	if pr.Code != http.StatusCreated {
		t.Fatalf("publish v2 failed: %d %s", pr.Code, pr.Body.String())
	}
	if chk, _ := eng.Check(ctx, engine.CheckRequest{TenantID: "acme", Object: "doc:board-deck", Relation: "viewer", Subject: "user:carol"}); !chk.Allowed {
		t.Fatal("expected carol allowed under unban-v2")
	}

	// Rollback to schema v1 -> carol immediately denied again!
	rb := httptest.NewRecorder()
	h.ServeHTTP(rb, httptest.NewRequest(http.MethodPost, "/api/schemas/1/rollback", nil))
	if rb.Code != http.StatusOK {
		t.Fatalf("rollback v1 failed: %d %s", rb.Code, rb.Body.String())
	}
	if chk, _ := eng.Check(ctx, engine.CheckRequest{TenantID: "acme", Object: "doc:board-deck", Relation: "viewer", Subject: "user:carol"}); chk.Allowed {
		t.Fatal("expected carol denied again after rollback to schema v1")
	}

	// Unknown schema rollback -> 404.
	rb404 := httptest.NewRecorder()
	h.ServeHTTP(rb404, httptest.NewRequest(http.MethodPost, "/api/schemas/999/rollback", nil))
	if rb404.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown schema rollback, got %d", rb404.Code)
	}

	// Outbox has newest authz.schema_rolled_back event signed with hmac-sha256.
	or := httptest.NewRecorder()
	h.ServeHTTP(or, httptest.NewRequest(http.MethodGet, "/api/outbox", nil))
	var ob struct {
		Items []store.OutboxEvent `json:"items"`
	}
	_ = json.Unmarshal(or.Body.Bytes(), &ob)
	if len(ob.Items) == 0 || ob.Items[0].EventType != "authz.schema_rolled_back" || !strings.HasPrefix(ob.Items[0].Signature, "hmac-sha256=") {
		t.Fatalf("expected HMAC-signed rollback outbox event, got %+v", ob.Items[:min(2, len(ob.Items))])
	}
	evID := ob.Items[0].ID

	// Fail delivery 3 times -> pending (1, backoff) -> pending (2, backoff) -> dead_letter (3).
	for i := 1; i <= 3; i++ {
		dr := httptest.NewRecorder()
		h.ServeHTTP(dr, httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/outbox/%d/deliver", evID), nil))
		if dr.Code != http.StatusBadGateway {
			t.Fatalf("attempt %d expected 502, got %d", i, dr.Code)
		}
		ev, _ := st.GetOutbox(ctx, evID)
		if i < 3 && (ev.Status != "pending" || ev.NextRetryAt == "") {
			t.Fatalf("attempt %d expected pending with next_retry_at, got %+v", i, ev)
		}
		if i == 3 && ev.Status != "dead_letter" {
			t.Fatalf("attempt 3 expected dead_letter, got %+v", ev)
		}
	}
	if sig, _ := gotSig.Load().(string); !strings.HasPrefix(sig, "hmac-sha256=") {
		t.Fatalf("expected webhook to receive hmac-sha256 header, got %q", sig)
	}
	if idem, _ := gotIdem.Load().(string); idem == "" {
		t.Fatal("expected webhook to receive X-Idempotency-Key header")
	}

	// Recover webhook and retry dead-letter event -> delivered.
	failWebhook.Store(false)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/outbox/%d/retry", evID), nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("retry after recovery failed: %d %s", rr.Code, rr.Body.String())
	}
	evDone, _ := st.GetOutbox(ctx, evID)
	if evDone.Status != "delivered" || evDone.DeliveredAt == "" {
		t.Fatalf("expected delivered after retry, got %+v", evDone)
	}

	// Idempotent re-delivery returns already_delivered=true.
	idemp := httptest.NewRecorder()
	h.ServeHTTP(idemp, httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/outbox/%d/deliver", evID), nil))
	var idResp map[string]any
	_ = json.Unmarshal(idemp.Body.Bytes(), &idResp)
	if idResp["already_delivered"] != true {
		t.Fatalf("expected idempotent already_delivered=true, got %+v", idResp)
	}

	// Prometheus metrics include outbox gauges.
	mr := httptest.NewRecorder()
	h.ServeHTTP(mr, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := mr.Body.String()
	for _, needle := range []string{"zpp_outbox_pending ", "zpp_outbox_delivered 1", "zpp_outbox_dead_letter 0"} {
		if !strings.Contains(body, needle) {
			t.Fatalf("metrics missing %q:\n%s", needle, body)
		}
	}
}
