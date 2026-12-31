package server

import (
	"bytes"
	"crypto/subtle"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/maneesh-bijjula/zanzibar-policy-plane/internal/engine"
	"github.com/maneesh-bijjula/zanzibar-policy-plane/internal/schema"
	"github.com/maneesh-bijjula/zanzibar-policy-plane/internal/store"
)

// Version is reported on /healthz and OpenAPI metadata.
const Version = "3.0.0"

var httpBuckets = []float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5}

type metricKey struct {
	method string
	path   string
	status int
}

type statusRec struct {
	http.ResponseWriter
	status int
}

func (sr *statusRec) WriteHeader(code int) {
	sr.status = code
	sr.ResponseWriter.WriteHeader(code)
}

// Server exposes the Zanzibar ReBAC API, shadow policy diff engine, Prometheus metrics, and React console.
type Server struct {
	store          *store.Store
	engine         *engine.Engine
	webFS          fs.FS
	adminKey       string
	webhookURL     string
	webhookSecret  string
	httpClient     *http.Client
	allowedOrigins map[string]struct{}
	accessLog      bool
	reqSeq         atomic.Uint64
	txConflicts    atomic.Int64
	mu             sync.Mutex
	httpTotal      map[metricKey]int64
	httpBuckets    []int64
	httpSum        float64
	httpCount      int64
	mux            *http.ServeMux
}

func New(st *store.Store, eng *engine.Engine, webFS fs.FS) *Server {
	s := &Server{
		store:          st,
		engine:         eng,
		webFS:          webFS,
		httpClient:     &http.Client{Timeout: 5 * time.Second},
		allowedOrigins: make(map[string]struct{}),
		httpTotal:      make(map[metricKey]int64),
		httpBuckets:    make([]int64, len(httpBuckets)),
		mux:            http.NewServeMux(),
	}
	s.registerRoutes()
	return s
}

func (s *Server) SetWebhook(url, secret string) {
	s.webhookURL = strings.TrimSpace(url)
	s.webhookSecret = strings.TrimSpace(secret)
	s.store.SetWebhookSecret(s.webhookSecret)
}

func (s *Server) SetAuth(adminKey string, allowedOrigins []string) {
	s.adminKey = strings.TrimSpace(adminKey)
	s.allowedOrigins = make(map[string]struct{}, len(allowedOrigins))
	for _, o := range allowedOrigins {
		if t := strings.TrimSpace(o); t != "" {
			s.allowedOrigins[t] = struct{}{}
		}
	}
}

func (s *Server) SetAccessLog(enabled bool) { s.accessLog = enabled }

func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started := time.Now()
		reqID := strings.TrimSpace(r.Header.Get("X-Request-Id"))
		if reqID == "" {
			reqID = fmt.Sprintf("req-%d-%d", started.UnixNano(), s.reqSeq.Add(1))
		}
		w.Header().Set("X-Request-Id", reqID)
		rec := &statusRec{ResponseWriter: w, status: http.StatusOK}
		defer func() {
			dur := time.Since(started)
			path := normPath(r.URL.Path)
			s.observe(r.Method, path, rec.status, dur.Seconds())
			if s.accessLog {
				line, _ := json.Marshal(map[string]any{
					"ts":          started.UTC().Format(time.RFC3339Nano),
					"request_id":  reqID,
					"method":      r.Method,
					"path":        path,
					"status":      rec.status,
					"duration_ms": float64(dur.Microseconds()) / 1000.0,
				})
				log.Println(string(line))
			}
		}()

		origin := strings.TrimSpace(r.Header.Get("Origin"))
		if origin != "" {
			if _, ok := s.allowedOrigins[origin]; ok {
				rec.Header().Set("Access-Control-Allow-Origin", origin)
				rec.Header().Set("Vary", "Origin")
				rec.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
				rec.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Admin-Key, X-Actor-Name, X-Request-Id")
				if r.Method == http.MethodOptions {
					rec.WriteHeader(http.StatusNoContent)
					return
				}
			} else if r.Method == http.MethodOptions {
				rec.WriteHeader(http.StatusForbidden)
				return
			}
		} else if r.Method == http.MethodOptions {
			rec.WriteHeader(http.StatusNoContent)
			return
		}
		s.mux.ServeHTTP(rec, r)
	})
}

func (s *Server) observe(method, path string, status int, durS float64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := metricKey{method: method, path: path, status: status}
	s.httpTotal[k]++
	for i, b := range httpBuckets {
		if durS <= b {
			s.httpBuckets[i]++
		}
	}
	s.httpSum += durS
	s.httpCount++
}

func normPath(p string) string {
	switch {
	case strings.HasPrefix(p, "/assets/"):
		return "/assets/*"
	case strings.HasPrefix(p, "/api/schemas/") && strings.HasSuffix(p, "/rollback"):
		return "/api/schemas/:version/rollback"
	case strings.HasPrefix(p, "/api/outbox/") && strings.HasSuffix(p, "/deliver"):
		return "/api/outbox/:id/deliver"
	case strings.HasPrefix(p, "/api/outbox/") && strings.HasSuffix(p, "/retry"):
		return "/api/outbox/:id/retry"
	default:
		return p
	}
}

func (s *Server) requireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.adminKey == "" {
			next(w, r)
			return
		}
		cand := strings.TrimSpace(r.Header.Get("X-Admin-Key"))
		if cand == "" {
			auth := strings.TrimSpace(r.Header.Get("Authorization"))
			if strings.HasPrefix(strings.ToLower(auth), "bearer ") {
				cand = strings.TrimSpace(auth[7:])
			}
		}
		if len(cand) != len(s.adminKey) || subtle.ConstantTimeCompare([]byte(cand), []byte(s.adminKey)) != 1 {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "admin API key required"})
			return
		}
		next(w, r)
	}
}

func actorFrom(r *http.Request) string {
	a := strings.TrimSpace(r.Header.Get("X-Actor-Name"))
	if a == "" {
		return "policy-admin"
	}
	if len(a) > 64 {
		return a[:64]
	}
	return a
}

func (s *Server) registerRoutes() {
	s.mux.HandleFunc("GET /healthz", s.handleHealth)
	s.mux.HandleFunc("GET /metrics", s.requireAdmin(s.handleMetrics))
	s.mux.HandleFunc("GET /api/overview", s.handleOverview)
	s.mux.HandleFunc("GET /api/tuples", s.handleListTuples)
	s.mux.HandleFunc("POST /api/tuples", s.requireAdmin(s.handleWriteTuple))
	s.mux.HandleFunc("DELETE /api/tuples", s.requireAdmin(s.handleDeleteTuple))
	s.mux.HandleFunc("GET /api/schemas", s.handleListSchemas)
	s.mux.HandleFunc("POST /api/schemas", s.requireAdmin(s.handlePublishSchema))
	s.mux.HandleFunc("POST /api/schemas/{version}/rollback", s.requireAdmin(s.handleRollbackSchema))
	s.mux.HandleFunc("POST /api/v1/write-tx", s.requireAdmin(s.handleWriteTx))
	s.mux.HandleFunc("POST /api/v1/check", s.handleCheck)
	s.mux.HandleFunc("POST /api/v1/batch-check", s.handleBatchCheck)
	s.mux.HandleFunc("POST /api/v1/expand", s.handleExpand)
	s.mux.HandleFunc("POST /api/v1/list-objects", s.handleListObjects)
	s.mux.HandleFunc("POST /api/v1/list-subjects", s.handleListSubjects)
	s.mux.HandleFunc("POST /api/v1/verify-consistency", s.requireAdmin(s.handleVerifyConsistency))
	s.mux.HandleFunc("GET /api/v1/evals", s.handleEvals)
	s.mux.HandleFunc("GET /api/outbox", s.handleListOutbox)
	s.mux.HandleFunc("POST /api/outbox/deliver-pending", s.requireAdmin(s.handleDeliverPendingOutbox))
	s.mux.HandleFunc("POST /api/outbox/{id}/deliver", s.requireAdmin(s.handleDeliverOutbox))
	s.mux.HandleFunc("POST /api/outbox/{id}/retry", s.requireAdmin(s.handleRetryOutbox))
	s.mux.HandleFunc("GET /api/advisor", s.handleAdvisor)
	s.mux.HandleFunc("POST /api/policies/diff", s.handlePolicyDiff)
	s.mux.HandleFunc("GET /api/audit", s.handleListAudit)
	s.mux.HandleFunc("GET /api/export/audit.csv", s.handleExportAuditCSV)

	if s.webFS != nil {
		fileSrv := http.FileServer(http.FS(s.webFS))
		s.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, "/api/") {
				http.NotFound(w, r)
				return
			}
			clean := strings.TrimPrefix(r.URL.Path, "/")
			if clean == "" {
				fileSrv.ServeHTTP(w, r)
				return
			}
			if _, err := fs.Stat(s.webFS, clean); err == nil {
				fileSrv.ServeHTTP(w, r)
				return
			}
			r.URL.Path = "/"
			fileSrv.ServeHTTP(w, r)
		})
	}
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	rev, _ := s.store.CurrentRevision(r.Context())
	tc, _ := s.store.CountActiveTuples(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"status":      "ok",
		"version":     Version,
		"db_dialect":  s.store.Dialect(),
		"revision":    rev,
		"zookie":      store.FormatZookie(rev),
		"tuples":      tc,
		"admin_gated": s.adminKey != "",
	})
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	rev, err := s.store.CurrentRevision(ctx)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	tenants, _ := s.store.ListTenants(ctx)
	activeSchema, _ := s.store.ActiveSchema(ctx)
	schemas, _ := s.store.ListSchemas(ctx)
	tupleCount, _ := s.store.CountActiveTuples(ctx)
	audit, _ := s.store.ListAudit(ctx, 25)
	obPend, obDel, obDL := s.store.CountOutboxByStatus(ctx)
	writeJSON(w, http.StatusOK, map[string]any{
		"version":       Version,
		"db_dialect":    s.store.Dialect(),
		"revision":      rev,
		"zookie":        store.FormatZookie(rev),
		"tenants":       tenants,
		"tuple_count":   tupleCount,
		"active_schema": activeSchema,
		"schema_count":  len(schemas),
		"cache":         s.engine.CacheStats(),
		"outbox": map[string]int64{
			"pending":     obPend,
			"delivered":   obDel,
			"dead_letter": obDL,
		},
		"audit": audit,
	})
}

func (s *Server) handleListTuples(w http.ResponseWriter, r *http.Request) {
	tenant := strings.TrimSpace(r.URL.Query().Get("tenant_id"))
	tuples, err := s.store.ListAllActiveTuples(r.Context(), tenant)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	rev, _ := s.store.CurrentRevision(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"items":  tuples,
		"count":  len(tuples),
		"zookie": store.FormatZookie(rev),
	})
}

func (s *Server) handleWriteTuple(w http.ResponseWriter, r *http.Request) {
	var body struct {
		TenantID   string `json:"tenant_id"`
		Object     string `json:"object"`
		Relation   string `json:"relation"`
		Subject    string `json:"subject"`
		CaveatName string `json:"caveat_name"`
		CaveatJSON string `json:"caveat_json"`
		ExpiresAt  string `json:"expires_at"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if body.TenantID == "" {
		body.TenantID = "acme"
	}
	t, rev, err := s.store.WriteTupleWithCaveat(r.Context(), body.TenantID, body.Object, body.Relation, body.Subject, body.ExpiresAt, body.CaveatName, body.CaveatJSON, actorFrom(r))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	s.engine.InvalidateCache()
	writeJSON(w, http.StatusCreated, map[string]any{"tuple": t, "revision": rev, "zookie": store.FormatZookie(rev)})
}

func (s *Server) handleDeleteTuple(w http.ResponseWriter, r *http.Request) {
	var body struct {
		TenantID string `json:"tenant_id"`
		Object   string `json:"object"`
		Relation string `json:"relation"`
		Subject  string `json:"subject"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if body.TenantID == "" {
		body.TenantID = "acme"
	}
	rev, deleted, err := s.store.DeleteTuple(r.Context(), body.TenantID, body.Object, body.Relation, body.Subject, actorFrom(r))
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	if !deleted {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "active tuple not found"})
		return
	}
	s.engine.InvalidateCache()
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "revision": rev, "zookie": store.FormatZookie(rev)})
}

func (s *Server) handleListSchemas(w http.ResponseWriter, r *http.Request) {
	schemas, err := s.store.ListSchemas(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": schemas})
}

func (s *Server) handlePublishSchema(w http.ResponseWriter, r *http.Request) {
	var ps schema.PolicySchema
	if err := decodeJSON(w, r, &ps); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	rec, rev, err := s.store.PublishSchema(r.Context(), ps, actorFrom(r))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	s.engine.InvalidateCache()
	writeJSON(w, http.StatusCreated, map[string]any{"schema": rec, "revision": rev, "zookie": store.FormatZookie(rev)})
}

func (s *Server) handleCheck(w http.ResponseWriter, r *http.Request) {
	var req engine.CheckRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	resp, err := s.engine.Check(r.Context(), req)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleBatchCheck(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Checks []engine.CheckRequest `json:"checks"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if len(body.Checks) == 0 || len(body.Checks) > 100 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "checks must contain 1 to 100 items"})
		return
	}
	results := make([]engine.CheckResponse, 0, len(body.Checks))
	for _, c := range body.Checks {
		res, err := s.engine.Check(r.Context(), c)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		results = append(results, res)
	}
	writeJSON(w, http.StatusOK, map[string]any{"results": results, "count": len(results)})
}

func (s *Server) handleExpand(w http.ResponseWriter, r *http.Request) {
	var body struct {
		TenantID string `json:"tenant_id"`
		Object   string `json:"object"`
		Relation string `json:"relation"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if body.TenantID == "" {
		body.TenantID = "acme"
	}
	tree, zookie, err := s.engine.Expand(r.Context(), body.TenantID, body.Object, body.Relation)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"tree": tree, "zookie": zookie})
}

func (s *Server) handleListObjects(w http.ResponseWriter, r *http.Request) {
	var body struct {
		TenantID  string `json:"tenant_id"`
		Subject   string `json:"subject"`
		Relation  string `json:"relation"`
		Namespace string `json:"namespace"`
		Limit     int    `json:"limit"`
		Cursor    string `json:"cursor"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if body.TenantID == "" {
		body.TenantID = "acme"
	}
	if body.Subject == "" || body.Relation == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "subject and relation are required"})
		return
	}
	objs, zookie, err := s.engine.ListObjects(r.Context(), body.TenantID, body.Subject, body.Relation, body.Namespace)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	total := len(objs)
	limit := body.Limit
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	start := 0
	if body.Cursor != "" {
		if n, err := strconv.Atoi(body.Cursor); err == nil && n >= 0 {
			start = n
		}
	}
	if start > total {
		start = total
	}
	end := start + limit
	nextCursor := ""
	if end < total {
		nextCursor = strconv.Itoa(end)
	} else {
		end = total
	}
	page := objs[start:end]
	if page == nil {
		page = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"objects":     page,
		"count":       len(page),
		"total":       total,
		"next_cursor": nextCursor,
		"zookie":      zookie,
	})
}

func (s *Server) handleListSubjects(w http.ResponseWriter, r *http.Request) {
	var body struct {
		TenantID    string `json:"tenant_id"`
		Object      string `json:"object"`
		Relation    string `json:"relation"`
		SubjectType string `json:"subject_type"`
		Limit       int    `json:"limit"`
		Cursor      string `json:"cursor"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if body.Object == "" || body.Relation == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "object and relation are required"})
		return
	}
	matches, nextCursor, zookie, err := s.engine.ListSubjects(r.Context(), body.TenantID, body.Object, body.Relation, body.SubjectType, body.Limit, body.Cursor)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"subjects":    matches,
		"count":       len(matches),
		"next_cursor": nextCursor,
		"zookie":      zookie,
	})
}

func (s *Server) handleWriteTx(w http.ResponseWriter, r *http.Request) {
	var req store.WriteTxRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	rev, applied, err := s.store.WriteTx(r.Context(), req, actorFrom(r))
	if err != nil {
		if errors.Is(err, store.ErrPreconditionFailed) {
			s.txConflicts.Add(1)
			writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	s.engine.InvalidateCache()
	writeJSON(w, http.StatusCreated, map[string]any{
		"committed": true,
		"applied":   applied,
		"revision":  rev,
		"zookie":    store.FormatZookie(rev),
	})
}

func (s *Server) handleRollbackSchema(w http.ResponseWriter, r *http.Request) {
	ver, err := strconv.Atoi(strings.TrimSpace(r.PathValue("version")))
	if err != nil || ver <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "valid positive schema version required"})
		return
	}
	rec, rev, err := s.store.RollbackSchema(r.Context(), ver, actorFrom(r))
	if err != nil {
		status := http.StatusBadRequest
		if strings.Contains(err.Error(), "not found") {
			status = http.StatusNotFound
		}
		writeJSON(w, status, map[string]any{"error": err.Error()})
		return
	}
	s.engine.InvalidateCache()
	writeJSON(w, http.StatusOK, map[string]any{
		"schema":   rec,
		"revision": rev,
		"zookie":   store.FormatZookie(rev),
	})
}

func (s *Server) handleEvals(w http.ResponseWriter, r *http.Request) {
	report, err := s.engine.RunPolicyRegressionSuite(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, report)
}

func (s *Server) handleListOutbox(w http.ResponseWriter, r *http.Request) {
	items, err := s.store.ListOutbox(r.Context(), 100)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	p, d, dl := s.store.CountOutboxByStatus(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"items": items,
		"counts": map[string]int64{
			"pending":     p,
			"delivered":   d,
			"dead_letter": dl,
		},
		"webhook_configured": s.webhookURL != "",
	})
}

func (s *Server) deliverOutboxEvent(r *http.Request, id int64) (store.OutboxEvent, bool, int, error) {
	ev, err := s.store.GetOutbox(r.Context(), id)
	if err != nil {
		return store.OutboxEvent{}, false, http.StatusNotFound, fmt.Errorf("outbox event %d not found", id)
	}
	if ev.Status == "delivered" {
		return ev, true, http.StatusOK, nil
	}

	attempts := ev.Attempts + 1
	ts := time.Now().UTC().Format("2006-01-02T15:04:05.000000Z")
	if s.webhookURL == "" {
		// Local simulated SIEM acknowledgment when no external webhook URL is configured.
		if err := s.store.UpdateOutboxDelivery(r.Context(), id, "delivered", attempts, "", "", ts); err != nil {
			return ev, false, http.StatusInternalServerError, err
		}
		ev.Status, ev.Attempts, ev.LastError, ev.NextRetryAt, ev.DeliveredAt = "delivered", attempts, "", "", ts
		return ev, false, http.StatusOK, nil
	}

	req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, s.webhookURL, bytes.NewBufferString(ev.PayloadJSON))
	if err != nil {
		return ev, false, http.StatusInternalServerError, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Idempotency-Key", ev.IdempotencyKey)
	req.Header.Set("X-Signature-SHA256", ev.Signature)
	req.Header.Set("X-ZPP-Event", ev.EventType)

	resp, doErr := s.httpClient.Do(req)
	if doErr == nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			if err := s.store.UpdateOutboxDelivery(r.Context(), id, "delivered", attempts, "", "", ts); err != nil {
				return ev, false, http.StatusInternalServerError, err
			}
			ev.Status, ev.Attempts, ev.LastError, ev.NextRetryAt, ev.DeliveredAt = "delivered", attempts, "", "", ts
			return ev, false, http.StatusOK, nil
		}
		doErr = fmt.Errorf("webhook returned HTTP %d", resp.StatusCode)
	}

	nextStatus := "pending"
	nextRetry := store.BackoffAt(attempts)
	if attempts >= 3 {
		nextStatus = "dead_letter"
		nextRetry = ""
	}
	_ = s.store.UpdateOutboxDelivery(r.Context(), id, nextStatus, attempts, doErr.Error(), nextRetry, "")
	ev.Status, ev.Attempts, ev.LastError, ev.NextRetryAt = nextStatus, attempts, doErr.Error(), nextRetry
	return ev, false, http.StatusBadGateway, doErr
}

func (s *Server) handleDeliverOutbox(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(strings.TrimSpace(r.PathValue("id")), 10, 64)
	if err != nil || id <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "valid outbox event id required"})
		return
	}
	ev, already, code, derr := s.deliverOutboxEvent(r, id)
	if derr != nil && code == http.StatusNotFound {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": derr.Error()})
		return
	}
	if derr != nil && code == http.StatusBadGateway {
		writeJSON(w, http.StatusBadGateway, map[string]any{"event": ev, "error": derr.Error()})
		return
	}
	if derr != nil {
		writeJSON(w, code, map[string]any{"error": derr.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"event":             ev,
		"already_delivered": already,
		"delivery_mode":     map[bool]string{true: "webhook", false: "simulated_siem"}[s.webhookURL != ""],
	})
}

func (s *Server) handleRetryOutbox(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(strings.TrimSpace(r.PathValue("id")), 10, 64)
	if err != nil || id <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "valid outbox event id required"})
		return
	}
	ev, err := s.store.GetOutbox(r.Context(), id)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "outbox event not found"})
		return
	}
	if ev.Status == "dead_letter" {
		_ = s.store.UpdateOutboxDelivery(r.Context(), id, "pending", 0, "", "", "")
	}
	updated, already, code, derr := s.deliverOutboxEvent(r, id)
	if derr != nil {
		writeJSON(w, code, map[string]any{"event": updated, "error": derr.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"event":             updated,
		"already_delivered": already,
		"delivery_mode":     map[bool]string{true: "webhook", false: "simulated_siem"}[s.webhookURL != ""],
	})
}

func (s *Server) handleDeliverPendingOutbox(w http.ResponseWriter, r *http.Request) {
	items, err := s.store.ListOutbox(r.Context(), 50)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	delivered := 0
	failed := 0
	for _, it := range items {
		if it.Status != "pending" {
			continue
		}
		if delivered+failed >= 20 {
			break
		}
		_, _, _, derr := s.deliverOutboxEvent(r, it.ID)
		if derr != nil {
			failed++
		} else {
			delivered++
		}
	}
	p, d, dl := s.store.CountOutboxByStatus(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"delivered": delivered,
		"failed":    failed,
		"counts": map[string]int64{
			"pending":     p,
			"delivered":   d,
			"dead_letter": dl,
		},
	})
}

func (s *Server) handleAdvisor(w http.ResponseWriter, r *http.Request) {
	tenant := strings.TrimSpace(r.URL.Query().Get("tenant_id"))
	if tenant == "" {
		tenant = "acme"
	}
	report, err := s.engine.AnalyzeLeastPrivilege(r.Context(), tenant)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, report)
}

func (s *Server) handleVerifyConsistency(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	seq := s.reqSeq.Add(1)
	probeSub := fmt.Sprintf("user:probe-%d-%d", time.Now().Unix()%100000, seq)
	const (
		tenant = "acme"
		obj    = "doc:board-deck"
		rel    = "viewer"
	)

	_, grantRev, err := s.store.WriteTuple(ctx, tenant, obj, rel, probeSub, "", "consistency-probe")
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	s.engine.InvalidateCache()
	grantZookie := store.FormatZookie(grantRev)
	pre, err := s.engine.Check(ctx, engine.CheckRequest{TenantID: tenant, Object: obj, Relation: rel, Subject: probeSub, ConsistencyZookie: grantZookie})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	cached, _ := s.engine.Check(ctx, engine.CheckRequest{TenantID: tenant, Object: obj, Relation: rel, Subject: probeSub})

	revRev, _, err := s.store.DeleteTuple(ctx, tenant, obj, rel, probeSub, "consistency-probe")
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	s.engine.InvalidateCache()
	revZookie := store.FormatZookie(revRev)

	post, _ := s.engine.Check(ctx, engine.CheckRequest{TenantID: tenant, Object: obj, Relation: rel, Subject: probeSub, ConsistencyZookie: revZookie})
	hist, _ := s.engine.Check(ctx, engine.CheckRequest{TenantID: tenant, Object: obj, Relation: rel, Subject: probeSub, AtZookie: grantZookie})

	staleAllows := 0
	if post.Allowed {
		staleAllows = 1
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"passed":            pre.Allowed && cached.Allowed && !post.Allowed && hist.Allowed,
		"probe_subject":     probeSub,
		"stale_allows":      staleAllows,
		"grant_zookie":      grantZookie,
		"revoke_zookie":     revZookie,
		"pre_revoke_allow":  pre.Allowed,
		"cache_warm_hit":    cached.CacheHit,
		"post_revoke_allow": post.Allowed,
		"historical_allow":  hist.Allowed,
		"post_latency_us":   post.LatencyMicros,
	})
}

func (s *Server) handlePolicyDiff(w http.ResponseWriter, r *http.Request) {
	var body struct {
		TenantID        string              `json:"tenant_id"`
		CandidateSchema schema.PolicySchema `json:"candidate_schema"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if body.TenantID == "" {
		body.TenantID = "acme"
	}
	report, err := s.engine.DiffPolicy(r.Context(), body.TenantID, body.CandidateSchema)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, report)
}

func (s *Server) handleListAudit(w http.ResponseWriter, r *http.Request) {
	items, err := s.store.ListAudit(r.Context(), 150)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func csvSafe(v string) string {
	if v != "" && strings.ContainsRune("=+-@\t\r", rune(v[0])) {
		return "'" + v
	}
	return v
}

func (s *Server) handleExportAuditCSV(w http.ResponseWriter, r *http.Request) {
	items, err := s.store.ListAudit(r.Context(), 500)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", "attachment; filename=zpp_audit.csv")
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"id", "created_at", "tenant_id", "event_type", "actor", "revision", "summary"})
	for _, it := range items {
		_ = cw.Write([]string{
			fmt.Sprintf("%d", it.ID),
			csvSafe(it.CreatedAt),
			csvSafe(it.TenantID),
			csvSafe(it.EventType),
			csvSafe(it.Actor),
			fmt.Sprintf("%d", it.Revision),
			csvSafe(it.Summary),
		})
	}
	cw.Flush()
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	rev, _ := s.store.CurrentRevision(r.Context())
	tc, _ := s.store.CountActiveTuples(r.Context())
	cs := s.engine.CacheStats()
	obPend, obDel, obDL := s.store.CountOutboxByStatus(r.Context())

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	_, _ = fmt.Fprintf(w, "# HELP zpp_revision Current monotonic Zookie revision.\n# TYPE zpp_revision gauge\nzpp_revision %d\n", rev)
	_, _ = fmt.Fprintf(w, "# HELP zpp_tuples_active Active non-deleted relation tuples.\n# TYPE zpp_tuples_active gauge\nzpp_tuples_active %d\n", tc)
	_, _ = fmt.Fprintf(w, "# HELP zpp_outbox_pending Pending transactional SIEM outbox events.\n# TYPE zpp_outbox_pending gauge\nzpp_outbox_pending %d\n", obPend)
	_, _ = fmt.Fprintf(w, "# HELP zpp_outbox_delivered Delivered transactional SIEM outbox events.\n# TYPE zpp_outbox_delivered gauge\nzpp_outbox_delivered %d\n", obDel)
	_, _ = fmt.Fprintf(w, "# HELP zpp_outbox_dead_letter Dead-lettered outbox events after 3 failed deliveries.\n# TYPE zpp_outbox_dead_letter gauge\nzpp_outbox_dead_letter %d\n", obDL)
	_, _ = fmt.Fprintf(w, "# HELP zpp_tx_conflicts_total Optimistic concurrency/precondition conflicts (HTTP 409) in WriteTx.\n# TYPE zpp_tx_conflicts_total counter\nzpp_tx_conflicts_total %d\n", s.txConflicts.Load())
	_, _ = fmt.Fprintf(w, "# HELP zpp_checks_total Total ReBAC checks by outcome.\n# TYPE zpp_checks_total counter\n")
	_, _ = fmt.Fprintf(w, "zpp_checks_total{result=\"allow\"} %d\n", cs["checks_allow"])
	_, _ = fmt.Fprintf(w, "zpp_checks_total{result=\"deny\"} %d\n", cs["checks_deny"])
	_, _ = fmt.Fprintf(w, "# HELP zpp_cache_hits_total Decision cache hits.\n# TYPE zpp_cache_hits_total counter\nzpp_cache_hits_total %d\n", cs["hits"])
	_, _ = fmt.Fprintf(w, "# HELP zpp_cache_misses_total Decision cache misses.\n# TYPE zpp_cache_misses_total counter\nzpp_cache_misses_total %d\n", cs["misses"])
	_, _ = fmt.Fprintf(w, "# HELP zpp_cycles_caught_total Circular relation cycles safely halted.\n# TYPE zpp_cycles_caught_total counter\nzpp_cycles_caught_total %d\n", cs["cycles_caught"])

	s.mu.Lock()
	keys := make([]metricKey, 0, len(s.httpTotal))
	for k := range s.httpTotal {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].method != keys[j].method {
			return keys[i].method < keys[j].method
		}
		if keys[i].path != keys[j].path {
			return keys[i].path < keys[j].path
		}
		return keys[i].status < keys[j].status
	})
	_, _ = fmt.Fprintf(w, "# HELP zpp_http_requests_total Total HTTP requests handled.\n# TYPE zpp_http_requests_total counter\n")
	for _, k := range keys {
		_, _ = fmt.Fprintf(w, "zpp_http_requests_total{method=%q,path=%q,status=\"%d\"} %d\n", k.method, k.path, k.status, s.httpTotal[k])
	}
	_, _ = fmt.Fprintf(w, "# HELP zpp_http_duration_seconds HTTP request latency histogram.\n# TYPE zpp_http_duration_seconds histogram\n")
	for i, b := range httpBuckets {
		_, _ = fmt.Fprintf(w, "zpp_http_duration_seconds_bucket{le=\"%g\"} %d\n", b, s.httpBuckets[i])
	}
	_, _ = fmt.Fprintf(w, "zpp_http_duration_seconds_bucket{le=\"+Inf\"} %d\n", s.httpCount)
	_, _ = fmt.Fprintf(w, "zpp_http_duration_seconds_sum %.6f\n", s.httpSum)
	_, _ = fmt.Fprintf(w, "zpp_http_duration_seconds_count %d\n", s.httpCount)
	s.mu.Unlock()
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("invalid JSON body: %w", err)
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
