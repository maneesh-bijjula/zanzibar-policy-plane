package store

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/maneesh-bijjula/zanzibar-policy-plane/internal/caveat"
)

// ErrPreconditionFailed signals an optimistic concurrency or tuple precondition mismatch (HTTP 409).
var ErrPreconditionFailed = errors.New("precondition failed")

// OutboxEvent represents one durable transactional webhook/SIEM event.
type OutboxEvent struct {
	ID             int64          `json:"id"`
	TenantID       string         `json:"tenant_id"`
	EventType      string         `json:"event_type"`
	IdempotencyKey string         `json:"idempotency_key"`
	Revision       int64          `json:"revision"`
	Payload        map[string]any `json:"payload"`
	PayloadJSON    string         `json:"-"`
	Signature      string         `json:"signature_sha256"`
	Status         string         `json:"status"` // pending | delivered | dead_letter
	Attempts       int            `json:"attempts"`
	LastError      string         `json:"last_error,omitempty"`
	NextRetryAt    string         `json:"next_retry_at,omitempty"`
	CreatedAt      string         `json:"created_at"`
	DeliveredAt    string         `json:"delivered_at,omitempty"`
}

// TxPrecondition verifies tuple existence or non-existence before applying mutations.
type TxPrecondition struct {
	Operation string `json:"operation"` // "must_exist" | "must_not_exist"
	Object    string `json:"object"`
	Relation  string `json:"relation"`
	Subject   string `json:"subject"`
}

// TxMutation describes one atomic grant ("touch") or revoke ("delete") inside WriteTx.
type TxMutation struct {
	Operation  string `json:"operation"` // "touch" | "delete"
	Object     string `json:"object"`
	Relation   string `json:"relation"`
	Subject    string `json:"subject"`
	CaveatName string `json:"caveat_name,omitempty"`
	CaveatJSON string `json:"caveat_json,omitempty"`
	ExpiresAt  string `json:"expires_at,omitempty"`
}

// WriteTxRequest bundles optimistic Zookie, preconditions, and mutations into one atomic commit.
type WriteTxRequest struct {
	TenantID       string           `json:"tenant_id"`
	ExpectedZookie string           `json:"expected_zookie,omitempty"`
	Preconditions  []TxPrecondition `json:"preconditions,omitempty"`
	Mutations      []TxMutation     `json:"mutations"`
}

// SignPayload computes HMAC-SHA256 when secret is configured, or plain SHA-256 digest otherwise.
func SignPayload(payloadJSON, secret string) string {
	raw := []byte(payloadJSON)
	if secret != "" {
		mac := hmac.New(sha256.New, []byte(secret))
		_, _ = mac.Write(raw)
		return "hmac-sha256=" + hex.EncodeToString(mac.Sum(nil))
	}
	sum := sha256.Sum256(raw)
	return "sha256=" + hex.EncodeToString(sum[:])
}

func (s *Store) SetWebhookSecret(secret string) {
	s.mu.Lock()
	s.webhookSecret = strings.TrimSpace(secret)
	s.mu.Unlock()
}

func (s *Store) enqueueOutboxTx(ctx context.Context, tx *sql.Tx, tenant, eventType string, rev int64, payload map[string]any) error {
	idemKey := fmt.Sprintf("zk-%d:%s", rev, eventType)
	b, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	sig := SignPayload(string(b), s.webhookSecret)
	q := fmt.Sprintf(
		"INSERT INTO policy_outbox (tenant_id, event_type, idempotency_key, revision, payload_json, signature_sha256, status, attempts, last_error, next_retry_at, created_at, delivered_at) VALUES (%s,%s,%s,%s,%s,%s,'pending',0,'','',%s,'') ON CONFLICT(idempotency_key) DO NOTHING",
		s.q(1), s.q(2), s.q(3), s.q(4), s.q(5), s.q(6), s.q(7),
	)
	_, err = tx.ExecContext(ctx, q, tenant, eventType, idemKey, rev, string(b), sig, nowISO())
	return err
}

// WriteTx executes preconditions and multi-tuple mutations atomically at a single Zookie revision.
func (s *Store) WriteTx(ctx context.Context, req WriteTxRequest, actor string) (int64, int, error) {
	tenant := strings.TrimSpace(req.TenantID)
	if tenant == "" {
		tenant = "acme"
	}
	if len(req.Mutations) == 0 || len(req.Mutations) > 50 {
		return 0, 0, errors.New("mutations must contain 1 to 50 operations")
	}
	for _, m := range req.Mutations {
		if m.Operation != "touch" && m.Operation != "delete" {
			return 0, 0, fmt.Errorf("unsupported mutation operation %q", m.Operation)
		}
		if m.Object == "" || m.Relation == "" || m.Subject == "" || !strings.Contains(m.Object, ":") || !strings.Contains(m.Subject, ":") {
			return 0, 0, errors.New("mutation object/subject must use namespace:id format")
		}
		if m.CaveatJSON != "" {
			if _, err := caveat.Parse(m.CaveatJSON); err != nil {
				return 0, 0, err
			}
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, err
	}
	defer func() { _ = tx.Rollback() }()

	// Lock revision row before verifying preconditions (prevents write skew on Postgres).
	var curRaw string
	revSel := "SELECT val FROM meta WHERE key = 'revision'"
	if s.dialect == "postgres" {
		revSel += " FOR UPDATE"
	}
	if err := tx.QueryRowContext(ctx, revSel).Scan(&curRaw); err != nil {
		return 0, 0, err
	}
	curRev, _ := ParseZookie("zk-" + curRaw)

	if strings.TrimSpace(req.ExpectedZookie) != "" {
		expRev, err := ParseZookie(req.ExpectedZookie)
		if err != nil {
			return 0, 0, err
		}
		if curRev != expRev {
			return 0, 0, fmt.Errorf("%w: expected %s, current is %s", ErrPreconditionFailed, req.ExpectedZookie, FormatZookie(curRev))
		}
	}

	for _, pc := range req.Preconditions {
		var exists int
		q := fmt.Sprintf("SELECT COUNT(*) FROM tuples WHERE tenant_id=%s AND object=%s AND relation=%s AND subject=%s AND deleted_rev=0",
			s.q(1), s.q(2), s.q(3), s.q(4))
		if err := tx.QueryRowContext(ctx, q, tenant, pc.Object, pc.Relation, pc.Subject).Scan(&exists); err != nil {
			return 0, 0, err
		}
		switch pc.Operation {
		case "must_exist":
			if exists == 0 {
				return 0, 0, fmt.Errorf("%w: must_exist failed for %s#%s@%s", ErrPreconditionFailed, pc.Object, pc.Relation, pc.Subject)
			}
		case "must_not_exist":
			if exists > 0 {
				return 0, 0, fmt.Errorf("%w: must_not_exist failed for %s#%s@%s", ErrPreconditionFailed, pc.Object, pc.Relation, pc.Subject)
			}
		default:
			return 0, 0, fmt.Errorf("unsupported precondition operation %q", pc.Operation)
		}
	}

	newRev := curRev + 1
	updRev := fmt.Sprintf("UPDATE meta SET val = %s WHERE key = 'revision'", s.q(1))
	if _, err := tx.ExecContext(ctx, updRev, fmt.Sprintf("%d", newRev)); err != nil {
		return 0, 0, err
	}

	ts := nowISO()
	_, _ = tx.ExecContext(ctx, fmt.Sprintf("INSERT INTO tenants (id, name, created_at) VALUES (%s,%s,%s) ON CONFLICT(id) DO NOTHING", s.q(1), s.q(2), s.q(3)), tenant, tenant, ts)

	applied := 0
	summaryOps := make([]string, 0, len(req.Mutations))
	for _, m := range req.Mutations {
		if m.Operation == "delete" {
			delQ := fmt.Sprintf("UPDATE tuples SET deleted_rev=%s WHERE tenant_id=%s AND object=%s AND relation=%s AND subject=%s AND deleted_rev=0",
				s.q(1), s.q(2), s.q(3), s.q(4), s.q(5))
			res, err := tx.ExecContext(ctx, delQ, newRev, tenant, m.Object, m.Relation, m.Subject)
			if err != nil {
				return 0, 0, err
			}
			if n, _ := res.RowsAffected(); n > 0 {
				applied++
				summaryOps = append(summaryOps, fmt.Sprintf("DEL %s#%s@%s", m.Object, m.Relation, m.Subject))
			}
		} else {
			var existing int
			chkQ := fmt.Sprintf("SELECT COUNT(*) FROM tuples WHERE tenant_id=%s AND object=%s AND relation=%s AND subject=%s AND deleted_rev=0",
				s.q(1), s.q(2), s.q(3), s.q(4))
			_ = tx.QueryRowContext(ctx, chkQ, tenant, m.Object, m.Relation, m.Subject).Scan(&existing)
			if existing > 0 {
				continue
			}
			insQ := fmt.Sprintf("INSERT INTO tuples (tenant_id, object, relation, subject, caveat_name, caveat_json, created_rev, deleted_rev, expires_at, created_by, created_at) VALUES (%s,%s,%s,%s,%s,%s,%s,0,%s,%s,%s)",
				s.q(1), s.q(2), s.q(3), s.q(4), s.q(5), s.q(6), s.q(7), s.q(8), s.q(9), s.q(10))
			if _, err := tx.ExecContext(ctx, insQ, tenant, m.Object, m.Relation, m.Subject, m.CaveatName, m.CaveatJSON, newRev, m.ExpiresAt, actor, ts); err != nil {
				return 0, 0, err
			}
			applied++
			summaryOps = append(summaryOps, fmt.Sprintf("ADD %s#%s@%s", m.Object, m.Relation, m.Subject))
		}
	}

	audQ := fmt.Sprintf("INSERT INTO audit_logs (tenant_id, event_type, actor, revision, summary, created_at) VALUES (%s,%s,%s,%s,%s,%s)",
		s.q(1), s.q(2), s.q(3), s.q(4), s.q(5), s.q(6))
	if _, err := tx.ExecContext(ctx, audQ, tenant, "tx_committed", actor, newRev,
		fmt.Sprintf("Atomic WriteTx (%d applied): %s", applied, strings.Join(summaryOps, "; ")), ts); err != nil {
		return 0, 0, err
	}
	if err := s.enqueueOutboxTx(ctx, tx, tenant, "authz.tx_committed", newRev, map[string]any{
		"tenant_id": tenant,
		"zookie":    FormatZookie(newRev),
		"actor":     actor,
		"applied":   applied,
		"ops":       summaryOps,
	}); err != nil {
		return 0, 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, 0, err
	}
	return newRev, applied, nil
}

// RollbackSchema atomically reactivates an immutable historical schema version.
func (s *Store) RollbackSchema(ctx context.Context, version int, actor string) (SchemaRecord, int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return SchemaRecord{}, 0, err
	}
	defer func() { _ = tx.Rollback() }()

	var rec SchemaRecord
	var raw string
	selQ := fmt.Sprintf("SELECT version, name, schema_json, created_by, created_at FROM policy_schemas WHERE version=%s", s.q(1))
	if err := tx.QueryRowContext(ctx, selQ, version).Scan(&rec.Version, &rec.Name, &raw, &rec.CreatedBy, &rec.CreatedAt); err != nil {
		return SchemaRecord{}, 0, fmt.Errorf("schema version %d not found", version)
	}
	if err := json.Unmarshal([]byte(raw), &rec.Schema); err != nil {
		return SchemaRecord{}, 0, err
	}
	rec.Active = true
	rec.Schema.Version = rec.Version

	rev, err := s.nextRevTx(ctx, tx)
	if err != nil {
		return SchemaRecord{}, 0, err
	}
	if _, err := tx.ExecContext(ctx, "UPDATE policy_schemas SET active = 0 WHERE active = 1"); err != nil {
		return SchemaRecord{}, 0, err
	}
	actQ := fmt.Sprintf("UPDATE policy_schemas SET active = 1 WHERE version = %s", s.q(1))
	if _, err := tx.ExecContext(ctx, actQ, version); err != nil {
		return SchemaRecord{}, 0, err
	}
	ts := nowISO()
	audQ := fmt.Sprintf("INSERT INTO audit_logs (tenant_id, event_type, actor, revision, summary, created_at) VALUES (%s,%s,%s,%s,%s,%s)",
		s.q(1), s.q(2), s.q(3), s.q(4), s.q(5), s.q(6))
	if _, err := tx.ExecContext(ctx, audQ, "global", "schema_rolled_back", actor, rev,
		fmt.Sprintf("Rolled back active policy schema to v%d (%s).", rec.Version, rec.Name), ts); err != nil {
		return SchemaRecord{}, 0, err
	}
	if err := s.enqueueOutboxTx(ctx, tx, "global", "authz.schema_rolled_back", rev, map[string]any{
		"schema_version": rec.Version,
		"schema_name":    rec.Name,
		"actor":          actor,
		"zookie":         FormatZookie(rev),
	}); err != nil {
		return SchemaRecord{}, 0, err
	}
	if err := tx.Commit(); err != nil {
		return SchemaRecord{}, 0, err
	}
	return rec, rev, nil
}

// ListOutbox returns newest transactional outbox events.
func (s *Store) ListOutbox(ctx context.Context, limit int) ([]OutboxEvent, error) {
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	q := fmt.Sprintf("SELECT id, tenant_id, event_type, idempotency_key, revision, payload_json, signature_sha256, status, attempts, last_error, next_retry_at, created_at, delivered_at FROM policy_outbox ORDER BY id DESC LIMIT %s", s.q(1))
	rows, err := s.db.QueryContext(ctx, q, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]OutboxEvent, 0)
	for rows.Next() {
		var e OutboxEvent
		if err := rows.Scan(&e.ID, &e.TenantID, &e.EventType, &e.IdempotencyKey, &e.Revision, &e.PayloadJSON, &e.Signature, &e.Status, &e.Attempts, &e.LastError, &e.NextRetryAt, &e.CreatedAt, &e.DeliveredAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(e.PayloadJSON), &e.Payload)
		out = append(out, e)
	}
	return out, rows.Err()
}

// GetOutbox fetches a single outbox event by ID.
func (s *Store) GetOutbox(ctx context.Context, id int64) (OutboxEvent, error) {
	q := fmt.Sprintf("SELECT id, tenant_id, event_type, idempotency_key, revision, payload_json, signature_sha256, status, attempts, last_error, next_retry_at, created_at, delivered_at FROM policy_outbox WHERE id=%s", s.q(1))
	var e OutboxEvent
	if err := s.db.QueryRowContext(ctx, q, id).Scan(&e.ID, &e.TenantID, &e.EventType, &e.IdempotencyKey, &e.Revision, &e.PayloadJSON, &e.Signature, &e.Status, &e.Attempts, &e.LastError, &e.NextRetryAt, &e.CreatedAt, &e.DeliveredAt); err != nil {
		return OutboxEvent{}, err
	}
	_ = json.Unmarshal([]byte(e.PayloadJSON), &e.Payload)
	return e, nil
}

// UpdateOutboxDelivery persists delivery outcome, retry backoff, or dead-letter transition.
func (s *Store) UpdateOutboxDelivery(ctx context.Context, id int64, status string, attempts int, lastError, nextRetryAt, deliveredAt string) error {
	q := fmt.Sprintf("UPDATE policy_outbox SET status=%s, attempts=%s, last_error=%s, next_retry_at=%s, delivered_at=%s WHERE id=%s",
		s.q(1), s.q(2), s.q(3), s.q(4), s.q(5), s.q(6))
	_, err := s.db.ExecContext(ctx, q, status, attempts, lastError, nextRetryAt, deliveredAt, id)
	return err
}

// CountOutboxByStatus returns pending, delivered, and dead_letter totals.
func (s *Store) CountOutboxByStatus(ctx context.Context) (pending, delivered, deadLetter int64) {
	rows, err := s.db.QueryContext(ctx, "SELECT status, COUNT(*) FROM policy_outbox GROUP BY status")
	if err != nil {
		return 0, 0, 0
	}
	defer rows.Close()
	for rows.Next() {
		var st string
		var c int64
		if err := rows.Scan(&st, &c); err == nil {
			switch st {
			case "pending":
				pending = c
			case "delivered":
				delivered = c
			case "dead_letter":
				deadLetter = c
			}
		}
	}
	return
}

// BackoffAt returns an ISO timestamp 15s * 2^(attempts-1) capped at 300s.
func BackoffAt(attempts int) string {
	secs := 15
	for i := 1; i < attempts && secs < 300; i++ {
		secs *= 2
	}
	if secs > 300 {
		secs = 300
	}
	return time.Now().UTC().Add(time.Duration(secs) * time.Second).Format("2006-01-02T15:04:05.000000Z")
}
